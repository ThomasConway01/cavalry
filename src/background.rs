// Written by Thomas Conway
//! Runs `join`, `watch` and `relay` without a terminal.
//!
//! The program starts itself again with the same arguments, detached from the
//! terminal. The new process leaves a record once it works, and the first one
//! waits for that, so problems show up right away and not in a log nobody reads.

use std::convert::Infallible;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System};

use crate::crypto::Secret;
use crate::fail::{Exit, Failure, fail};
use crate::home::{Home, create_private_dir, write_private};
use crate::logs::tail::read_end;
use crate::on_demand;
use crate::text::clean;

/// Set for the detached process. The value is the name of its record.
const MARKER: &str = "CAVALRY_BACKGROUND";
/// Set after an update on Windows. The value is the process to wait for.
#[cfg(windows)]
const AFTER: &str = "CAVALRY_AFTER";
const START_LIMIT: Duration = Duration::from_secs(30);

/// A program that runs in the background.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// `join`, `watch` or `relay`.
    pub name: String,
    pub pid: u32,
    /// Tells this process apart from a later one with the same number.
    started: u64,
    pub since: String,
    pub about: String,
}

/// The output of a detached process. It takes at most two files of this size,
/// no matter how many strangers knock on a public relay.
const LOG_LIMIT: u64 = 2 << 20;

#[derive(Debug)]
pub struct Log {
    path: PathBuf,
    file: File,
    size: u64,
}

impl Log {
    fn open(path: PathBuf) -> Result<Self> {
        let mut options = File::options();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file =
            options.open(&path).with_context(|| format!("could not write {}", path.display()))?;
        let size = file.metadata()?.len();
        Ok(Log { path, file, size })
    }

    /// Moves what is there out of the way. The file before that is dropped.
    fn rotate(path: &Path) {
        let _ = fs::rename(path, path.with_extension("log.old"));
    }

    pub fn write_line(&mut self, line: &str) {
        if self.size > LOG_LIMIT {
            Self::rotate(&self.path);
            if let Ok(fresh) = Self::open(self.path.clone()) {
                *self = fresh;
            }
        }
        let line = format!("{line}\n");
        if self.file.write_all(line.as_bytes()).is_ok() {
            self.size += line.len() as u64;
        }
    }
}

/// True inside the detached process.
pub fn is_detached() -> bool {
    own_name().is_some()
}

/// The name of the record of this process, unless it runs in a terminal. The
/// service of auto mode is started by the system, which sets no marker.
fn own_name() -> Option<String> {
    std::env::var(MARKER).ok().or_else(|| crate::service::is_this().then(|| "auto".to_owned()))
}

fn record_path(home: &Home, name: &str) -> PathBuf {
    home.run().join(format!("{name}.json"))
}

pub fn log_path(home: &Home, name: &str) -> PathBuf {
    home.logs().join(format!("{name}.log"))
}

/// Starts the current command again in the background and waits until it works.
/// The secret moves from the arguments, which everyone on a machine can list,
/// into the environment, which only this user can read.
pub fn launch(home: &Home, name: &str, secret: Option<&Secret>) -> Result<Record> {
    if find(home, name).is_some() {
        return Err(fail(format!("cavalry {name} already runs in the background"))
            .fix(format!("Stop it with `cavalry stop {name}`"))
            .fix(format!("See what it does with `cavalry logs {name}`"))
            .into());
    }
    create_private_dir(&home.logs())?;
    let log = log_path(home, name);
    Log::rotate(&log);
    // The process writes its own log. Only a crash still shows up here.
    let crash_log = Log::open(log.clone())?.file;

    let program = std::env::current_exe().context("could not find the program itself")?;
    let mut command = again(&program, secret);
    command.env(MARKER, name);
    hide(&mut command, crash_log)?;
    let mut child = command.spawn().context("could not start the background process")?;

    let started = Instant::now();
    while started.elapsed() < START_LIMIT {
        if let Some(status) = child.try_wait()? {
            let failure = last_error(&read_end(&log, 8192).unwrap_or_default());
            return Err(failure.exit(Exit::from_code(status.code())).into());
        }
        if let Some(record) = find(home, name).filter(|r| r.pid == child.id()) {
            return Ok(record);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    bail!("cavalry {name} did not get ready, its log is {}", log.display())
}

/// Waits for a process that the system started.
pub async fn wait_for(home: &Home, name: &str) -> Result<Record> {
    let started = Instant::now();
    while started.elapsed() < START_LIMIT {
        if let Some(record) = find(home, name) {
            return Ok(record);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(last_error(&read_end(&log_path(home, name), 8192).unwrap_or_default()).into())
}

/// The command that is running right now, with another program.
fn again(program: &Path, secret: Option<&Secret>) -> Command {
    let mut command = Command::new(program);
    command
        .args(background_args(std::env::args_os().skip(1)))
        .envs(secret.map(|secret| ("CAVALRY_SECRET", secret.reveal())));
    command
}

/// Cuts every tie to the terminal. Only a crash still shows up in the log.
fn hide(command: &mut Command, crash_log: File) -> Result<()> {
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(crash_log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(crate::process::CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        keep_handles_private()?;
    }
    Ok(())
}

/// Continues as another program, with the same arguments and in the same
/// process. It keeps its number, so whatever started it does not notice.
#[cfg(unix)]
pub fn restart(_: &Home, program: &Path, secret: Option<&Secret>) -> Result<Infallible> {
    use std::os::unix::process::CommandExt;
    Err(again(program, secret).exec().into())
}

/// Windows cannot do that. In the background a new process takes over, and it
/// waits until this one has let go of its port. A terminal would not wait for it.
#[cfg(windows)]
pub fn restart(home: &Home, program: &Path, secret: Option<&Secret>) -> Result<Infallible> {
    let Some(name) = own_name() else { bail!("because it runs in a terminal") };
    if std::env::var_os(MARKER).is_none() {
        // The Task Scheduler starts auto mode again within a minute.
        let _ = fs::remove_file(record_path(home, &name));
        std::process::exit(0);
    }
    let mut command = again(program, secret);
    command.env(AFTER, std::process::id().to_string());
    hide(&mut command, Log::open(log_path(home, &name))?.file)?;
    command.spawn()?;
    // Without cleaning up. The record belongs to the new process from now on.
    std::process::exit(0)
}

/// Finds the error in the log of a process that ended, with its advice.
fn last_error(log: &str) -> Failure {
    #[derive(Deserialize)]
    struct Problem {
        error: String,
        next_steps: Vec<String>,
    }
    let json = log.rfind("{\n").and_then(|at| serde_json::from_str::<Problem>(&log[at..]).ok());
    if let Some(problem) = json {
        return problem.next_steps.into_iter().fold(fail(problem.error), Failure::fix);
    }
    let lines: Vec<String> =
        log.lines().map(|line| clean(line, 200)).filter(|line| !line.is_empty()).collect();
    let error = |line: &String| {
        let what = ["x ", "✗ "].iter().find_map(|mark| line.strip_prefix(mark))?;
        Some(what.trim().to_owned())
    };
    match lines.iter().rposition(|line| error(line).is_some()) {
        Some(at) => {
            let failure = fail(error(&lines[at]).unwrap_or_default());
            lines[at + 1..].iter().fold(failure, |failure, line| failure.fix(line.clone()))
        }
        None => fail(lines.last().map_or("It stopped at once", String::as_str)),
    }
}

/// The same command again, without what this process has taken care of. A new
/// secret from `--private` arrives like any other one, out of sight.
fn background_args(args: impl Iterator<Item = OsString>) -> Vec<OsString> {
    let mut kept = Vec::new();
    let mut args = args;
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        match text.as_ref() {
            "--secret" => _ = args.next(),
            "--background" | "--private" => {}
            text if text.starts_with("--secret=") => {}
            _ => kept.push(arg),
        }
    }
    kept
}

/// Windows passes every handle that this process was given on to the next one. A
/// script that captures the output of `cavalry join --background` would then
/// wait for as long as the background process runs. Copies are not passed on.
#[cfg(windows)]
fn keep_handles_private() -> Result<()> {
    use filedescriptor::{FileDescriptor, StdioDescriptor};
    let originals = [
        FileDescriptor::redirect_stdio(&std::io::stdin(), StdioDescriptor::Stdin)?,
        FileDescriptor::redirect_stdio(&std::io::stdout(), StdioDescriptor::Stdout)?,
        FileDescriptor::redirect_stdio(&std::io::stderr(), StdioDescriptor::Stderr)?,
    ];
    drop(originals); // closes them
    Ok(())
}

/// Leaves the terminal behind, so closing it does not end this process. Returns
/// where to write instead, or `None` in the foreground.
pub fn detach() -> Option<Log> {
    let name = own_name()?;
    #[cfg(windows)]
    if let Some(pid) = std::env::var(AFTER).ok().and_then(|pid| pid.parse().ok()) {
        let asked = Instant::now();
        while start_time(pid).is_some() && asked.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // Fails only when this process already leads a session, which is fine.
    #[cfg(unix)]
    let _ = rustix::process::setsid();
    Log::open(log_path(&Home::locate().ok()?, &name)).ok()
}

/// The record of the running process. Dropping it removes the file.
pub struct Running {
    path: PathBuf,
}

/// Tells the terminal that everything works. Does nothing in the foreground.
pub fn ready(home: &Home, about: &str) -> Result<Option<Running>> {
    let Some(name) = own_name() else { return Ok(None) };
    let pid = std::process::id();
    let record = Record {
        started: start_time(pid).context("could not read the start time of this process")?,
        name: name.clone(),
        pid,
        since: crate::clock::now_rfc3339(),
        about: about.into(),
    };
    let path = record_path(home, &name);
    write_private(&path, serde_json::to_string_pretty(&record)?.as_bytes())?;
    Ok(Some(Running { path }))
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Everything that runs in the background, oldest first.
pub fn list(home: &Home) -> Vec<Record> {
    let entries = fs::read_dir(home.run()).into_iter().flatten().flatten();
    let mut records: Vec<Record> = entries
        .filter(|entry| entry.path().extension().is_some_and(|e| e == "json"))
        .filter_map(|entry| {
            let record: Record = serde_json::from_slice(&fs::read(entry.path()).ok()?).ok()?;
            if start_time(record.pid) == Some(record.started) {
                return Some(record);
            }
            // Left behind by a crash or a reboot.
            let _ = fs::remove_file(entry.path());
            None
        })
        .collect();
    records.sort_by(|a, b| a.since.cmp(&b.since));
    records
}

pub fn find(home: &Home, name: &str) -> Option<Record> {
    list(home).into_iter().find(|record| record.name == name)
}

/// Asks a process to end, and ends it by force when it does not.
pub fn stop(home: &Home, record: &Record) -> Result<()> {
    let pid = Pid::from_u32(record.pid);
    let signal = |signal: Signal| {
        let system = with_process(record.pid);
        let process = system.process(pid);
        // Windows only knows how to end a process at once.
        process.is_some_and(|p| p.kill_with(signal).unwrap_or_else(|| p.kill()))
    };
    let is_gone = || start_time(record.pid) != Some(record.started);
    for attempt in [Signal::Term, Signal::Kill] {
        // Ended by force, it gets no chance to stop the Ollama that it started.
        let is_forced = cfg!(windows) || attempt == Signal::Kill;
        let children = || on_demand::children_of(record.pid, record.started);
        let left = if is_forced && !is_gone() { children() } else { Vec::new() };
        if !signal(attempt) && !is_gone() {
            bail!("could not stop process {}, it may belong to another user", record.pid);
        }
        let asked = Instant::now();
        while asked.elapsed() < Duration::from_secs(4) {
            if is_gone() {
                on_demand::kill(&left);
                if cfg!(windows) {
                    // It may have started one more in its last moment.
                    on_demand::kill(&children());
                }
                let _ = fs::remove_file(record_path(home, &record.name));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    bail!("process {} does not stop", record.pid)
}

fn with_process(pid: u32) -> System {
    let mut system = System::new();
    let pids = [Pid::from_u32(pid)];
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        ProcessRefreshKind::nothing(),
    );
    system
}

pub fn start_time(pid: u32) -> Option<u64> {
    let system = with_process(pid);
    let process = system.process(Pid::from_u32(pid))?;
    let is_dead = matches!(process.status(), sysinfo::ProcessStatus::Zombie);
    (!is_dead).then(|| process.start_time())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, pid: u32, started: u64) -> Record {
        Record {
            name: name.into(),
            pid,
            started,
            since: "2026-12-22T11:12:03Z".into(),
            about: "x".into(),
        }
    }

    #[test]
    fn secrets_do_not_show_up_in_process_lists() {
        let args = ["join", "192.0.2.1", "--secret", "cav_x", "--watch", "--background"];
        let kept = background_args(args.into_iter().map(OsString::from));
        assert_eq!(kept, ["join", "192.0.2.1", "--watch"]);
        let kept = background_args(["relay", "--secret=cav_x"].into_iter().map(OsString::from));
        assert_eq!(kept, ["relay"]);
        let kept = background_args(["join", "--private"].into_iter().map(OsString::from));
        assert_eq!(kept, ["join"], "the new secret is in the environment");
    }

    #[test]
    fn errors_are_found_in_the_log() {
        let log = "\n  Cavalry watch  x\n\n  x The relay said no\n\n    Copy the secret again\n    Or not\n";
        let failure = last_error(log);
        assert_eq!((failure.what.as_str(), failure.fixes.len()), ("The relay said no", 2));
        let json = "{\"event\":\"x\"}\n{\n  \"error\": \"No\",\n  \"exit_code\": 4,\n  \"next_steps\": [\"Ask\"]\n}\n";
        assert_eq!(last_error(json).fixes, ["Ask"]);
        assert_eq!(last_error("thread panicked\n").what, "thread panicked");
        assert_eq!(last_error("").what, "It stopped at once");
    }

    #[test]
    fn logs_do_not_grow_forever() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.log");
        let mut log = Log::open(path.clone()).unwrap();
        let line = "x".repeat(64 << 10);
        for _ in 0..100 {
            log.write_line(&line);
        }
        log.write_line("the end");
        let sizes = fs::read_dir(dir.path()).unwrap().map(|f| f.unwrap().metadata().unwrap().len());
        let sizes: Vec<u64> = sizes.collect();
        assert_eq!(sizes.len(), 2);
        assert!(sizes.iter().all(|size| *size <= LOG_LIMIT + (65 << 10)), "{sizes:?}");
        assert!(fs::read_to_string(&path).unwrap().ends_with("the end\n"));
    }

    #[test]
    fn dead_processes_are_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        let me = std::process::id();
        let started = start_time(me).unwrap();
        for record in [record("join", me, started), record("watch", me, started + 7)] {
            let json = serde_json::to_string(&record).unwrap();
            write_private(&record_path(&home, &record.name), json.as_bytes()).unwrap();
        }
        assert_eq!(list(&home), [record("join", me, started)]);
        assert!(!record_path(&home, "watch").exists(), "its number belongs to someone else now");
    }

    #[cfg(unix)]
    #[test]
    fn processes_are_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let record = record("join", child.id(), start_time(child.id()).unwrap());
        let reaper = std::thread::spawn(move || child.wait());
        stop(&home, &record).unwrap();
        assert!(!reaper.join().unwrap().unwrap().success());
    }
}
