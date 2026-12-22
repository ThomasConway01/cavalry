// Written by Thomas Conway
//! Starts Ollama when there is work for it, and stops it when there is none.
//!
//! Only what Cavalry started is ever stopped. An Ollama that was there before
//! belongs to the person.

use std::path::PathBuf;
use std::sync::Mutex as Shared;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::process::Child;
use tokio::sync::Mutex;

use crate::background::start_time;
use crate::ollama::Ollama;
use crate::process;

/// The roles of an incident come one after another, and loading a model takes
/// longer than answering.
const IDLE: Duration = Duration::from_secs(3 * 60);
const LOOK_EVERY: Duration = Duration::from_secs(5);
const START_LIMIT: Duration = Duration::from_secs(30);

/// Held while Ollama starts or stops, so nobody talks to one that is ending.
static SERVER: Mutex<Option<Child>> = Mutex::const_new(None);
static USE: Use = Use::new();

/// Who needs Ollama, and when somebody last did.
struct Use {
    users: AtomicUsize,
    last: Shared<Option<Instant>>,
}

impl Use {
    const fn new() -> Self {
        Use { users: AtomicUsize::new(0), last: Shared::new(None) }
    }

    fn begin(&self) {
        self.users.fetch_add(1, Relaxed);
    }

    fn end(&self) {
        *self.last.lock().unwrap() = Some(Instant::now());
        self.users.fetch_sub(1, Relaxed);
    }

    fn is_over(&self, limit: Duration) -> bool {
        let last = *self.last.lock().unwrap();
        self.users.load(Relaxed) == 0 && last.is_none_or(|last| last.elapsed() >= limit)
    }
}

/// Ollama stays for as long as one of these exists.
pub struct InUse(());

impl InUse {
    pub async fn new() -> Self {
        let _server = SERVER.lock().await;
        USE.begin();
        InUse(())
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        USE.end();
    }
}

/// Where Ollama is installed, if it is.
pub fn program() -> Option<PathBuf> {
    let name = if cfg!(windows) { "ollama.exe" } else { "ollama" };
    let path = std::env::var_os("PATH").unwrap_or_default();
    // Only full paths. A program in the current folder is not what anyone meant.
    let on_path = std::env::split_paths(&path).filter(|folder| folder.is_absolute());
    let usual = [
        std::env::var_os("LOCALAPPDATA").map(|root| PathBuf::from(root).join("Programs/Ollama")),
        cfg!(target_os = "macos").then(|| "/Applications/Ollama.app/Contents/Resources".into()),
        cfg!(unix).then(|| "/usr/local/bin".into()),
        cfg!(unix).then(|| "/opt/homebrew/bin".into()),
    ];
    let folders = on_path.chain(usual.into_iter().flatten());
    folders.map(|folder| folder.join(name)).find(|program| program.is_file())
}

/// The installer for Linux makes Ollama a service with a user and models of its
/// own. Another Ollama next to it would download all of them again.
pub fn is_service() -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("OLLAMA_MODELS").is_none()
        && std::path::Path::new("/usr/share/ollama/.ollama").exists()
}

/// Starts Ollama unless it runs. Hold an [`InUse`] while calling this.
pub async fn start(api: &Ollama) -> Result<()> {
    let mut server = SERVER.lock().await;
    if api.version().await.is_ok() {
        return Ok(());
    }
    let Some(program) = program() else { bail!("Ollama is not installed") };
    let mut process =
        process::command(program).arg("serve").stdout(null()).stderr(null()).spawn()?;
    let started = Instant::now();
    while api.version().await.is_err() {
        if process.try_wait()?.is_some() || started.elapsed() > START_LIMIT {
            let _ = process.kill().await;
            bail!("Ollama did not start");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    *server = Some(process);
    tokio::spawn(async {
        while !stop_after(IDLE).await {
            tokio::time::sleep(LOOK_EVERY).await;
        }
    });
    Ok(())
}

fn null() -> std::process::Stdio {
    std::process::Stdio::null()
}

/// Stops the Ollama that Cavalry started, also in the middle of an answer. For
/// the end of this process, when nobody is left to wait for one.
pub async fn stop() {
    end(&mut *SERVER.lock().await).await;
}

/// Stops it after some quiet time. True when there is nothing left to stop.
async fn stop_after(limit: Duration) -> bool {
    let mut server = SERVER.lock().await;
    if server.is_some() && !USE.is_over(limit) {
        return false;
    }
    end(&mut server).await;
    true
}

async fn end(server: &mut Option<Child>) {
    let Some(mut process) = server.take() else { return };
    // The model runs in a process of its own, which would stay behind.
    let started = process.id().and_then(|pid| Some((pid, start_time(pid)?)));
    let children = started.map(|(pid, started)| children_of(pid, started));
    let _ = process.kill().await;
    kill(&children.unwrap_or_default());
}

/// The number of a process and when it started, because numbers are used again.
type Started = (u32, u64);

/// Everything that a process started, and what that started in turn. On Windows
/// this also works after the process has ended.
pub fn children_of(parent: u32, started: u64) -> Vec<Started> {
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let mut found = vec![(parent, started)];
    let mut next = 0;
    while let Some((parent, _)) = found.get(next).copied() {
        next += 1;
        for (pid, process) in system.processes() {
            let child = (pid.as_u32(), process.start_time());
            // A child is never older than its parent.
            let is_child = process.parent() == Some(Pid::from_u32(parent)) && child.1 >= started;
            if is_child && !found.contains(&child) {
                found.push(child);
            }
        }
    }
    found.split_off(1)
}

pub fn kill(processes: &[Started]) {
    for (pid, started) in processes {
        if start_time(*pid) == Some(*started) {
            let pid = Pid::from_u32(*pid);
            let mut system = System::new();
            system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            system.process(pid).map(sysinfo::Process::kill);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_waits_for_the_last_user() {
        let ollama = Use::new();
        ollama.begin();
        ollama.begin();
        ollama.end();
        assert!(!ollama.is_over(Duration::ZERO), "someone still needs it");
        ollama.end();
        assert!(ollama.is_over(Duration::ZERO));
        assert!(!ollama.is_over(IDLE), "more work may come");
    }

    #[test]
    fn what_a_process_started_ends_with_it() {
        let (shell, args) = if cfg!(windows) {
            ("cmd", ["/c", "ping -n 60 127.0.0.1 > nul & rem"])
        } else {
            ("sh", ["-c", "sleep 60 & wait"])
        };
        let mut parent = std::process::Command::new(shell).args(args).spawn().unwrap();
        let started = start_time(parent.id()).unwrap();
        let asked = Instant::now();
        let mut children = Vec::new();
        while children.is_empty() && asked.elapsed() < Duration::from_secs(10) {
            children = children_of(parent.id(), started);
        }
        assert!(!children.is_empty());
        assert!(children_of(parent.id(), u64::MAX).is_empty(), "those belong to someone else");
        parent.kill().unwrap();
        parent.wait().unwrap();
        kill(&children);
        let is_running = |child: &Started| start_time(child.0) == Some(child.1);
        while children.iter().any(is_running) {
            assert!(asked.elapsed() < Duration::from_secs(20), "a child stayed behind");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
