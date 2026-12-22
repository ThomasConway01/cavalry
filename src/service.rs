// Written by Thomas Conway
//! Starts auto mode together with the machine, with what the system has for that:
//! systemd, launchd or the Task Scheduler.
//!
//! It runs with all rights, so everything it uses belongs to the system. The
//! program gets a copy where only an administrator can change it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::fail::fail;
use crate::process;
use crate::text::clean;

/// The arguments of the service. [`crate::background`] knows it by them.
pub const ARGS: [&str; 2] = ["auto", "--run"];

#[cfg(target_os = "macos")]
mod place {
    pub const PROGRAM: &str = "/Library/Application Support/Cavalry/cavalry";
    pub const DEFINITION: &str = "/Library/LaunchDaemons/run.cavalry.auto.plist";
}
#[cfg(windows)]
mod place {
    pub const PROGRAM: &str = r"C:\Program Files\Cavalry\cavalry.exe";
    pub const DEFINITION: &str = r"C:\Program Files\Cavalry\task.xml";
}
#[cfg(not(any(target_os = "macos", windows)))]
mod place {
    pub const PROGRAM: &str = "/usr/local/bin/cavalry";
    pub const DEFINITION: &str = "/etc/systemd/system/cavalry-auto.service";
}

#[cfg(target_os = "macos")]
const LABEL: &str = "system/run.cavalry.auto";
#[cfg(windows)]
const TASK: &str = "Cavalry";
#[cfg(not(any(target_os = "macos", windows)))]
const UNIT: &str = "cavalry-auto.service";

pub fn program() -> &'static Path {
    Path::new(place::PROGRAM)
}

/// True in the process that the system started for auto mode.
pub fn is_this() -> bool {
    std::env::args().skip(1).take(2).eq(ARGS)
}

/// Everybody on the machine can see this, also without any rights.
pub fn is_installed() -> bool {
    Path::new(place::DEFINITION).exists()
}

/// False where auto mode must not be set up. Microsoft Defender takes a program
/// without a paid signature that starts itself with all rights for malware. It
/// stops it halfway and deletes Cavalry, also the copy of the person.
pub const IS_SUPPORTED: bool = !cfg!(windows);

/// Fails early on a system where auto mode cannot work.
pub fn check() -> Result<()> {
    if !IS_SUPPORTED {
        return Err(fail("Auto mode does not work on Windows yet, so nothing was changed")
            .fix("Microsoft Defender takes it for malware and would delete Cavalry")
            .fix("Help others and get a warning with `cavalry join --watch --background`")
            .fix("Auto mode works on Linux and macOS")
            .into());
    }
    if cfg!(all(unix, not(target_os = "macos"))) && !Path::new("/run/systemd/system").exists() {
        return Err(fail("This system does not use systemd, so auto mode cannot start with it")
            .fix("Let your own init system run `cavalry auto --run` as root")
            .into());
    }
    Ok(())
}

/// Copies this program to where the service runs it from. True if it was not
/// there before.
pub fn place_program() -> Result<bool> {
    let (from, to) = (std::env::current_exe()?.canonicalize()?, program());
    if to.canonicalize().is_ok_and(|to| to == from) {
        return Ok(false);
    }
    let is_new = !to.exists();
    let folder = to.parent().context("the program is in no folder")?;
    let fresh = folder.join(".cavalry-new");
    let copy = || {
        fs::create_dir_all(folder)?;
        let _ = fs::remove_file(&fresh);
        // Not `fs::copy`: on macOS the copy would still belong to the person, and
        // whoever can change this file is root.
        let mut file = fs::File::create_new(&fresh)?;
        std::io::copy(&mut fs::File::open(&from)?, &mut file)?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fresh, fs::Permissions::from_mode(0o755))?;
        }
        fs::rename(&fresh, to)
    };
    copy()
        .inspect_err(|_: &std::io::Error| _ = fs::remove_file(&fresh))
        .with_context(|| format!("could not write {}", to.display()))?;
    Ok(is_new)
}

pub fn remove_program() {
    let is_running = std::env::current_exe().is_ok_and(|path| path == program());
    if cfg!(windows) && is_running {
        return;
    }
    // Windows holds on to the file until the service is really gone.
    for _ in 0..20 {
        match fs::remove_file(program()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return,
        }
    }
}

/// Runs a tool of the system and passes on why it failed.
async fn run(command: &[&str]) -> Result<()> {
    let output = process::output(command[0], &command[1..], Duration::from_secs(60)).await;
    let output = output.with_context(|| format!("could not run {}", command[0]))?;
    if !output.status.success() {
        let text =
            String::from_utf8_lossy(&output.stderr) + String::from_utf8_lossy(&output.stdout);
        let reason = text.lines().map(|line| clean(line, 200)).find(|line| !line.is_empty());
        bail!("{} did not work, {}", command[..2].join(" "), reason.unwrap_or_default());
    }
    Ok(())
}

fn write_definition(bytes: &[u8]) -> Result<PathBuf> {
    let path = PathBuf::from(place::DEFINITION);
    fs::write(&path, bytes).with_context(|| format!("could not write {}", path.display()))?;
    Ok(path)
}

/// Starts it now, and from now on with the machine.
#[cfg(not(any(target_os = "macos", windows)))]
pub async fn install(_log: &Path) -> Result<()> {
    write_definition(unit().as_bytes())?;
    run(&["systemctl", "daemon-reload"]).await?;
    run(&["systemctl", "enable", UNIT]).await?;
    run(&["systemctl", "restart", UNIT]).await
}

#[cfg(not(any(target_os = "macos", windows)))]
pub async fn remove() -> Result<()> {
    if is_installed() {
        run(&["systemctl", "disable", "--now", UNIT]).await?;
        fs::remove_file(place::DEFINITION)?;
        run(&["systemctl", "daemon-reload"]).await?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub async fn install(log: &Path) -> Result<()> {
    let _ = run(&["launchctl", "bootout", LABEL]).await;
    let path = write_definition(plist(log).as_bytes())?;
    let path = path.to_string_lossy();
    let _ = run(&["launchctl", "enable", LABEL]).await;
    // An old one takes a moment to go away, and until then there is no new one.
    let mut result = Ok(());
    for _ in 0..20 {
        result = run(&["launchctl", "bootstrap", "system", &path]).await;
        if result.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    result
}

#[cfg(target_os = "macos")]
pub async fn remove() -> Result<()> {
    if is_installed() {
        let _ = run(&["launchctl", "bootout", LABEL]).await;
        fs::remove_file(place::DEFINITION)?;
    }
    Ok(())
}

#[cfg(windows)]
pub async fn install(_log: &Path) -> Result<()> {
    // The Task Scheduler wants UTF-16.
    let text: Vec<u8> =
        std::iter::once(0xfeff).chain(task().encode_utf16()).flat_map(u16::to_le_bytes).collect();
    let path = write_definition(&text)?;
    run(&["schtasks", "/create", "/f", "/tn", TASK, "/xml", &path.to_string_lossy()]).await?;
    run(&["schtasks", "/run", "/tn", TASK]).await
}

#[cfg(windows)]
pub async fn remove() -> Result<()> {
    if is_installed() {
        let _ = run(&["schtasks", "/end", "/tn", TASK]).await;
        run(&["schtasks", "/delete", "/f", "/tn", TASK]).await?;
        fs::remove_file(place::DEFINITION)?;
    }
    Ok(())
}

#[cfg(any(test, not(any(target_os = "macos", windows))))]
fn unit() -> String {
    format!(
        "# Written by Cavalry. Remove with: cavalry auto --off
[Unit]
Description=Cavalry auto mode
Documentation=https://cavalry.run
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart={} {}
Restart=always
RestartSec=30
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
",
        place::PROGRAM,
        ARGS.join(" ")
    )
}

#[cfg(any(test, target_os = "macos"))]
fn plist(log: &Path) -> String {
    let [first, second] = ARGS;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by Cavalry. Remove with: cavalry auto off -->
<plist version="1.0">
<dict>
  <key>Label</key><string>run.cavalry.auto</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>{first}</string><string>{second}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
        place::PROGRAM,
        log.display()
    )
}

/// The Task Scheduler does not notice when a program ends too early. It tries
/// to start this one every minute, and leaves it alone while it runs.
#[cfg(any(test, windows))]
fn task() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Cavalry auto mode. Remove with: cavalry auto --off</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT1M</Interval></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>true</Hidden>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>"{}"</Command><Arguments>{}</Arguments></Exec>
  </Actions>
</Task>
"#,
        place::PROGRAM,
        ARGS.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_system_starts_the_same_command() {
        for text in [unit(), plist(Path::new("/tmp/auto.log")), task()] {
            assert!(text.contains(place::PROGRAM) && text.contains("--run"), "{text}");
        }
    }
}
