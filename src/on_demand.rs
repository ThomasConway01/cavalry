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

use crate::ollama::Ollama;
use crate::process;

/// The roles of an incident come one after another, and loading a model takes
/// longer than answering.
const IDLE: Duration = Duration::from_secs(3 * 60);
const LOOK_EVERY: Duration = Duration::from_secs(5);
const START_LIMIT: Duration = Duration::from_secs(30);

struct Server {
    process: Child,
    api: Ollama,
}

/// Held while Ollama starts or stops, so nobody talks to one that is ending.
static SERVER: Mutex<Option<Server>> = Mutex::const_new(None);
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
    *server = Some(Server { process, api: api.clone() });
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

/// Stops the Ollama that Cavalry started, before this process ends.
pub async fn stop() {
    stop_after(Duration::ZERO).await;
}

/// True when there is nothing left to stop.
async fn stop_after(limit: Duration) -> bool {
    let mut server = SERVER.lock().await;
    if server.is_some() && !USE.is_over(limit) {
        return false;
    }
    if let Some(mut server) = server.take() {
        // The model runs in a process of its own, which has to go first.
        server.api.unload().await;
        if let Some(pid) = server.process.id() {
            kill_children(pid);
        }
        let _ = server.process.kill().await;
    }
    true
}

/// Ends everything that a process started, and what that started in turn.
pub fn kill_children(parent: u32) {
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let Some(started) = system.process(Pid::from_u32(parent)).map(sysinfo::Process::start_time)
    else {
        return;
    };
    let mut found = vec![Pid::from_u32(parent)];
    let mut next = 0;
    while let Some(parent) = found.get(next).copied() {
        next += 1;
        for (pid, process) in system.processes() {
            // Numbers are used again, and a child is never older than its parent.
            let is_child = process.parent() == Some(parent) && process.start_time() >= started;
            if is_child && !found.contains(pid) {
                found.push(*pid);
            }
        }
    }
    for pid in &found[1..] {
        if let Some(process) = system.process(*pid) {
            process.kill();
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
}
