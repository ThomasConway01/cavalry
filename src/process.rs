// Written by Thomas Conway
//! Runs local programs. Arguments are always passed as a list, never through a
//! shell, so no value can turn into a second command.

use std::ffi::OsStr;
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::process::Command;
use tokio::time::timeout;

/// Hides the console window a background process would otherwise open.
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A command with no input, that is killed when nobody waits for it any more.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

/// Runs a program and captures its output. A program that hangs is an error,
/// which matters for driver tools such as `nvidia-smi`.
pub async fn output(program: &str, args: &[&str], limit: Duration) -> std::io::Result<Output> {
    timeout(limit, command(program).args(args).output()).await.map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{program} did not finish"))
    })?
}

/// Like [`read`], for the few programs that look at the terminal they run in.
pub async fn read_with_terminal(program: &str, args: &[&str]) -> Option<String> {
    let mut command = command(program);
    command.args(args).stdin(Stdio::inherit());
    let output = timeout(Duration::from_secs(5), command.output()).await.ok()?.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Standard output of a program that is expected to succeed quickly.
pub async fn read(program: &str, args: &[&str]) -> Option<String> {
    let output = output(program, args, Duration::from_secs(5)).await.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}
