// Written by Thomas Conway
//! Desktop notifications, through the tools every system already has.
//!
//! Titles and texts are passed as arguments or environment variables. They are
//! never part of a script, because node names come from other people.

use std::time::Duration;

use tokio::process::Command;
use tokio::time::timeout;

use crate::process;
use crate::text::clean;

const LIMIT: Duration = Duration::from_secs(10);

/// Shows a notification. Machines without a desktop simply do not have one, so
/// this reports whether it worked and never fails.
pub async fn show(title: &str, text: &str) -> bool {
    let Some(mut command) = command(&clean(title, 80), &clean(text, 240)) else { return false };
    matches!(timeout(LIMIT, command.output()).await, Ok(Ok(output)) if output.status.success())
}

#[cfg(target_os = "macos")]
fn command(title: &str, text: &str) -> Option<Command> {
    let mut command = process::command("osascript");
    command
        .args(["-e", "on run argv"])
        .args(["-e", "display notification (item 2 of argv) with title (item 1 of argv)"])
        .args(["-e", "end run", "--", title, text]);
    Some(command)
}

#[cfg(windows)]
fn command(title: &str, text: &str) -> Option<Command> {
    // Toasts need a registered program as their sender. PowerShell is one.
    const SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$kind = [Windows.UI.Notifications.ToastTemplateType]::ToastText02
$toast = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent($kind)
$lines = $toast.GetElementsByTagName('text')
[void]$lines.Item(0).AppendChild($toast.CreateTextNode($env:CAVALRY_TITLE))
[void]$lines.Item(1).AppendChild($toast.CreateTextNode($env:CAVALRY_TEXT))
$sender = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
$note = [Windows.UI.Notifications.ToastNotification]::new($toast)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($sender).Show($note)
";
    let mut command = process::command("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("CAVALRY_TITLE", title)
        .env("CAVALRY_TEXT", text);
    Some(command)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn command(title: &str, text: &str) -> Option<Command> {
    // Without a session bus `notify-send` would only wait and fail.
    let has_desktop = ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    if !has_desktop {
        return None;
    }
    let mut command = process::command("notify-send");
    command.args(["--app-name=Cavalry", "--icon=security-high", "--", title, text]);
    Some(command)
}
