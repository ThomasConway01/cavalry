// Written by Thomas Conway
//! The command line. Each command has its own file.

mod apply;
mod auto;
mod background;
mod doctor;
mod engine;
mod join;
mod plan;
mod relay;
mod review;
mod simulate;
mod sos;
mod swarm;
mod undo;
mod update;
mod watch;
mod welcome;

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use clap::builder::Styles;
use clap::builder::styling::AnsiColor;
use clap::{Parser, Subcommand};

use crate::config::Config;
use crate::home::Home;
use crate::safety::Guardrails;
use crate::ui::Ui;

const STYLES: Styles = Styles::styled()
    .header(AnsiColor::White.on_default().bold())
    .usage(AnsiColor::White.on_default().bold())
    .literal(AnsiColor::Cyan.on_default())
    .placeholder(AnsiColor::White.on_default().dimmed());

/// When one machine is under attack, a swarm of local security models helps
/// defend it.
#[derive(Parser)]
#[command(
    name = "cavalry",
    version,
    after_help = "Start with `cavalry simulate`. More at https://cavalry.run",
    disable_help_subcommand = true,
    max_term_width = 100,
    styles = STYLES
)]
struct Cli {
    /// Print JSON instead of text, for scripts and agents
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Play a whole attack on this machine, without changing anything
    Simulate(simulate::Args),
    /// Check the hardware, the model, the swarm and the logs
    Doctor(doctor::Args),
    /// Run the meeting point of a swarm
    Relay(relay::Args),
    /// Help others with the GPU of this machine
    Join(join::Args),
    /// Ask the swarm for help with an attack
    Sos(sos::Args),
    /// Follow logs, and call the swarm when an attack starts
    Watch(watch::Args),
    /// Help and defend without asking, day and night
    Auto(auto::Args),
    /// Look at a plan again, and apply it
    Review(review::Args),
    /// Take applied rules back
    Undo(undo::Args),
    /// Show how another machine joins the swarm
    Invite,
    /// Show what runs in the background and which rules are active
    Status,
    /// Stop what runs in the background
    Stop(background::StopArgs),
    /// Show what a background command printed
    Logs(background::LogsArgs),
    /// Get the newest version
    Update(update::Args),
}

/// What every command works with.
pub struct App {
    pub ui: Ui,
    pub home: Home,
    pub config: Config,
}

impl App {
    /// The addresses that no rule may block on this machine.
    fn guardrails(&self) -> Guardrails {
        Guardrails::new(&self.config.never_block).with_local_addresses()
    }
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let ui = match crate::background::detach() {
        Some(log) => Ui::to_log(cli.json, log),
        None => Ui::new(cli.json),
    };
    let runtime = tokio::runtime::Runtime::new().expect("the system can start threads");
    let result = runtime.block_on(async {
        let result = run(cli.command, ui.clone()).await;
        crate::on_demand::stop().await;
        result
    });
    // A read from standard input may still be waiting. It must not hold up the exit.
    runtime.shutdown_timeout(Duration::from_millis(100));
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => ExitCode::from(ui.error(&error)),
    }
}

async fn run(command: Option<Command>, ui: Ui) -> Result<u8> {
    let home = Home::locate()?;
    let config = Config::load(&home.config())?;
    let app = App { ui, home, config };
    let done = match command {
        None => welcome::run(&app),
        Some(Command::Simulate(args)) => simulate::run(&app, args).await,
        Some(Command::Doctor(args)) => doctor::run(&app, args).await,
        Some(Command::Relay(args)) => relay::run(&app, args).await,
        Some(Command::Join(args)) => join::run(&app, args).await,
        Some(Command::Sos(args)) => return sos::run(&app, args).await,
        Some(Command::Watch(args)) => watch::run(&app, args).await,
        Some(Command::Auto(args)) => return auto::run(&app, args).await,
        Some(Command::Review(args)) => review::run(&app, args).await,
        Some(Command::Undo(args)) => undo::run(&app, args).await,
        Some(Command::Invite) => swarm::invite(&app),
        Some(Command::Status) => background::status(&app),
        Some(Command::Stop(args)) => background::stop(&app, args),
        Some(Command::Logs(args)) => background::logs(&app, args).await,
        Some(Command::Update(args)) => update::run(&app, args).await,
    };
    done.map(|()| 0)
}

/// Adds how to stop, for a person who can press keys.
fn until_stopped(text: &str, verb: &str) -> String {
    if crate::background::is_detached() {
        text.to_owned()
    } else {
        format!("{text}. Ctrl-C to {verb}")
    }
}

/// The first Ctrl-C ends the waiting for helpers, and the next one the program.
struct Patience(Arc<AtomicBool>);

impl Patience {
    fn new() -> Self {
        let is_over = Arc::new(AtomicBool::new(false));
        let flag = is_over.clone();
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                if flag.swap(true, Ordering::Relaxed) {
                    std::process::exit(130);
                }
            }
        });
        Patience(is_over)
    }

    fn is_over(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Waits until the person or the system wants this program to end.
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_is_plain() {
        let mut command = Cli::command();
        let mut pages = vec![command.render_long_help().to_string()];
        for sub in command.get_subcommands_mut() {
            pages.push(sub.render_long_help().to_string());
        }
        for page in pages {
            assert!(!page.contains(['\u{2014}', '\u{2013}']), "{page}");
        }
    }
}
