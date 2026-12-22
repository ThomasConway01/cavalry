// Written by Thomas Conway
//! `cavalry update`, and what `join`, `watch` and `relay` do by themselves

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::json;

use super::App;
use crate::background;
use crate::crypto::Secret;
use crate::fail::fail;
use crate::ui::Mark;
use crate::update::{self, CURRENT, Updater};

/// The start of a program is busy enough without this.
const FIRST_LOOK: Duration = Duration::from_secs(10);
const LOOK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// Work that takes longer than this has got lost, and no longer holds up a restart.
const PATIENCE: Duration = Duration::from_secs(10 * 60);

#[derive(clap::Args)]
#[command(
    after_help = "What runs for long, such as `cavalry join`, updates itself. Turn that off with
auto_update = false in ~/.cavalry/config.toml."
)]
pub struct Args {
    /// Only say whether there is a newer version
    #[arg(long)]
    check: bool,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    ui.title("Cavalry update", "");
    if !update::is_official() {
        return Err(fail("This copy was built from source, so it does not replace itself")
            .fix("Build the newest one with `cargo install --locked --git https://github.com/ThomasConway01/cavalry`")
            .into());
    }
    let program = update::program()?;
    update::tidy(&program);
    let updater = Updater::new()?;
    let found = updater.look().await?;
    match &found {
        None => ui.mark(Mark::Done, &format!("{CURRENT} is the newest version")),
        Some(new) if args.check => {
            let text =
                format!("{} is here, this is {CURRENT}. Get it with `cavalry update`", new.version);
            ui.mark(Mark::Open, &text);
        }
        Some(new) => {
            updater.install(new, &program).await.map_err(|error| {
                let failure = fail(format!("{error:#}"));
                match is_denied(&error) {
                    true if cfg!(windows) => {
                        failure.fix("Try again in a terminal that runs as administrator")
                    }
                    true => failure.fix("Try again with `sudo cavalry update`"),
                    false => failure,
                }
            })?;
            ui.mark(Mark::Done, &format!("Updated from {CURRENT} to {}", new.version));
            for record in background::list(&app.home) {
                let name = &record.name;
                ui.mark(
                    Mark::Open,
                    &format!(
                        "{name} still runs the old one, `cavalry stop {name}` and start it again"
                    ),
                );
            }
        }
    }
    ui.blank();
    ui.json(&json!({
        "version": CURRENT,
        "newest": found.as_ref().map_or(CURRENT, |new| &new.version),
        "updated": found.is_some() && !args.check,
    }));
    Ok(())
}

/// True if this user may not change the program.
fn is_denied(error: &anyhow::Error) -> bool {
    let kinds = error.chain().filter_map(|cause| cause.downcast_ref::<std::io::Error>());
    kinds.map(std::io::Error::kind).any(|kind| kind == std::io::ErrorKind::PermissionDenied)
}

/// Keeps a program that runs for long up to date.
pub struct Updates<'a> {
    app: &'a App,
    coming: Option<Pin<Box<dyn Future<Output = PathBuf> + 'a>>>,
    /// The new program is in place, and a restart is all that is missing.
    ready: Option<PathBuf>,
}

impl<'a> Updates<'a> {
    pub fn new(app: &'a App) -> Self {
        let is_on = app.config.auto_update && update::is_official();
        let coming = is_on.then(|| Box::pin(arrival(app)) as Pin<Box<dyn Future<Output = _>>>);
        Updates { app, coming, ready: None }
    }

    /// Ends when it is worth asking [`Updates::restart`] again. Can be dropped
    /// and called again without losing anything.
    pub async fn wait(&mut self) {
        if self.ready.is_some() {
            return tokio::time::sleep(Duration::from_secs(5)).await;
        }
        match &mut self.coming {
            Some(coming) => self.ready = Some(coming.await),
            None => std::future::pending().await,
        }
        self.coming = None;
    }

    /// Continues as the new version, but not while someone is under attack.
    pub async fn restart(&mut self, is_quiet: bool, secret: Option<&Secret>) {
        if !is_quiet {
            return;
        }
        let Some(program) = self.ready.take() else { return };
        crate::on_demand::stop().await;
        let Err(error) = background::restart(&self.app.home, &program, secret);
        let text = format!("The new version starts next time, {error:#}");
        self.app.ui.event("failed", json!({ "error": text }), Mark::Caution, &text);
    }
}

/// Looks for a new version again and again, and ends when one is installed.
async fn arrival(app: &App) -> PathBuf {
    let ui = &app.ui;
    let mut has_complained = false;
    tokio::time::sleep(FIRST_LOOK).await;
    loop {
        match get(app).await {
            Ok(Some(program)) => return program,
            Ok(None) => {}
            // Once is enough. The network may be down, or the file belongs to root.
            Err(error) if !has_complained => {
                has_complained = true;
                let text = format!("Could not update, {error:#}. Try `cavalry update`");
                ui.event("update_failed", json!({ "error": text }), Mark::Caution, &text);
            }
            Err(_) => {}
        }
        tokio::time::sleep(LOOK_EVERY).await;
    }
}

async fn get(app: &App) -> Result<Option<PathBuf>> {
    let program = update::program()?;
    update::tidy(&program);
    let updater = Updater::new()?;
    let Some(new) = updater.look().await? else { return Ok(None) };
    updater.install(&new, &program).await?;
    let details = json!({ "from": CURRENT, "to": new.version });
    let text = format!("Updated from {CURRENT} to {}", new.version);
    app.ui.event("updated", details, Mark::Done, &text);
    Ok(Some(program))
}

/// Knows whether this machine is busy with an attack.
#[derive(Default)]
pub struct Work {
    open: usize,
    last_start: Option<Instant>,
}

impl Work {
    pub fn starts(&mut self) {
        self.open += 1;
        self.last_start = Some(Instant::now());
    }

    pub fn ends(&mut self) {
        self.open = self.open.saturating_sub(1);
    }

    pub fn is_quiet(&self) -> bool {
        self.open == 0 || self.last_start.is_none_or(|start| start.elapsed() > PATIENCE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_restarts_in_the_middle_of_an_attack() {
        let mut work = Work::default();
        assert!(work.is_quiet());
        work.starts();
        work.starts();
        work.ends();
        assert!(!work.is_quiet());
        work.ends();
        work.ends();
        assert!(work.is_quiet());
    }
}
