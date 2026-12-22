// Written by Thomas Conway
//! `cavalry status`, `cavalry stop` and `cavalry logs`

use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::json;

use super::App;
use crate::apply::Ledger;
use crate::background::{self, Record};
use crate::clock;
use crate::fail::fail;
use crate::logs::tail::{Tail, read_end};
use crate::text::count;
use crate::ui::{Mark, bold, pad};

#[derive(clap::Args)]
pub struct StopArgs {
    /// join, watch or relay [default: everything]
    #[arg(value_name = "NAME")]
    name: Option<String>,
}

#[derive(clap::Args)]
pub struct LogsArgs {
    /// join, watch, relay or auto [default: the only one there is]
    #[arg(value_name = "NAME")]
    name: Option<String>,
    /// Keep printing what is added
    #[arg(long, short)]
    follow: bool,
}

/// Tells the person how to get back to what was just started.
pub fn announce(app: &App, record: &Record) -> Result<()> {
    let ui = &app.ui;
    let name = &record.name;
    ui.blank();
    ui.mark(Mark::Done, &format!("Running in the background, it {}", record.about));
    ui.blank();
    ui.row("Follow it", format!("`cavalry logs {name} --follow`"));
    ui.row("Stop it", format!("`cavalry stop {name}`"));
    ui.blank();
    ui.json(record);
    Ok(())
}

pub fn status(app: &App) -> Result<()> {
    let ui = &app.ui;
    let running = background::list(&app.home);
    let ledger = Ledger::load(&app.home.applied())?;
    ui.title("Cavalry status", "");
    for record in &running {
        let since = clock::parse_rfc3339(&record.since).map_or(0, |start| clock::now() - start);
        let since = clock::human(Duration::from_secs(since.max(1) as u64));
        ui.mark(
            Mark::Done,
            &format!("{} {}, for {since}", pad(&bold(&record.name), 6), record.about),
        );
    }
    let is_elsewhere = crate::service::is_installed() && !app.home.is_system();
    if is_elsewhere {
        ui.mark(Mark::Done, "Auto mode is on. See what it does with `cavalry auto`");
    } else if running.is_empty() {
        ui.mark(Mark::Open, "Nothing runs in the background");
    }
    for entry in &ledger.entries {
        let rules = count(entry.rules.len(), "rule", "rules");
        let until = entry.until.as_ref().map(|time| format!(" until {time}"));
        let text = format!(
            "{rules} from {} on {}, since {}{}",
            entry.incident_id,
            entry.target,
            entry.applied_at,
            until.unwrap_or_default()
        );
        ui.mark(Mark::Done, &text);
    }
    if ledger.entries.is_empty() && !is_elsewhere {
        ui.mark(Mark::Open, "No rules are active");
    }
    ui.blank();
    ui.json(&json!({ "background": running, "active_rules": ledger.entries }));
    Ok(())
}

pub fn stop(app: &App, args: StopArgs) -> Result<()> {
    let ui = &app.ui;
    let running = background::list(&app.home);
    // The system would start it again right away.
    if args.name.as_deref() == Some("auto") {
        return Err(fail("Auto mode is not stopped like this")
            .fix("Turn it off with `cavalry auto --off`")
            .into());
    }
    let running: Vec<Record> = running.into_iter().filter(|r| r.name != "auto").collect();
    let wanted: Vec<&Record> =
        running.iter().filter(|r| args.name.as_ref().is_none_or(|name| *name == r.name)).collect();
    if let (Some(name), true) = (&args.name, wanted.is_empty()) {
        return Err(fail(format!("cavalry {name} does not run in the background"))
            .fix("`cavalry status` shows what does")
            .into());
    }
    ui.title("Cavalry stop", "");
    for record in &wanted {
        background::stop(&app.home, record)?;
        ui.mark(Mark::Done, &format!("Stopped {}", record.name));
    }
    if wanted.is_empty() {
        ui.mark(Mark::Open, "Nothing runs in the background");
    }
    ui.blank();
    ui.json(&json!({ "stopped": wanted }));
    Ok(())
}

pub async fn logs(app: &App, args: LogsArgs) -> Result<()> {
    let running = background::list(&app.home);
    let name = match (args.name, running.as_slice()) {
        (Some(name), _) => name,
        (None, [only]) => only.name.clone(),
        (None, []) => return Err(fail("Nothing runs in the background").into()),
        (None, _) => {
            let names: Vec<String> =
                running.iter().map(|r| format!("`cavalry logs {}`", r.name)).collect();
            return Err(fail("Which one?").fix(names.join(", ")).into());
        }
    };
    let path = background::log_path(&app.home, &name);
    let mut tail = Tail::open(&path)
        .map_err(|_| fail(format!("cavalry {name} has not run in the background yet")))?;
    print!(
        "{}",
        read_end(&path, 16 << 10).with_context(|| format!("could not read {}", path.display()))?
    );
    if !args.follow {
        return Ok(());
    }
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(300)) => print!("{}", tail.read_new()),
            () = super::shutdown() => return Ok(()),
        }
    }
}
