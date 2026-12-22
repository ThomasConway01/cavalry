// Written by Thomas Conway
//! `cavalry undo`

use anyhow::Result;
use serde_json::json;

use super::App;
use super::apply::show_steps;
use super::review::parse_id;
use crate::apply::{Change, Entry, Ledger, Machine};
use crate::bundle::IncidentId;
use crate::fail::fail;
use crate::text::count;
use crate::ui::Mark;

#[derive(clap::Args)]
pub struct Args {
    /// The incident whose rules to remove [default: the last one applied]
    #[arg(value_name = "INCIDENT", value_parser = parse_id)]
    incident: Option<IncidentId>,
    /// Remove every rule that Cavalry applied
    #[arg(long, conflicts_with = "incident")]
    all: bool,
    /// Do not ask first
    #[arg(long)]
    yes: bool,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    let ledger = Ledger::load(&app.home.applied())?;
    let last = ledger.entries.last().map(|entry| entry.incident_id.clone());
    if last.is_none() && crate::service::is_installed() && !app.home.is_system() {
        let again =
            if cfg!(windows) { "in a terminal that runs as administrator" } else { "with sudo" };
        return Err(fail("Auto mode looks after the rules on this machine")
            .fix(format!("Run this command again {again} to take back its rules"))
            .fix("Turn it off with `cavalry auto --off`")
            .into());
    }
    let Some(last) = last else {
        ui.title("Cavalry undo", "no rules are active");
        ui.json(&json!({ "removed": [] }));
        return Ok(());
    };
    let wanted = args.incident.unwrap_or(last);
    let entries: Vec<Entry> = ledger
        .entries
        .iter()
        .filter(|entry| args.all || entry.incident_id == wanted)
        .cloned()
        .collect();
    if entries.is_empty() {
        return Err(fail(format!("No rules of {wanted} are active"))
            .fix("`cavalry status` lists the ones that are")
            .into());
    }

    ui.title("Cavalry undo", "take rules back");
    let machine = Machine::detect(app.config.nginx_conf.as_deref()).await;
    let mut removed = Vec::new();
    for entry in entries {
        // Each step changes what is active, so read it again every time.
        let ledger = Ledger::load(&app.home.applied())?;
        let change = Change::undo(&machine, &ledger, &entry)?;
        let rules = count(entry.rules.len(), "rule", "rules");
        ui.text(&format!("{rules} of {} on {}", entry.incident_id, entry.target));
        show_steps(app, &change);
        ui.blank();
        if !args.yes && !ui.confirm("Take them back?") {
            if !ui.is_interactive() {
                return Err(fail("Nothing was changed, because nobody could be asked")
                    .fix("Add `--yes` to undo without a question")
                    .into());
            }
            continue;
        }
        change.authorise().await?;
        change.run(|_| ()).await?;
        ui.mark(Mark::Done, &format!("{} is back to how it was", entry.target));
        ui.blank();
        removed.push(json!({ "incident": entry.incident_id, "target": entry.target }));
    }
    ui.json(&json!({ "removed": removed }));
    Ok(())
}
