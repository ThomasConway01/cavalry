// Written by Thomas Conway
//! `cavalry review`

use anyhow::Result;
use serde::Serialize;
use serde_json::json;

use super::App;
use super::apply::{ApplyArgs, Rendered, offer, print_raw};
use super::plan;
use crate::bundle::IncidentId;
use crate::report::Report;
use crate::text::count;
use crate::ui::{dim, pad};

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry review                          the last incident
  cavalry review --target cloudflare      the same rules for Cloudflare
  cavalry review --only 1,3 --apply       apply two rules, after a question
  cavalry review --raw --target nginx > cavalry.conf")]
pub struct Args {
    /// An incident, such as cav-20261222-7f3ac2 [default: the last one]
    #[arg(value_name = "INCIDENT", value_parser = parse_id)]
    incident: Option<IncidentId>,
    /// List all incidents
    #[arg(long, conflicts_with = "incident")]
    list: bool,
    /// Show every rule, and why each helper is for or against it
    #[arg(long)]
    why: bool,
    /// Print nothing but the rules, to copy or to write to a file
    #[arg(long, conflicts_with_all = ["list", "why", "apply", "dry_run"])]
    raw: bool,
    #[command(flatten)]
    apply: ApplyArgs,
}

/// A report together with the rules made from it, for `--json`.
#[derive(Serialize)]
pub struct Printed<'a> {
    #[serde(flatten)]
    pub report: &'a Report,
    pub rules_for: Vec<Rendered>,
}

pub fn parse_id(text: &str) -> Result<IncidentId, String> {
    IncidentId::try_from(text.trim().to_owned())
        .map_err(|why| format!("{why}, one looks like cav-20261222-7f3ac2"))
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    if args.list {
        return list(app);
    }
    let report = match &args.incident {
        Some(id) => Report::load(&app.home, id)?,
        None => Report::latest(&app.home)?,
    };
    if args.raw {
        return print_raw(app, &report, &args.apply).await;
    }
    let incident = &report.incident;
    ui.title("Cavalry review", incident.incident_id.as_str());
    ui.row("When", &incident.created_at);
    ui.row("Where", format!("{}, running {}", incident.node, incident.stack.join(", ")));
    ui.row("What", incident.headline());
    if !report.helpers.is_empty() {
        let names: Vec<String> =
            report.helpers.iter().map(|h| format!("{} ({})", h.name, h.engine)).collect();
        ui.row("Helpers", names.join(", "));
    }
    plan::show(ui, &report, args.why);
    let rules_for = offer(app, &report, &args.apply).await?;
    ui.blank();
    ui.json(&Printed { report: &report, rules_for });
    Ok(())
}

fn list(app: &App) -> Result<()> {
    let ui = &app.ui;
    let reports = Report::all(&app.home);
    ui.title("Cavalry review", &count(reports.len(), "incident", "incidents"));
    for report in &reports {
        let agreed = count(report.plan.agreed().len(), "agreed rule", "agreed rules");
        let incident = &report.incident;
        ui.line(&format!(
            "{}  {}  {}  {}",
            incident.incident_id,
            dim(&incident.created_at),
            pad(&agreed, 16),
            incident.headline()
        ));
    }
    ui.blank();
    let summary = |r: &Report| {
        json!({
            "incident_id": r.incident.incident_id,
            "created_at": r.incident.created_at,
            "node": r.incident.node,
            "trigger": r.incident.trigger,
            "headline": r.incident.headline(),
            "agreed_rules": r.plan.agreed().len(),
        })
    };
    ui.json(&reports.iter().map(summary).collect::<Vec<_>>());
    Ok(())
}
