// Written by Thomas Conway
//! Shows an incident and the plan for it.

use std::path::Path;

use super::App;
use crate::bundle::IncidentBundle;
use crate::consensus::{Plan, Rule, Standing};
use crate::logs::analyze::Analysis;
use crate::redact::Kind;
use crate::report::Report;
use crate::text::{count, list, thousands};
use crate::ui::{Mark, Ui, bold, dim, green, pad, pad_left, red, yellow};
use crate::{clock, ui};

/// More rules than this are only shown on request.
const SHORT: usize = 20;

/// What the log says, before anyone else is asked.
pub fn show_log(ui: &Ui, analysis: &Analysis, incident: &IncidentBundle) {
    let stats = &incident.stats;
    let window = clock::human(std::time::Duration::from_secs(stats.window_secs));
    let lines = count(stats.lines as usize, "line", "lines");
    ui.row("Read", if stats.window_secs > 0 { format!("{lines} from {window}") } else { lines });
    match analysis.is_attack() {
        true => {
            let attackers = count(analysis.hostile.len(), "address", "addresses");
            ui.row("Found", format!("{} from {attackers}", red(incident.headline())));
        }
        false => ui.row("Found", "nothing that looks like an attack"),
    }
}

/// What the sanitizer took out.
pub fn show_redactions(ui: &Ui, incident: &IncidentBundle) {
    let removed: Vec<String> = incident
        .redactions
        .iter()
        .map(|(slug, n)| format!("{} {}", thousands((*n).into()), Kind::name(slug, *n)))
        .collect();
    let lines = count(incident.evidence.len() + incident.baseline.len(), "line", "lines");
    ui.row(
        "Removed",
        if removed.is_empty() { "nothing private was in it".into() } else { list(&removed) },
    );
    ui.row("To share", format!("{lines}, after taking out everything above"));
}

/// Findings, rules and advice.
pub fn show(ui: &Ui, report: &Report, why: bool) {
    let plan = &report.plan;
    if !plan.findings.is_empty() {
        ui.heading("What happened");
        show_findings(ui, plan);
    }
    if !plan.rules.is_empty() {
        ui.heading("Rules");
        show_rules(ui, plan, report.helpers.len(), why);
    }
    if !plan.advice.is_empty() {
        ui.heading("To fix in the code");
        for advice in &plan.advice {
            ui.line(&format!("{} {}", pad(&dim(&advice.cwe), 11), advice.title));
            ui.indented(&" ".repeat(14), &advice.guidance);
        }
    }
    for rejected in &report.rejected {
        ui.blank();
        let text =
            format!("An answer from {} was thrown away, {}", rejected.helper, rejected.reason);
        ui.mark(Mark::Caution, &text);
    }
}

fn show_findings(ui: &Ui, plan: &Plan) {
    let title = |f: &crate::consensus::Finding| f.class.title().to_owned();
    let width = plan.findings.iter().map(|f| title(f).len()).max().unwrap_or(0);
    for finding in &plan.findings {
        let ids: Vec<&str> =
            finding.technique.iter().chain(&finding.cwe).map(String::as_str).collect();
        ui.line(&format!(
            "{} {}  {} from {}  {}",
            Mark::Attack.paint(),
            pad(&ui::capitalized(&title(finding)), width),
            count(finding.hits as usize, "request", "requests"),
            count(finding.clients as usize, "address", "addresses"),
            dim(ids.join(" "))
        ));
        ui.indented("    ", &finding.explanation);
    }
}

fn show_rules(ui: &Ui, plan: &Plan, helpers: usize, why: bool) {
    let shown = if why { plan.rules.len() } else { plan.rules.len().min(SHORT) };
    let rules = &plan.rules[..shown];
    let labels: Vec<String> = rules.iter().map(|r| r.action.label()).collect();
    // Number, mark and the three columns on the right take 44 characters.
    let room = ui.width().saturating_sub(44);
    let width = labels.iter().map(|l| l.chars().count()).max().unwrap_or(0).clamp(4, room.max(12));
    ui.line(&dim(format!(
        "      {}  {:<10}  {:>7}  {:>8}",
        pad("", width),
        "Helpers",
        "Stops",
        "Visitors"
    )));
    for (index, (rule, label)) in rules.iter().zip(&labels).enumerate() {
        let label = console::truncate_str(label, width, "…").into_owned();
        let visitors = match rule.replay.normal_hits {
            0 => dim("none"),
            n if rule.replay.hurts_visitors() => yellow(thousands(n)),
            n => thousands(n),
        };
        ui.line(&format!(
            "{}  {} {}  {}  {}  {}",
            pad_left(&dim(index + 1), 2),
            mark(rule.standing).paint(),
            pad(&label, width),
            pad(&voices(rule), 10),
            pad_left(&thousands(rule.replay.attack_hits), 7),
            pad_left(&visitors, 8),
        ));
        if why {
            for vote in rule.votes.iter().filter(|v| !v.reason.is_empty()) {
                ui.indented("        ", &format!("{}: {}", bold(&vote.who), vote.reason));
            }
        }
        let objections = if why {
            rule.objections.as_slice()
        } else {
            &rule.objections[..rule.objections.len().min(1)]
        };
        for objection in objections {
            ui.indented("        ", &yellow(format!("{}: {}", objection.who, objection.reason)));
        }
    }
    if shown < plan.rules.len() {
        ui.line(&dim(format!(
            "        and {} more, `--why` shows them all",
            plan.rules.len() - shown
        )));
    }
    ui.blank();
    summarize(ui, plan, helpers);
}

/// One sentence that says whether the plan is any good.
fn summarize(ui: &Ui, plan: &Plan, helpers: usize) {
    let agreed = plan.agreed().len();
    if agreed == 0 {
        let why = match helpers {
            0 | 1 => "Two helpers have to agree on a rule, and there was only one voice",
            _ => "No two helpers agree on a rule",
        };
        ui.mark(Mark::Open, &format!("{why}. To use some of them anyway, pick them by number, for example with `cavalry review --only 1,2 --apply`"));
        return;
    }
    let all = &plan.agreed;
    let visitors = match all.normal_hits {
        0 => format!("none of the {} normal ones", thousands(all.normal_total)),
        n => format!("{} of {} normal ones", thousands(n), thousands(all.normal_total)),
    };
    let hostile = match all.attack_hits == all.attack_total {
        true => format!("all {}", thousands(all.attack_total)),
        false => format!("{} of {}", thousands(all.attack_hits), thousands(all.attack_total)),
    };
    let sentence = format!(
        "{} by {helpers} helpers would have stopped {hostile} hostile requests in your log, and {visitors}.",
        count(agreed, "rule agreed", "rules agreed"),
    );
    ui.mark(Mark::Done, &sentence);
}

fn mark(standing: Standing) -> Mark {
    match standing {
        Standing::Agreed => Mark::Done,
        Standing::Single => Mark::Open,
        Standing::Risky => Mark::Caution,
        Standing::Refused => Mark::Bad,
    }
}

fn voices(rule: &Rule) -> String {
    let votes = rule.votes.len();
    match rule.standing {
        Standing::Agreed => green(format!("{votes} agree")),
        Standing::Refused => red("refused"),
        Standing::Risky => yellow("risky"),
        Standing::Single => format!("only {votes}"),
    }
}

/// Where the report went, relative to home if possible.
pub fn show_saved(app: &App, path: &Path) {
    app.ui.blank();
    let shown = std::env::home_dir()
        .and_then(|home| path.strip_prefix(home).ok().map(|p| Path::new("~").join(p)))
        .unwrap_or_else(|| path.to_owned());
    app.ui.row("Saved", shown.display());
}
