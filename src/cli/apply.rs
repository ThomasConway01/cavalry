// Written by Thomas Conway
//! Turns a plan into rules, shows them, and applies them if a person says so.

use anyhow::Result;
use serde::Serialize;

use super::App;
use crate::action::Action;
use crate::apply::{Change, Ledger, Machine, note};
use crate::bundle::{IncidentId, Trigger};
use crate::consensus::{Rule, Standing};
use crate::fail::{Exit, fail};
use crate::render::{Site, Target, nginx, text};
use crate::report::Report;
use crate::text::{count, list};
use crate::ui::{Mark, bold, capitalized, command};

#[derive(clap::Args, Clone, Debug, Default)]
pub struct ApplyArgs {
    /// Show and apply rules for these [default: what this machine runs]
    #[arg(long, value_enum, value_delimiter = ',', value_name = "WHERE")]
    target: Vec<Target>,
    /// Take these rules instead of the agreed ones, for example 1,3,4
    #[arg(long, value_delimiter = ',', value_name = "NUMBERS")]
    only: Vec<usize>,
    /// Apply the rules, after you have seen every step and said yes
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,
    /// Show every step, and change nothing
    #[arg(long)]
    dry_run: bool,
    /// Do not ask before applying agreed rules
    #[arg(long, requires = "apply")]
    yes: bool,
}

/// Rules for one target, for `--json`.
#[derive(Debug, Serialize)]
pub struct Rendered {
    pub target: Target,
    /// How many of the chosen rules this target can express.
    pub rules: usize,
    pub text: String,
    /// What applying it would do here. Empty when it has to be copied by hand.
    pub steps: Vec<String>,
    pub applied: bool,
}

/// Prints the rules as they would be written, and nothing else.
pub async fn print_raw(app: &App, report: &Report, args: &ApplyArgs) -> Result<()> {
    let chosen = choose(report, &args.only)?;
    let site = Site::of(&report.incident);
    let machine = Machine::detect(app.config.nginx_conf.as_deref()).await;
    for target in targets(&machine, report, site, &args.target) {
        let rules = rules_for(target, &chosen);
        if !rules.is_empty() {
            print!("{}", text(target, &rules, site, &note(report.id().as_str())));
        }
    }
    Ok(())
}

fn rules_for(target: Target, chosen: &[&Rule]) -> Vec<Action> {
    let actions = chosen.iter().map(|rule| rule.action.clone());
    actions.filter(|action| target.can_express(action)).collect()
}

/// Shows the rules for every target and asks whether to apply them.
pub async fn offer(app: &App, report: &Report, args: &ApplyArgs) -> Result<Vec<Rendered>> {
    let ui = &app.ui;
    let chosen = choose(report, &args.only)?;
    if args.yes && chosen.iter().any(|rule| rule.standing != Standing::Agreed) {
        return Err(fail("Only agreed rules can be applied without a question")
            .fix("Leave out `--yes` to look at the others and decide")
            .exit(Exit::Usage)
            .into());
    }
    if args.apply && report.incident.trigger == Trigger::Simulation {
        return Err(fail("This incident was a simulation, so its rules are not applied").into());
    }

    let site = Site::of(&report.incident);
    let machine = Machine::detect(app.config.nginx_conf.as_deref()).await;
    let targets = targets(&machine, report, site, &args.target);
    let mut rendered = Vec::new();
    for target in targets {
        let rules = rules_for(target, &chosen);
        if rules.is_empty() {
            continue;
        }
        let id = &report.incident.incident_id;
        let is_real = report.incident.trigger != Trigger::Simulation;
        let change = match is_real && machine.supports(target) {
            true => {
                let ledger = Ledger::load(&app.home.applied())?;
                Some(Change::apply(&machine, &ledger, target, id, &rules, site)?)
            }
            false => None,
        };
        if let Some(problem) = machine.nginx_problem.as_ref().filter(|_| target == Target::Nginx) {
            ui.blank();
            ui.mark(
                Mark::Caution,
                &format!("Cavalry cannot apply rules to nginx here. {}", capitalized(problem)),
            );
        }
        let content = text(target, &rules, site, &note(id.as_str()));
        ui.heading(&format!("For {target}"));
        ui.blank();
        let mut result = Rendered {
            target,
            rules: rules.len(),
            text: content,
            steps: Vec::new(),
            applied: false,
        };
        if let Some(change) = change {
            result.steps = change.steps.iter().map(|step| step.title()).collect();
            result.applied = carry_out(app, &machine, change, &result, id, args).await?;
        } else if ui.code(&result.text) {
            explain_cut(app, id, target);
        }
        rendered.push(result);
    }

    if rendered.is_empty() && !chosen.is_empty() && !args.target.is_empty() {
        let names: Vec<String> = args.target.iter().map(|t| t.to_string()).collect();
        ui.blank();
        ui.mark(Mark::Open, &format!("None of these rules can be written for {}", list(&names)));
    }
    if args.apply && !args.yes && !ui.is_interactive() {
        return Err(fail("Nothing was applied, because nobody could be asked")
            .fix("Add `--yes` to apply agreed rules without a question")
            .into());
    }
    let is_waiting = rendered.iter().any(|r| !r.steps.is_empty() && !r.applied);
    if is_waiting && !args.dry_run && !ui.is_interactive() {
        ui.blank();
        let id = report.id();
        ui.mark(
            Mark::Open,
            &format!("Nothing was changed. To apply this, run `cavalry review {id} --apply`"),
        );
    }
    Ok(rendered)
}

fn explain_cut(app: &App, id: &IncidentId, target: Target) {
    app.ui.blank();
    let command = format!("cavalry review {id} --raw --target {}", target.slug());
    app.ui.text(&format!("Long lines are cut here. `{command}` prints all of it."));
}

/// The rules with these numbers, or all agreed ones.
fn choose<'r>(report: &'r Report, only: &[usize]) -> Result<Vec<&'r Rule>> {
    if only.is_empty() {
        return Ok(report.plan.agreed());
    }
    let pick = |number: &usize| {
        let rule = number.checked_sub(1).and_then(|index| report.plan.rules.get(index));
        let rule =
            rule.ok_or_else(|| fail(format!("There is no rule {number}")).exit(Exit::Usage))?;
        match rule.objection() {
            Some(why) if rule.standing == Standing::Refused => {
                let what = format!("Rule {number} cannot be applied here, {}", why.reason);
                Err(fail(what).exit(Exit::Usage).into())
            }
            _ => Ok(rule),
        }
    };
    only.iter().map(pick).collect()
}

/// Where the rules make sense: what was asked for, what runs here, or at least
/// something to copy.
fn targets(machine: &Machine, report: &Report, site: Site, wanted: &[Target]) -> Vec<Target> {
    if !wanted.is_empty() {
        return wanted.to_vec();
    }
    let stack = &report.incident.stack;
    let runs = |name: &str| stack.iter().any(|s| s == name);
    let mut targets = machine.targets(stack, site);
    if runs("nginx") && !targets.contains(&Target::Nginx) {
        targets.insert(0, Target::Nginx);
    }
    if site.behind_cloudflare {
        targets.push(Target::Cloudflare);
    }
    targets
}

/// Shows exactly what would happen, asks, and does it.
async fn carry_out(
    app: &App,
    machine: &Machine,
    change: Change,
    rendered: &Rendered,
    id: &IncidentId,
    args: &ApplyArgs,
) -> Result<bool> {
    let ui = &app.ui;
    let target = change.target;
    if change.steps.is_empty() {
        ui.mark(Mark::Done, "Rules from another incident do this already");
        if args.apply {
            change.run(|_| ()).await?; // only notes that this incident needs them too
        }
        return Ok(args.apply);
    }
    // Two ledgers for one firewall would undo each other's rules.
    let is_auto = crate::service::is_installed() && !app.home.is_system();
    if is_auto && args.apply {
        return Err(fail("Auto mode looks after the rules on this machine")
            .fix("Turn it off with `cavalry auto --off` to apply rules by hand")
            .into());
    }
    // For most firewalls the commands are the rules.
    let commands: Option<Vec<String>> = change.steps.iter().map(|s| s.plain_command()).collect();
    if let Some(commands) = commands {
        ui.code(&commands.join("\n"));
    } else {
        if ui.code(&rendered.text) {
            explain_cut(app, id, target);
        }
        ui.blank();
        ui.text(if args.dry_run { "Applying this would" } else { "To apply this, Cavalry will" });
        show_steps(app, &change);
    }
    if args.dry_run || is_auto {
        return Ok(false);
    }
    if !args.yes {
        if ui.is_interactive() {
            ui.blank();
        }
        let question = format!("Apply {} to {target}?", count(rendered.rules, "rule", "rules"));
        if !ui.confirm(&question) {
            return Ok(false);
        }
    }
    change.authorise().await?;
    change.run(|_| ()).await?;
    ui.blank();
    ui.mark(Mark::Done, &format!("Applied to {target}. Take it back with `cavalry undo`"));
    if target == Target::Nginx && machine.nginx.as_ref().is_some_and(|n| !n.is_wired) {
        ui.blank();
        ui.text("Attackers now share one request a minute. To turn them away completely, add this line to your server blocks and reload nginx:");
        ui.blank();
        ui.line(&format!("  {}", command(nginx::SERVER_LINE)));
    }
    if target == Target::Iptables {
        ui.text("  These rules last until the next restart.");
    }
    Ok(true)
}

pub fn show_steps(app: &App, change: &Change) {
    for (index, step) in change.steps.iter().enumerate() {
        app.ui.text(&format!("  {} {}", bold(format!("{}.", index + 1)), step.title()));
    }
}
