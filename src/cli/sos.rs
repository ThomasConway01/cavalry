// Written by Thomas Conway
//! `cavalry sos`

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};

use super::apply::{ApplyArgs, offer};
use super::plan;
use super::review::Printed;
use super::swarm::SwarmArgs;
use super::{App, Patience};
use crate::bundle::Trigger;
use crate::clock;
use crate::defence::respond;
use crate::engine::Phase;
use crate::fail::{Exit, fail};
use crate::link::Address;
use crate::logs::analyze::{Context, analyze};
use crate::logs::discover;
use crate::logs::tail::read_end;
use crate::proposal::Role;
use crate::protocol::TaskState;
use crate::rescue::{Limits, Rescue, TaskView};
use crate::text::count;
use crate::ui::{Live, Mark, Ui, dim, pad, pad_left};
use crate::watch::EVIDENCE_LINES;

/// The end of a log is enough to understand an attack that happens now.
const MAX_LOG: u64 = 64 << 20;

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry sos --log /var/log/nginx/access.log
  cavalry sos --public                    ask the public swarm, if you have none
  docker logs --since 10m web | cavalry sos --log -
  cavalry sos --preview                   see exactly what would be shared

Exit codes: 0 done, 5 nobody in the swarm answered and this machine worked alone")]
pub struct Args {
    /// A log file, or - for standard input [default: logs in the usual places]
    #[arg(long, value_name = "FILE")]
    log: Vec<PathBuf>,
    /// Something the helpers should know
    #[arg(long, value_name = "TEXT")]
    note: Option<String>,
    /// Print what would be shared, and send nothing
    #[arg(long)]
    preview: bool,
    /// Ask for help even if the log looks normal
    #[arg(long)]
    force: bool,
    /// How long to wait for answers, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 240)]
    wait: u64,
    /// Show every rule, and why each helper is for or against it
    #[arg(long)]
    why: bool,
    #[command(flatten)]
    swarm: SwarmArgs,
    #[command(flatten)]
    apply: ApplyArgs,
}

pub async fn run(app: &App, args: Args) -> Result<u8> {
    let ui = &app.ui;
    let logs = find_logs(app, &args.log)?;
    let text = read_logs(&logs)?;
    let analysis = analyze(&text);
    let member = app.member(&args.swarm)?;
    // Without a swarm, only the public one could get to see this incident.
    let name = args.swarm.name.as_deref();
    let node = match &member {
        Some(member) => member.name.clone(),
        None => app.member_at(Address::public(), None, name)?.name,
    };
    let context = Context {
        node,
        trigger: Trigger::Manual,
        stack: discover::stack(&logs, analysis.behind_cloudflare()),
        note: args.note.clone(),
    };
    let mut incident = analysis.bundle(context, EVIDENCE_LINES)?;
    if args.preview {
        println!("{}", serde_json::to_string_pretty(&incident)?);
        return Ok(0);
    }

    ui.title("Cavalry sos", "ask the swarm for help");
    let names: Vec<String> = logs.iter().map(|path| path.display().to_string()).collect();
    ui.row(
        "Log",
        names.join(", ").replace("-", if names == ["-"] { "standard input" } else { "-" }),
    );
    plan::show_log(ui, &analysis, &incident);
    if !analysis.is_attack() && !args.force {
        ui.blank();
        if !ui.confirm("Ask for help anyway?") {
            if !ui.is_interactive() {
                ui.mark(Mark::Done, "Nobody was asked. Add `--force` to ask for help anyway");
                ui.blank();
            }
            ui.json(&serde_json::json!({ "attack": false, "stats": incident.stats }));
            return Ok(0);
        }
    }

    let may_ask = member.is_some() || ui.is_interactive();
    if may_ask {
        plan::show_redactions(ui, &incident);
    }
    if let Some(member) = &member {
        ui.row("Relay", &member.address);
        app.check_privacy(member);
    }
    ui.blank();
    let question = "Ask the public swarm? Strangers can read the redacted log";
    let member = app.ask_before_sharing(member, &args.swarm, question)?;
    if member.is_none() {
        incident.node = app.node_name(name);
    }
    let mut view = RescueView::new(ui);
    let limits = Limits { total: Duration::from_secs(args.wait.max(1)), ..Limits::default() };
    let rails = app.guardrails();
    let response =
        respond(&analysis, incident, member.as_ref(), &rails, limits, |r, t| view.show(r, t))
            .await?;
    let report = response.report;
    let saved = report.save(&app.home)?;
    let alone = report.helpers.is_empty();
    match &member {
        _ if alone => explain_alone(ui, member.is_some(), response.problem.as_ref()),
        Some(member) if !member.is_among_strangers() && app.saved_swarm()?.relay.is_none() => {
            app.remember(member)?;
        }
        _ => {}
    }

    plan::show(ui, &report, args.why);
    plan::show_saved(app, &saved);
    let rules_for = offer(app, &report, &args.apply).await?;
    ui.blank();
    ui.json(&Printed { report: &report, rules_for });
    Ok(if alone && member.is_some() { Exit::NoHelp as u8 } else { 0 })
}

/// Says why the plan comes from this machine only.
pub fn explain_alone(ui: &Ui, has_swarm: bool, problem: Option<&anyhow::Error>) {
    match problem {
        Some(problem) => ui.mark(Mark::Caution, &format!("{problem:#}")),
        None if has_swarm => ui.mark(Mark::Caution, "Nobody in the swarm answered"),
        None => ui.mark(Mark::Open, "Nobody was asked. Add `--public` to ask the public swarm"),
    }
    ui.text("  The plan below comes from the built-in rules on this machine alone.");
}

/// The logs that were asked for, configured, or found.
pub fn find_logs(app: &App, given: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if !given.is_empty() {
        return Ok(given.to_vec());
    }
    if !app.config.logs.is_empty() {
        return Ok(app.config.logs.clone());
    }
    let found: Vec<PathBuf> = discover::logs().into_iter().map(|f| f.path).collect();
    if !found.is_empty() {
        return Ok(found);
    }
    let error = match discover::unreadable_logs().first() {
        Some(found) => {
            fail(format!("{} exists, but it needs more rights to read", found.path.display()))
                .fix("Run the command again with `sudo`, or as administrator on Windows")
        }
        None => fail("There is no log in the usual places"),
    };
    Err(error.fix("Name one with `--log /path/to/access.log`").exit(Exit::Usage).into())
}

fn read_logs(paths: &[PathBuf]) -> Result<String> {
    let mut text = String::new();
    for path in paths {
        let part = if path.as_os_str() == "-" {
            let mut bytes = Vec::new();
            std::io::stdin().lock().take(MAX_LOG).read_to_end(&mut bytes)?;
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            read_end(path, MAX_LOG / paths.len() as u64)
                .with_context(|| format!("could not read {}", path.display()))?
        };
        text.push_str(&part);
        if !text.ends_with('\n') {
            text.push('\n');
        }
    }
    Ok(text)
}

/// Shows who works on what, in place on a terminal and as events elsewhere.
pub struct RescueView {
    ui: Ui,
    live: Live,
    patience: Patience,
    /// How far each task was when it was last printed.
    printed: HashMap<u64, u8>,
}

impl RescueView {
    pub fn new(ui: &Ui) -> Self {
        RescueView {
            ui: ui.clone(),
            live: ui.live(),
            patience: Patience::new(),
            printed: HashMap::new(),
        }
    }

    /// Returns false once the person does not want to wait any longer.
    pub fn show(&mut self, rescue: &Rescue, elapsed: Duration) -> bool {
        if self.live.is_live() {
            self.live.draw(&lines(rescue, elapsed));
        } else {
            self.print_changes(rescue);
        }
        !self.patience.is_over()
    }

    fn print_changes(&mut self, rescue: &Rescue) {
        for (id, task) in &rescue.tasks {
            let (stage, mark) = match &task.state {
                TaskState::Assigned | TaskState::Working(_) => (1, Mark::Waiting),
                TaskState::Done => (2, Mark::Done),
                TaskState::Failed(_) | TaskState::Moved => (2, Mark::Bad),
            };
            // The state can arrive a moment before the summary.
            if stage == 2 && task.state == TaskState::Done && task.summary.is_none() {
                continue;
            }
            if self.printed.insert(*id, stage) != Some(stage) && !self.ui.is_json() {
                let text = format!("{}, {}: {}", task.peer.name, task.role, state(task));
                self.ui.event("task", serde_json::Value::Null, mark, &text);
            }
        }
    }
}

fn state(task: &TaskView) -> String {
    match &task.state {
        TaskState::Assigned => "starting".into(),
        TaskState::Working(Phase::Reading) => "reading".into(),
        TaskState::Working(Phase::Writing(tokens)) => {
            format!("writing, {}", count(*tokens as usize, "token", "tokens"))
        }
        TaskState::Done => task.summary.clone().unwrap_or_else(|| "done".into()),
        TaskState::Failed(reason) => format!("gave up, {reason}"),
        TaskState::Moved => "moved on".into(),
    }
}

fn lines(rescue: &Rescue, elapsed: Duration) -> Vec<String> {
    const ORDER: [Role; 4] =
        [Role::IocExtractor, Role::AttackAnalyst, Role::MitigationDrafter, Role::FpVerifier];
    let mut lines = vec![match rescue.helpers {
        0 => format!("{} Calling the swarm", Mark::busy(elapsed).paint()),
        n => {
            let hint = "Ctrl-C to stop waiting and use what is there";
            let is_busy = rescue.tasks.values().any(|t| t.ended.is_none());
            let hint =
                if is_busy && elapsed > Duration::from_secs(3) { dim(hint) } else { String::new() };
            format!("Help is here, {}  {hint}", count(n, "helper", "helpers"))
        }
    }];
    if rescue.tasks.is_empty() {
        return lines;
    }
    let names = rescue.tasks.values().map(|t| t.peer.name.chars().count());
    let width = names.max().unwrap_or(0).clamp(4, 18);
    for role in ORDER {
        let tasks: Vec<&TaskView> = rescue.tasks.values().filter(|t| t.role == role).collect();
        for task in &tasks {
            let mark = match task.state {
                TaskState::Done => Mark::Done,
                TaskState::Failed(_) => Mark::Bad,
                _ => Mark::busy(elapsed),
            };
            let time = task.ended.unwrap_or(elapsed).saturating_sub(task.started);
            lines.push(format!(
                "{} {}  {}  {}  {}",
                mark.paint(),
                pad(role.title(), 20),
                pad(&console::truncate_str(&task.peer.name, width, "…"), width),
                pad_left(&dim(clock::human(time)), 7),
                state(task)
            ));
        }
        if tasks.is_empty() {
            let why =
                if role == Role::FpVerifier { "waits for rules" } else { "waits for a helper" };
            lines.push(format!(
                "{} {}  {}",
                Mark::Waiting.paint(),
                pad(role.title(), 20),
                dim(why)
            ));
        }
    }
    lines
}
