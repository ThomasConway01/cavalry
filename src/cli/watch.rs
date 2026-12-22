// Written by Thomas Conway
//! `cavalry watch`

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;

use super::App;
use super::sos::find_logs;
use super::swarm::SwarmArgs;
use super::update::{Updates, Work};
use crate::background;
use crate::defence::Response;
use crate::link::Member;
use crate::logs::detect::Thresholds;
use crate::logs::discover;
use crate::notify;
use crate::rescue::Limits;
use crate::safety::Guardrails;
use crate::text::{count, list};
use crate::ui::{Mark, capitalized};
use crate::watch::{self, Event, Settings, Source};

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry watch                           logs in the usual places
  cavalry watch --public                  call the public swarm, if you have none
  cavalry watch --background              keep watching after you log out
  docker logs --follow web | cavalry watch --log -

It never changes this machine. It saves a plan, and `cavalry review` applies it.
`cavalry auto --on` does that by itself.")]
pub struct Args {
    #[command(flatten)]
    pub watch: WatchArgs,
    #[command(flatten)]
    swarm: SwarmArgs,
    /// Keep running in the background
    #[arg(long)]
    background: bool,
}

#[derive(clap::Args, Default)]
pub struct WatchArgs {
    /// A log file, or - for standard input [default: logs in the usual places]
    #[arg(long, value_name = "FILE")]
    pub log: Vec<PathBuf>,
    /// Seconds that the limits below are counted over
    #[arg(long, value_name = "SECONDS")]
    window: Option<u64>,
    /// Failed logins that raise the alarm
    #[arg(long, value_name = "N")]
    auth_failures: Option<u32>,
    /// Requests with an injection, traversal or similar that raise the alarm
    #[arg(long, value_name = "N")]
    payloads: Option<u32>,
    /// Responses with a 4xx status that raise the alarm
    #[arg(long, value_name = "N")]
    client_errors: Option<u32>,
    /// Responses with a 5xx status that raise the alarm
    #[arg(long, value_name = "N")]
    server_errors: Option<u32>,
    /// Requests from one address that raise the alarm
    #[arg(long, value_name = "N")]
    per_client: Option<u32>,
    /// Seconds of quiet after an alarm
    #[arg(long, value_name = "SECONDS")]
    cooldown: Option<u64>,
}

impl WatchArgs {
    fn thresholds(&self, configured: &Thresholds) -> Thresholds {
        Thresholds {
            window_secs: self.window.unwrap_or(configured.window_secs),
            client_errors: self.client_errors.unwrap_or(configured.client_errors),
            server_errors: self.server_errors.unwrap_or(configured.server_errors),
            auth_failures: self.auth_failures.unwrap_or(configured.auth_failures),
            payloads: self.payloads.unwrap_or(configured.payloads),
            per_client: self.per_client.unwrap_or(configured.per_client),
            cooldown_secs: self.cooldown.unwrap_or(configured.cooldown_secs),
        }
    }
}

/// A watcher that is ready to run.
pub struct Prepared {
    sources: Vec<Source>,
    thresholds: Thresholds,
    settings: Settings,
}

impl Prepared {
    pub fn logs(&self) -> String {
        let paths = self.settings.logs.iter().map(|path| match path.as_os_str() == "-" {
            true => "standard input".to_owned(),
            false => path.display().to_string(),
        });
        list(&paths.collect::<Vec<_>>())
    }

    pub async fn run(self, events: tokio::sync::mpsc::UnboundedSender<Event>) {
        watch::run(self.sources, self.thresholds, self.settings, events).await;
    }
}

pub fn prepare(
    app: &App,
    args: &WatchArgs,
    member: Option<Member>,
    node: String,
) -> Result<Prepared> {
    let logs = find_logs(app, &args.log)?;
    let open = |path: &PathBuf| match path.as_os_str() == "-" {
        true => Ok(Source::stdin()),
        false => Source::open(path.clone()),
    };
    Ok(Prepared {
        sources: logs.iter().map(open).collect::<Result<_>>()?,
        thresholds: args.thresholds(&app.config.thresholds),
        settings: Settings {
            node,
            logs,
            member,
            rails: app.guardrails(),
            // An attack is no time to give up early on a relay that restarts.
            limits: Limits { relay: Duration::from_secs(30), ..Limits::default() },
            is_urgent: false,
        },
    })
}

/// How the journal shows up among the logs. The name tells what writes it.
const SSH_JOURNAL: &str = "the journal of sshd";

/// True when sshd leaves its trace only in the journal.
fn needs_journal(logs: &[PathBuf]) -> bool {
    cfg!(target_os = "linux")
        && std::path::Path::new("/run/systemd/journal").exists()
        && !logs.iter().any(|path| discover::service_of(path) == Some("ssh"))
}

/// The logs that auto mode follows, for a person to read.
pub fn own_logs(app: &App) -> Option<Vec<String>> {
    let logs = find_logs(app, &[]).unwrap_or_default();
    let journal = needs_journal(&logs).then(|| SSH_JOURNAL.to_owned());
    let names: Vec<String> =
        logs.iter().map(|path| path.display().to_string()).chain(journal).collect();
    (!names.is_empty()).then_some(names)
}

/// Everything there is to watch, for auto mode. `None` if that is nothing.
pub fn prepare_auto(
    app: &App,
    member: Option<Member>,
    node: String,
    rails: Guardrails,
) -> Option<Prepared> {
    let mut prepared = prepare(app, &WatchArgs::default(), member.clone(), node.clone())
        .unwrap_or_else(|_| Prepared {
            sources: Vec::new(),
            thresholds: app.config.thresholds.clone(),
            settings: Settings {
                node,
                logs: Vec::new(),
                member,
                rails: Guardrails::default(),
                limits: Limits { relay: Duration::from_secs(30), ..Limits::default() },
                is_urgent: true,
            },
        });
    (prepared.settings.rails, prepared.settings.is_urgent) = (rails, true);
    #[cfg(target_os = "linux")]
    if needs_journal(&prepared.settings.logs)
        && let Some(journal) = Source::ssh_journal()
    {
        prepared.sources.push(journal);
        prepared.settings.logs.push(SSH_JOURNAL.into());
    }
    (!prepared.sources.is_empty()).then_some(prepared)
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    ui.title("Cavalry watch", "call the swarm when an attack starts");
    let question =
        "When an attack starts, ask the public swarm? Strangers can read the redacted log";
    let member = app.ask_before_sharing(app.member(&args.swarm)?, &args.swarm, question)?;
    let node = match &member {
        Some(member) => member.name.clone(),
        None => app.node_name(args.swarm.name.as_deref()),
    };
    let prepared = prepare(app, &args.watch, member.clone(), node)?;
    if args.background && !background::is_detached() {
        if let Some(member) = &member {
            app.remember(member)?;
        }
        let secret = member.as_ref().and_then(|m| m.keys.secret());
        let record = background::launch(&app.home, "watch", secret)?;
        return super::background::announce(app, &record);
    }

    ui.row("Logs", prepared.logs());
    match &member {
        Some(member) => {
            // A typo in the address should show up now, not during an attack.
            let helpers = member.connect(None).await?.welcome.helpers;
            app.remember(member)?;
            ui.row("Relay", &member.address);
            ui.row("Swarm", count(helpers, "helper is ready", "helpers are ready"));
            app.check_privacy(member);
        }
        None => ui.row("Swarm", "none, this machine will make plans alone. See `--public`"),
    }
    ui.blank();
    let _running = background::ready(&app.home, &format!("watches {}", prepared.logs()))?;
    let details = json!({ "logs": prepared.logs() });
    ui.event("watching", details, Mark::Done, &super::until_stopped("Watching", "stop"));

    let (events, mut inbox) = unbounded_channel();
    let mut work = std::pin::pin!(prepared.run(events));
    let mut is_done = false;
    let mut updates = Updates::new(app);
    let mut attacks = Work::default();
    loop {
        tokio::select! {
            () = &mut work, if !is_done => is_done = true,
            event = inbox.recv() => match event {
                Some(event) => {
                    note(&mut attacks, &event);
                    show(app, event, member.is_some()).await?;
                }
                None => return Ok(()), // standard input ended
            },
            () = updates.wait() => {
                let secret = member.as_ref().and_then(|m| m.keys.secret());
                updates.restart(attacks.is_quiet(), secret).await;
            }
            () = super::shutdown() => return Ok(()),
        }
    }
}

/// Remembers whether an attack still waits for its plan.
pub fn note(attacks: &mut Work, event: &Event) {
    match event {
        Event::Alarm(_) => attacks.starts(),
        Event::Answered(_) | Event::Failed(_) => attacks.ends(),
        Event::Urgent { .. } => {}
    }
}

/// Prints what the watcher found, saves the plan and notifies the person.
pub async fn show(app: &App, event: Event, has_swarm: bool) -> Result<()> {
    let ui = &app.ui;
    match event {
        Event::Alarm(alarm) => {
            let next = if has_swarm { "Calling the swarm" } else { "Making a plan" };
            let details = json!({ "reasons": alarm.reasons, "window_secs": alarm.window_secs });
            ui.event("alarm", details, Mark::Attack, &format!("Under attack, {alarm}. {next}"));
            app.notify("This machine is under attack", &alarm.to_string()).await;
        }
        Event::Answered(response) => {
            let Response { report, problem } = *response;
            let path = report.save(&app.home)?;
            if let Some(problem) = problem {
                let text = format!("{problem:#}. The plan comes from this machine alone");
                ui.event("alone", json!({ "problem": problem.to_string() }), Mark::Caution, &text);
            }
            let plan = &report.plan;
            let agreed = plan.agreed().len();
            let headline = report.incident.headline();
            let rules = match agreed {
                0 => count(plan.rules.len(), "rule to look at", "rules to look at"),
                n => count(n, "agreed rule", "agreed rules"),
            };
            let details = json!({
                "incident_id": report.id(),
                "headline": headline,
                "helpers": report.helpers.len(),
                "agreed_rules": agreed,
                "rules": plan.rules.len(),
                "report": path,
            });
            let headline = capitalized(&headline);
            let text = format!("{headline}. {rules}, see `cavalry review {}`", report.id());
            ui.event("plan", details, Mark::Done, &text);
            app.notify(&format!("A plan is ready, {rules}"), "Look at it with: cavalry review")
                .await;
        }
        Event::Urgent { .. } => {} // auto mode takes care of these
        Event::Failed(error) => {
            let text = format!("{error:#}");
            ui.event("failed", json!({ "error": text }), Mark::Bad, &text);
        }
    }
    Ok(())
}

impl App {
    /// Shows a desktop notification, unless the person does not want any.
    pub async fn notify(&self, title: &str, text: &str) {
        if self.config.notifications {
            notify::show(title, text).await;
        }
    }
}
