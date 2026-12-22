// Written by Thomas Conway
//! `cavalry join`

use std::collections::HashSet;

use anyhow::Result;
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;

use super::App;
use super::engine::{EngineArgs, prepare};
use super::swarm::{SwarmArgs, join_command};
use super::update::{Updates, Work};
use super::watch::{self, WatchArgs};
use crate::background;
use crate::bundle::IncidentId;
use crate::clock;
use crate::crypto::Secret;
use crate::helper::{Event, Helper};
use crate::link::{Address, Member};
use crate::logs::discover;
use crate::text::count;
use crate::ui::{Mark, command};

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry join                            the swarm of last time, or the public one
  cavalry join --private                  start a swarm for your own machines
  cavalry join --secret cav_...           join that swarm with another machine
  cavalry join --watch --background       help others, and call them when attacked

Helpers only read redacted logs and send back typed proposals. They cannot run
anything on the machine they help, and nobody can run anything on yours.")]
pub struct Args {
    /// Where the swarm meets [default: the relay of the last join, or relay.cavalry.run]
    #[arg(env = "CAVALRY_RELAY", value_name = "ADDRESS")]
    relay: Option<Address>,
    /// The secret of the swarm [default: the one of the last join]
    #[arg(long, env = "CAVALRY_SECRET", value_name = "SECRET", hide_env_values = true)]
    secret: Option<Secret>,
    /// The name other people see [default: the name of this machine, or a neutral one in public]
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Start a private swarm, which only machines with its new secret can join
    #[arg(long, conflicts_with_all = ["secret", "public"])]
    private: bool,
    /// Join the public swarm. With --watch, strangers can read your redacted logs
    #[arg(long)]
    public: bool,
    #[command(flatten)]
    engine: EngineArgs,
    /// Also watch the logs of this machine, and call for help when needed
    #[arg(long)]
    watch: bool,
    #[command(flatten, next_help_heading = "With --watch")]
    watch_args: WatchArgs,
    /// Keep running in the background
    #[arg(long)]
    background: bool,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    ui.title("Cavalry join", "help others with this machine");
    let swarm =
        SwarmArgs { relay: args.relay, secret: args.secret, name: args.name, public: args.public };
    let mut member = app.member_to_be(&swarm, args.private)?;
    let mut caller = None;
    if args.watch {
        let question = "When this machine is attacked, may strangers read its redacted log?";
        caller = app.ask_before_sharing(Some(member.clone()), &swarm, question)?;
        member.may_share = caller.as_ref().is_some_and(|caller| caller.may_share);
    }
    let prepared = prepare(app, &args.engine).await?;
    ui.row("Relay", &member.address);
    // A wrong secret should show up here, not in the log of a hidden process,
    // which does not have to test the connection again.
    if !background::is_detached() {
        member.connect(None).await?;
        app.remember(&member)?;
        app.check_privacy(&member);
    }
    if args.private
        && let Some(secret) = member.keys.secret()
    {
        ui.blank();
        ui.text("This is a new swarm. On your other machines, run");
        ui.blank();
        ui.line(&format!("  {}", command(join_command(&member.address, Some(secret)))));
        ui.blank();
    }

    let watcher = match args.watch {
        true => Some(watch::prepare(app, &args.watch_args, caller, member.name.clone())?),
        false => None,
    };
    if args.background && !background::is_detached() {
        let record = background::launch(&app.home, "join", member.keys.secret())?;
        return super::background::announce(app, &record);
    }
    if let Some(watcher) = &watcher {
        ui.row("Watching", watcher.logs());
    } else if let Some(found) = discover::logs().first() {
        ui.row(
            "Tip",
            format!("add `--watch` to also protect this machine, {} is here", found.path.display()),
        );
    }
    ui.blank();
    help(app, member, prepared, watcher).await
}

/// Helps until the person stops it or the relay sends this node away.
async fn help(
    app: &App,
    member: Member,
    prepared: super::engine::Prepared,
    watcher: Option<watch::Prepared>,
) -> Result<()> {
    let about = match &watcher {
        Some(watcher) => format!("helps at {} and watches {}", member.address, watcher.logs()),
        None => format!("helps at {}", member.address),
    };
    let secret = member.keys.secret().cloned();
    let helper = Helper { member, engine: prepared.engine, tier_gb: prepared.tier_gb };
    let (events, mut inbox) = unbounded_channel();
    let (alarms, mut alarm_inbox) = unbounded_channel();
    let watching = async {
        match watcher {
            Some(watcher) => watcher.run(alarms).await,
            None => drop(alarms),
        }
        std::future::pending::<()>().await;
    };
    let (mut helping, mut watching) =
        (std::pin::pin!(helper.run(events)), std::pin::pin!(watching));
    let mut running = None;
    let mut helped = HashSet::new();
    let mut updates = Updates::new(app);
    let (mut jobs, mut attacks) = (Work::default(), Work::default());
    loop {
        tokio::select! {
            result = &mut helping => {
                if background::is_detached() {
                    app.notify("Cavalry stopped helping", "See why with: cavalry logs join").await;
                }
                return result;
            }
            () = &mut watching => {}
            Some(event) = inbox.recv() => {
                if running.is_none() && matches!(event, Event::Connected { .. }) {
                    running = Some(background::ready(&app.home, &about)?);
                }
                note(&mut jobs, &event);
                show(app, event, &mut helped).await;
            }
            Some(event) = alarm_inbox.recv() => {
                watch::note(&mut attacks, &event);
                watch::show(app, event, true).await?;
            }
            () = updates.wait() => {
                updates.restart(jobs.is_quiet() && attacks.is_quiet(), secret.as_ref()).await;
            }
            () = super::shutdown() => {
                app.ui.blank();
                app.ui.text(&match helped.len() {
                    0 => "Left the swarm.".to_owned(),
                    n => format!("Left the swarm. You helped with {}.", count(n, "incident", "incidents")),
                });
                app.ui.blank();
                return Ok(());
            }
        }
    }
}

/// Remembers whether there is still work to do.
pub fn note(jobs: &mut Work, event: &Event) {
    match event {
        Event::Started { .. } => jobs.starts(),
        Event::Finished { .. } | Event::Cancelled { .. } => jobs.ends(),
        Event::Lost { .. } => *jobs = Work::default(),
        Event::Connected { .. } => {}
    }
}

pub async fn show(app: &App, event: Event, helped: &mut HashSet<IncidentId>) {
    let ui = &app.ui;
    match event {
        Event::Connected { helpers } => {
            let others = match helpers {
                0 => "You are the first helper".to_owned(),
                n => count(n, "other helper is here", "other helpers are here"),
            };
            let text = super::until_stopped(&format!("Ready. {others}"), "leave");
            ui.event("ready", json!({ "other_helpers": helpers }), Mark::Done, &text);
        }
        Event::Lost { retry_in } => {
            let text = format!("Lost the relay, trying again in {}", clock::human(retry_in));
            ui.event("lost", json!({ "retry_secs": retry_in.as_secs() }), Mark::Caution, &text);
        }
        Event::Started { incident, role } => {
            let headline = incident.headline();
            if helped.insert(incident.incident_id.clone()) {
                let details = json!({
                    "incident_id": incident.incident_id,
                    "node": incident.node,
                    "headline": headline,
                });
                let text = format!("{} is under attack, {headline}", incident.node);
                ui.event("incident", details, Mark::Attack, &text);
                let title = format!("Helping {}", incident.node);
                app.notify(&title, &format!("It is under attack: {headline}")).await;
            }
            let details = json!({ "incident_id": incident.incident_id, "role": role });
            ui.event("working", details, Mark::Waiting, &format!("Working as {role}"));
        }
        Event::Finished { incident_id, role, summary, elapsed } => {
            let details = json!({
                "incident_id": incident_id,
                "role": role,
                "summary": summary,
                "elapsed_ms": elapsed.as_millis() as u64,
            });
            let summary = crate::text::prose(&summary, 200);
            let text = format!("Done as {role} in {}. {summary}", clock::human(elapsed));
            ui.event("finished", details, Mark::Done, &text);
        }
        Event::Cancelled { incident_id, role } => {
            let details = json!({ "incident_id": incident_id, "role": role });
            ui.event("cancelled", details, Mark::Waiting, &format!("No longer needed as {role}"));
        }
    }
}
