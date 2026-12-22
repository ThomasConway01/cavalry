// Written by Thomas Conway
//! `cavalry simulate`

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::App;
use super::apply::{ApplyArgs, offer};
use super::engine::{EngineArgs, Kind, Prepared, prepare};
use super::plan;
use super::review::Printed;
use super::sos::{RescueView, explain_alone};
use crate::bundle::Trigger;
use crate::crypto::{Keyring, Secret};
use crate::defence::respond;
use crate::hardware::Hardware;
use crate::helper::{Event, Helper};
use crate::link::{Address, Member};
use crate::logs::analyze::{Context, analyze};
use crate::logs::detect::Detector;
use crate::logs::parse::parse;
use crate::logs::synthetic::attack_log;
use crate::logs::{discover, tail::read_end};
use crate::ollama::Ollama;
use crate::relay::{Admission, Relay, Settings};
use crate::rescue::Limits;
use crate::text::list;
use crate::ui::{Mark, command, pad};
use crate::watch::EVIDENCE_LINES;

/// Machines of a small swarm, with the size of their GPUs. The relay gives the
/// heavier roles to the larger ones.
const MACHINES: [(&str, u64); 6] = [
    ("gaming-pc", 12),
    ("mac-studio", 48),
    ("old-laptop", 0),
    ("workstation", 24),
    ("office-pc", 8),
    ("home-server", 16),
];
const LOG_SECONDS: u64 = 120;

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry simulate                        a shop under attack, defended by three helpers
  cavalry simulate --helpers 5
  cavalry simulate --engine ollama        with a real model, downloads it if needed
  cavalry simulate --log access.log       your own log

A relay, the helpers and the attacked machine all run inside this one program and
talk over real sockets. Nothing leaves this machine and nothing on it changes.")]
pub struct Args {
    /// How many machines help
    #[arg(long, value_name = "N", default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=6))]
    helpers: u8,
    /// Use this log instead of the built-in attack
    #[arg(long, value_name = "FILE")]
    log: Option<PathBuf>,
    /// Show every rule, and why each helper is for or against it
    #[arg(long)]
    why: bool,
    #[command(flatten)]
    engine: EngineArgs,
    #[command(flatten)]
    apply: ApplyArgs,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    ui.title("Cavalry simulate", "an attack, played on this machine only");
    let engine = match args.engine.engine {
        None if args.engine.model.is_none() && !has_fast_model(app, &args.engine).await => {
            ui.row("Engine", "built-in rules. Try a real model with `--engine ollama`");
            Prepared::rules()
        }
        _ => prepare(app, &args.engine).await?,
    };

    // A whole swarm inside this process, over real sockets.
    let secret = Secret::generate()?;
    let settings = Settings {
        listen: "127.0.0.1:0".parse()?,
        admission: Admission::Swarm(secret.swarm()),
        keys: Keyring::generate(None)?,
        tls: None,
        stats: None,
    };
    let relay = Relay::bind(settings, unbounded_channel().0).await?;
    let address: Address = relay.address()?.to_string().parse()?;
    ui.row("Relay", format!("{address}, only reachable from this machine"));
    let relay = tokio::spawn(relay.run());

    let is_model = engine.tier_gb > 0 || args.engine.engine == Some(Kind::Ollama);
    let machines = &MACHINES[..usize::from(args.helpers)];
    let mut helpers = Vec::new();
    for (name, tier_gb) in machines {
        let helper = Helper {
            member: member(&address, name, &secret)?,
            engine: engine.engine.clone(),
            tier_gb: *tier_gb,
        };
        let (events, inbox) = unbounded_channel();
        let task = tokio::spawn(async move { helper.run(events).await });
        connected(inbox).await?;
        helpers.push(task);
    }
    let names: Vec<String> = machines.iter().map(|(name, _)| (*name).to_owned()).collect();
    ui.row("Helpers", list(&names));

    let (text, logs) = match &args.log {
        Some(path) => {
            let text = read_end(path, 64 << 20)
                .with_context(|| format!("could not read {}", path.display()))?;
            (text, vec![path.clone()])
        }
        None => (attack_log(LOG_SECONDS), vec![PathBuf::from("/var/log/nginx/access.log")]),
    };
    ui.row("Attacked", "shop-01, an online shop with a login page");
    if let Some((second, reasons)) = first_alarm(app, &text) {
        ui.row("Alarm", format!("after {second}s, {reasons}"));
    }
    let analysis = analyze(&text);
    let context = Context {
        node: "shop-01".into(),
        trigger: Trigger::Simulation,
        stack: discover::stack(&logs, analysis.behind_cloudflare()),
        note: None,
    };
    let incident = analysis.bundle(context, EVIDENCE_LINES)?;
    plan::show_log(ui, &analysis, &incident);
    plan::show_redactions(ui, &incident);
    ui.blank();

    let mut view = RescueView::new(ui);
    let victim = member(&address, "shop-01", &secret)?;
    let limits =
        Limits { total: Duration::from_secs(if is_model { 900 } else { 30 }), ..Limits::default() };
    let rails = app.guardrails();
    let response =
        respond(&analysis, incident, Some(&victim), &rails, limits, |r, t| view.show(r, t)).await?;
    let report = response.report;
    report.save(&app.home)?;
    if report.helpers.is_empty() {
        explain_alone(ui, true, response.problem.as_ref());
    }
    helpers.iter().for_each(|task| task.abort());
    relay.abort();

    plan::show(ui, &report, args.why);
    let rules_for = offer(app, &report, &args.apply).await?;
    ui.blank();
    ui.mark(
        Mark::Done,
        "That was a simulation. Nothing was changed and nothing left this machine.",
    );
    ui.blank();
    for (what, how) in [
        ("The rules for Cloudflare", "cavalry review --target cloudflare"),
        ("Why each rule", "cavalry review --why"),
        ("Start a real swarm", "cavalry relay"),
        ("Watch your own logs", "cavalry watch"),
    ] {
        ui.line(&format!("{} {}", pad(what, 25), command(how)));
    }
    ui.blank();
    ui.json(&Printed { report: &report, rules_for });
    Ok(())
}

/// A demo should start at once, so a model is only used when it is already
/// here and there is a GPU to run it.
async fn has_fast_model(app: &App, args: &EngineArgs) -> bool {
    let Ok(ollama) = Ollama::from_env() else { return false };
    if ollama.version().await.is_err() {
        return false;
    }
    let hardware = Hardware::detect().await;
    let Ok((name, _)) = super::engine::choose(app, args, hardware.budget(), &ollama).await else {
        return false;
    };
    !hardware.gpus.is_empty() && ollama.find(&name).await.is_ok_and(|model| model.is_some())
}

fn member(address: &Address, name: &str, secret: &Secret) -> Result<Member> {
    let keys = Arc::new(Keyring::generate(Some(secret.clone()))?);
    Ok(Member {
        address: address.clone(),
        keys,
        name: name.into(),
        known: None,
        may_share: false,
        may_count: false,
    })
}

/// Waits until a helper is ready for work.
async fn connected(mut events: UnboundedReceiver<Event>) -> Result<()> {
    let wait = async {
        while let Some(event) = events.recv().await {
            if matches!(event, Event::Connected { .. }) {
                return true;
            }
        }
        false
    };
    let ready = tokio::time::timeout(Duration::from_secs(10), wait).await;
    anyhow::ensure!(ready.unwrap_or(false), "a helper could not connect to the relay");
    Ok(())
}

/// Runs the watcher's detector over the log, with the log's own clock.
fn first_alarm(app: &App, text: &str) -> Option<(u64, String)> {
    let mut lines = text.lines().filter_map(parse).filter(|line| line.time.is_some()).peekable();
    let start = lines.peek()?.time?;
    let mut detector = Detector::new(app.config.thresholds.clone(), 0);
    let mut last = 0;
    for line in lines {
        let now = line.time?.saturating_sub(start).max(0) as u64;
        if now > last {
            last = now;
            if let Some(alarm) = detector.check(now) {
                return Some((now, alarm.to_string()));
            }
        }
        detector.observe(&line, now);
    }
    None
}
