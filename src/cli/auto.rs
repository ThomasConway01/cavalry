// Written by Thomas Conway
//! `cavalry auto`

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;
use tokio::time::Instant;

use super::engine::{EngineArgs, Prepared, choose, prepare};
use super::swarm::SwarmArgs;
use super::update::{Updates, Work};
use super::{App, join, watch};
use crate::apply::{self, Ledger, Machine};
use crate::auto::{Defender, State, is_over, shared_blocks};
use crate::background;
use crate::bundle::{IncidentBundle, IncidentId};
use crate::config::{Config, Swarm};
use crate::crypto::Keyring;
use crate::fail::fail;
use crate::hardware::Hardware;
use crate::helper::{Event, Helper};
use crate::home::{Home, create_private_dir, write_private};
use crate::link::{Member, OpenError};
use crate::ollama::Ollama;
use crate::render::Site;
use crate::safety::{self, Guardrails};
use crate::service;
use crate::telegram::{Bot, Digest, Messenger};
use crate::text::count;
use crate::ui::Mark;
use crate::watch::Event as Watched;

const NAME: &str = "auto";
const MINUTE: Duration = Duration::from_secs(60);

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry auto --on                       from now on, and after every restart
  cavalry auto --on --public              let the public swarm help, without a question
  cavalry auto                            is it on, and what did it do
  cavalry auto --off                      stop, and take back every rule

While it is on, this machine helps others. When it is attacked itself, it blocks
the attackers at once, calls the swarm, and puts the agreed rules in place. Nobody
is asked, so every rule ends after 24 hours. Addresses in `never_block` are never
blocked. It needs root, and does not work on Windows yet.")]
pub struct Args {
    /// Help and defend without asking, from now on
    #[arg(long, conflicts_with_all = ["off", "run"])]
    on: bool,
    /// Stop that, and take back every rule
    #[arg(long, conflicts_with = "run")]
    off: bool,
    /// Do the work in this process. The service of the system calls this
    #[arg(long)]
    run: bool,
    /// Call the public swarm when attacked. Strangers can read your redacted logs
    #[arg(long, requires = "on")]
    public: bool,
    /// Set up messages through another Telegram bot, or none
    #[arg(long, requires = "on")]
    telegram: bool,
    /// The folder with the settings of the person who asked for it
    #[arg(long, hide = true, requires = "on")]
    from: Option<PathBuf>,
    /// Where that person is logged in from
    #[arg(long, hide = true, requires = "on")]
    protect: Option<IpAddr>,
}

pub async fn run(app: &App, args: Args) -> Result<u8> {
    match (args.on, args.off, args.run) {
        (true, ..) => turn_on(app, args).await,
        (_, true, _) => turn_off(app).await,
        (.., true) => serve(app).await.map(|()| 0),
        _ => status(app).map(|()| 0),
    }
}

fn status(app: &App) -> Result<()> {
    let ui = &app.ui;
    let is_on = service::is_installed();
    ui.title("Cavalry auto", "help others and defend this machine, without asking");
    let mut active = None;
    if !is_on && !service::IS_SUPPORTED {
        ui.mark(Mark::Open, "Auto mode is off. It does not work on Windows yet");
    } else if !is_on {
        ui.mark(Mark::Open, "Auto mode is off. Turn it on with `cavalry auto --on`");
    } else if app.home.is_system() {
        let record = background::find(&app.home, NAME);
        match &record {
            Some(record) => ui.mark(Mark::Done, &format!("Auto mode is on, it {}", record.about)),
            None => ui.mark(Mark::Bad, "Auto mode is on, but it does not run right now"),
        }
        let rules = Ledger::load(&app.home.applied())?.entries.iter().map(|e| e.rules.len()).sum();
        ui.mark(Mark::Done, &format!("{} active", count(rules, "rule is", "rules are")));
        active = Some(rules);
        ui.blank();
        ui.row("Details", "`cavalry status`");
        ui.row("Follow it", "`cavalry logs auto --follow`");
        ui.row("Turn it off", "`cavalry auto --off`");
    } else {
        let more = if cfg!(windows) {
            "See more in a terminal that runs as administrator"
        } else {
            "See more with `sudo cavalry auto`"
        };
        ui.mark(Mark::Done, &format!("Auto mode is on. {more}"));
    }
    ui.blank();
    ui.json(&json!({ "on": is_on, "active_rules": active }));
    Ok(())
}

/// Runs the same command again with all rights. `None` if this process has them.
async fn with_all_rights(app: &App, args: Vec<String>) -> Result<Option<u8>> {
    if apply::is_root().await {
        return Ok(None);
    }
    if cfg!(windows) {
        return Err(fail("Auto mode changes the firewall, which needs administrator rights")
            .fix("Open the terminal with \"Run as administrator\" and repeat the command")
            .into());
    }
    let mut command = tokio::process::Command::new("sudo");
    if app.ui.is_interactive() {
        app.ui.text("This needs root. Your system may ask for your password.");
    } else {
        command.arg("-n");
    }
    command.arg(std::env::current_exe()?).arg("auto").args(args);
    if app.ui.is_json() {
        command.arg("--json");
    }
    let status = command.status().await.map_err(|_| {
        fail("This needs root, and there is no sudo here").fix("Run the command again as root")
    })?;
    Ok(Some(status.code().and_then(|code| u8::try_from(code).ok()).unwrap_or(1)))
}

async fn turn_on(app: &App, args: Args) -> Result<u8> {
    service::check()?;
    let from = args.from.clone().unwrap_or_else(|| app.home.root().to_owned());
    let protect = match args.protect.or_else(safety::ssh_session) {
        Some(ip) => Some(ip),
        None => session_of_sudo().await,
    };
    let mut again = vec!["--on".to_owned(), "--from".into(), from.display().to_string()];
    again.extend(args.public.then(|| "--public".to_owned()));
    again.extend(args.telegram.then(|| "--telegram".to_owned()));
    again.extend(protect.iter().flat_map(|ip| ["--protect".to_owned(), ip.to_string()]));
    if let Some(code) = with_all_rights(app, again).await? {
        return Ok(code);
    }

    let ui = &app.ui;
    ui.title("Cavalry auto", "help others and defend this machine, without asking");
    let (theirs, home) = (Home::at(from), Home::system());
    if theirs.root() != home.root() {
        check_ledger(&theirs)?;
    }
    let before = State::load(&home).ok();
    create_private_dir(home.root())?;
    create_private_dir(&home.logs())?;
    take_over(&theirs, &home)?;
    let config = Config::load(&home.config())?;
    let new = App { ui: ui.clone(), home, config };

    let swarm = swarm_args(args.public);
    let mut member = new.member_to_be(&swarm, false)?;
    let question = "When this machine is attacked, may strangers in the public swarm read its \
                    redacted log to help?";
    let caller = new.ask_before_sharing(Some(member.clone()), &swarm, question)?;
    member.may_share = caller.is_some();
    ui.row("Relay", &member.address);
    match member.connect(None).await {
        Ok(link) => {
            let helpers = link.welcome.helpers;
            ui.row("Swarm", count(helpers, "helper is ready", "helpers are ready"));
        }
        Err(OpenError::Denied(error)) => return Err(error),
        Err(OpenError::Unreachable(error)) => {
            ui.mark(Mark::Caution, &format!("{error:#}. Auto mode keeps trying"));
        }
    }
    save_swarm(&new, &member)?;
    let has_model = Ollama::from_env()?.version().await.is_ok();
    if has_model {
        prepare(&new, &engine_args()).await?;
    } else {
        ui.row("Engine", "built-in rules. With Ollama running, turn it on again to use a model");
    }
    show_defences(&new).await;
    set_up_telegram(&new, args.telegram).await?;

    let is_copy = service::place_program()? || before.as_ref().is_some_and(|old| old.is_copy);
    let mut protected = before.map(|old| old.protect).unwrap_or_default();
    protected.extend(protect.filter(|ip| !protected.contains(ip)));
    let since = crate::clock::now_rfc3339();
    State { since, protect: protected, has_model, is_copy }.save(&new.home)?;
    if let Some(old) = background::find(&new.home, NAME).filter(|_| cfg!(windows)) {
        background::stop(&new.home, &old)?;
    }
    let started = async {
        service::install(&background::log_path(&new.home, NAME)).await?;
        background::wait_for(&new.home, NAME).await
    };
    if let Err(error) = started.await {
        let _ = service::remove().await;
        let _ = std::fs::remove_file(new.home.auto());
        return Err(error);
    }

    ui.blank();
    ui.mark(Mark::Done, "Auto mode is on, also after a restart");
    ui.blank();
    let sudo = if cfg!(windows) { "" } else { "sudo " };
    ui.row("Follow it", format!("`{sudo}cavalry logs auto --follow`"));
    ui.row("Turn it off", "`cavalry auto --off`");
    for record in background::list(&theirs).iter().filter(|r| ["join", "watch"].contains(&&*r.name))
    {
        let name = &record.name;
        let text = format!(
            "cavalry {name} still runs too. Auto mode does the same, so end it with `cavalry stop {name}`"
        );
        ui.mark(Mark::Caution, &text);
    }
    ui.blank();
    ui.json(&json!({ "on": true, "relay": member.address.to_string(), "calls_swarm": caller.is_some() }));
    Ok(0)
}

fn swarm_args(public: bool) -> SwarmArgs {
    SwarmArgs { relay: None, secret: None, name: None, public }
}

fn engine_args() -> EngineArgs {
    EngineArgs { engine: None, mode: None, model: None }
}

/// sudo hides the address of an SSH session, the system still knows it.
async fn session_of_sudo() -> Option<IpAddr> {
    let line = match cfg!(unix) {
        true => crate::process::read_with_terminal("who", &["-m"]).await?,
        false => return None,
    };
    line.rsplit_once('(')?.1.split(')').next()?.parse().ok()
}

/// Two ledgers for one firewall would undo each other's rules.
fn check_ledger(theirs: &Home) -> Result<()> {
    if Ledger::load(&theirs.applied())?.entries.is_empty() {
        return Ok(());
    }
    Err(fail("There are rules on this machine that you applied by hand")
        .fix("Take them back with `cavalry undo --all`, then turn auto mode on. It adds what is needed")
        .into())
}

/// Copies the settings of the person into the folder of the service, which only
/// root can change.
fn take_over(theirs: &Home, home: &Home) -> Result<()> {
    if theirs.root() == home.root() {
        return Ok(());
    }
    for (from, to) in [
        (theirs.config(), home.config()),
        (theirs.swarm(), home.swarm()),
        (theirs.models(), home.models()),
    ] {
        match std::fs::read(&from) {
            Ok(bytes) => write_private(&to, &bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("could not read {}", from.display())),
        }
    }
    Ok(())
}

fn save_swarm(app: &App, member: &Member) -> Result<()> {
    let swarm = Swarm {
        relay: Some(member.address.to_string()),
        secret: member.keys.secret().cloned(),
        shares_logs: member.may_share && member.is_among_strangers(),
    };
    swarm.save(&app.home.swarm())
}

async fn show_defences(app: &App) {
    let ui = &app.ui;
    match watch::own_logs(app) {
        Some(logs) => ui.row("Watching", crate::text::list(&logs)),
        None => ui.row("Watching", "nothing yet, there is no log in the usual places"),
    }
    let machine = Machine::detect(app.config.nginx_conf.as_deref()).await;
    let places: Vec<String> = [machine.nginx.as_ref().map(|_| "nginx".to_owned())]
        .into_iter()
        .flatten()
        .chain(machine.firewall.map(|target| target.to_string()))
        .collect();
    match places.is_empty() {
        true => ui.mark(
            Mark::Caution,
            "There is no firewall here that Cavalry knows, so it can only help others",
        ),
        false => {
            ui.row("Blocking", format!("{}, for 24 hours each time", crate::text::list(&places)))
        }
    }
}

/// Lets the person name a Telegram bot. Everything else works without one.
async fn set_up_telegram(app: &App, again: bool) -> Result<()> {
    let ui = &app.ui;
    let path = app.home.telegram();
    if let Some(bot) = Bot::load(&path).filter(|_| !again) {
        ui.row("Telegram", format!("@{}. Change it with `cavalry auto --on --telegram`", bot.name));
        return Ok(());
    }
    if !ui.is_interactive() {
        return Ok(());
    }
    ui.blank();
    ui.text("Do you want a message on Telegram when this machine is attacked or helps others? Send /newbot to @BotFather there, and paste the token it gives you.");
    ui.blank();
    let mut bot = loop {
        let token = ui.ask_secret("Bot token, stays hidden. Enter for no messages:");
        ui.blank();
        if token.is_empty() {
            let _ = std::fs::remove_file(&path);
            return Ok(());
        }
        match Bot::find(&token).await {
            Ok(bot) => break bot,
            Err(error) => ui.mark(Mark::Bad, &format!("{error:#}")),
        }
    };
    let code = &Keyring::new_seed()?[..24];
    ui.text("Now open this link and press Start. Only the person who opens it gets the messages.");
    ui.blank();
    ui.line(&format!("  {}", bot.link(code)));
    ui.blank();
    let hello =
        format!("{} writes to you here when it is attacked or helps others.", app.node_name(None));
    let connected = async {
        bot.wait_for(code, 5 * MINUTE).await?;
        bot.send(&hello).await
    };
    match connected.await {
        Ok(()) => {
            bot.save(&path)?;
            ui.mark(Mark::Done, &format!("@{} wrote to you on Telegram", bot.name));
        }
        Err(error) => {
            ui.mark(Mark::Caution, &format!("{error:#}, so there are no messages for now"));
            ui.text("  Try it again with `cavalry auto --on --telegram`.");
        }
    }
    Ok(())
}

async fn turn_off(app: &App) -> Result<u8> {
    if let Some(code) = with_all_rights(app, vec!["--off".into()]).await? {
        return Ok(code);
    }
    let ui = &app.ui;
    ui.title("Cavalry auto", "");
    let home = Home::system();
    let state = State::load(&home).ok();
    if state.is_none() && !service::is_installed() {
        ui.mark(Mark::Open, "Auto mode is off already");
        ui.blank();
        ui.json(&json!({ "on": false, "lifted_rules": 0 }));
        return Ok(0);
    }
    service::remove().await?;
    if let Some(record) = background::find(&home, NAME) {
        background::stop(&home, &record)?;
    }
    let config = Config::load(&home.config()).unwrap_or_default();
    let lifted = Defender::new(&home, config.nginx_conf).lift(|_| true).await;
    let lifted = lifted.map_err(|error| {
        fail(format!("Auto mode stopped, but some of its rules are still active. {error:#}"))
            .fix("Try `cavalry auto --off` again")
    })?;
    if state.is_some_and(|state| state.is_copy) {
        service::remove_program();
    }
    let _ = std::fs::remove_file(home.auto());
    ui.mark(Mark::Done, "Auto mode is off");
    ui.mark(Mark::Done, &format!("{} taken back", count(lifted, "rule was", "rules were")));
    ui.blank();
    ui.json(&json!({ "on": false, "lifted_rules": lifted }));
    Ok(0)
}

/// The service itself.
async fn serve(app: &App) -> Result<()> {
    let ui = &app.ui;
    if !apply::is_root().await {
        return Err(fail("This is what the service of the system runs, and it needs root")
            .fix("Turn auto mode on with `cavalry auto --on`")
            .into());
    }
    if let Some(other) = background::find(&app.home, NAME) {
        return Err(fail(format!("Auto mode runs already, as process {}", other.pid)).into());
    }
    let state = State::load(&app.home).unwrap_or_default();
    // Nobody looks at the screen of root.
    let config = Config { notifications: false, ..app.config.clone() };
    let app = &App { ui: ui.clone(), home: app.home.clone(), config };

    let member = app.member_to_be(&swarm_args(false), false)?;
    let caller = Some(&member).filter(|m| m.may_share || !m.is_among_strangers()).cloned();
    let is_private = member.keys.secret().is_some();
    let secret = member.keys.secret().cloned();
    let mut rails = app.guardrails();
    for ip in &state.protect {
        rails.protect((*ip).into(), "auto mode was turned on from it");
    }
    let bot = Bot::load(&app.home.telegram());
    let messenger = bot.map(Bot::start).transpose().unwrap_or_else(|error| {
        let details = json!({ "error": format!("{error:#}") });
        ui.event("failed", details, Mark::Caution, "There are no messages on Telegram");
        None
    });
    let guard = Guard {
        name: app.node_name(None),
        messenger,
        app,
        defender: Defender::new(&app.home, app.config.nginx_conf.clone()),
        rails,
    };
    guard.report(guard.defender.restore().await);

    let _running = background::ready(
        &app.home,
        &format!("helps at {} and defends this machine", member.address),
    )?;
    ui.event(
        "ready",
        json!({ "relay": member.address.to_string() }),
        Mark::Done,
        "Auto mode is on",
    );

    let (events, mut inbox) = unbounded_channel();
    let (alarms, mut alarm_inbox) = unbounded_channel();
    let node = member.name.clone();
    let mut helping = std::pin::pin!(async {
        let Prepared { engine, tier_gb } = engine(app, state.has_model).await;
        let helper = Helper { member, engine, tier_gb };
        let mut pause = MINUTE / 2;
        loop {
            // At home this would end the program. Here the relay may only be late.
            if let Err(error) = helper.run(events.clone()).await {
                let text = format!("{error:#}. Trying again");
                ui.event("lost", json!({ "error": text }), Mark::Caution, &text);
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(15 * MINUTE);
        }
    });
    let mut watching = std::pin::pin!(async {
        loop {
            match watch::prepare_auto(app, caller.clone(), node.clone(), guard.rails.clone()) {
                Some(watcher) => {
                    let logs = watcher.logs();
                    ui.event(
                        "watching",
                        json!({ "logs": logs }),
                        Mark::Done,
                        &format!("Watching {logs}"),
                    );
                    watcher.run(alarms.clone()).await;
                }
                // A web server may still get installed.
                None => tokio::time::sleep(10 * MINUTE).await,
            }
            tokio::time::sleep(MINUTE).await;
        }
    });

    let mut minute = tokio::time::interval(MINUTE);
    let mut updates = Updates::new(app);
    let (mut jobs, mut attacks) = (Work::default(), Work::default());
    let mut last: Option<IncidentId> = None;
    let (mut digest, mut told) = (Digest::default(), HashSet::<IncidentId>::new());
    let (mut helped, mut shared) = (HashSet::new(), HashSet::<IncidentId>::new());
    loop {
        tokio::select! {
            () = &mut helping => {}
            () = &mut watching => {}
            Some(event) = inbox.recv() => {
                join::note(&mut jobs, &event);
                if let Event::Started { incident, .. } = &event
                    && is_private
                    && shared.insert(incident.incident_id.clone())
                {
                    let rules = shared_blocks(incident, &guard.rails);
                    guard.defend(&incident.incident_id, &[], Site::default(), &rules).await;
                }
                if let Event::Started { incident, .. } = &event
                    && told.insert(incident.incident_id.clone())
                    && let Some(others) = digest.add(Instant::now())
                {
                    guard.tell(&help_text(incident, is_private, others));
                }
                join::show(app, event, &mut helped).await;
            }
            Some(event) = alarm_inbox.recv() => {
                watch::note(&mut attacks, &event);
                if let Watched::Alarm(alarm) = &event {
                    guard.tell(&format!("is under attack, {alarm}. It defends itself now."));
                }
                match event {
                    Watched::Urgent { incident_id, stack, site, rules } => {
                        last = incident_id.or(last);
                        let Some(id) = &last else { continue };
                        guard.defend(id, &stack, site, &rules).await;
                    }
                    Watched::Answered(response) => {
                        let report = response.report.clone();
                        watch::show(app, Watched::Answered(response), true).await?;
                        let rules: Vec<_> =
                            report.plan.agreed().iter().map(|rule| rule.action.clone()).collect();
                        let site = Site::of(&report.incident);
                        guard.defend(report.id(), &report.incident.stack, site, &rules).await;
                    }
                    other => watch::show(app, other, caller.is_some()).await?,
                }
            }
            _ = minute.tick() => {
                let lifted = guard.defender.lift(is_over).await;
                if let Ok(rules @ 1..) = lifted {
                    let text = format!("{} over and gone", count(rules, "rule is", "rules are"));
                    ui.event("lifted", json!({ "rules": rules }), Mark::Done, &text);
                }
                guard.report(lifted.map(|_| ()));
            }
            () = updates.wait() => {
                updates.restart(jobs.is_quiet() && attacks.is_quiet(), secret.as_ref()).await;
            }
            () = super::shutdown() => return Ok(()),
        }
    }
}

/// The model that was ready when auto mode was turned on. After a restart
/// Ollama may need a moment. Nothing is downloaded here.
async fn engine(app: &App, has_model: bool) -> Prepared {
    for _ in 0..if has_model { 24 } else { 0 } {
        if let Ok(ollama) = Ollama::from_env()
            && ollama.version().await.is_ok()
        {
            let budget = Hardware::detect().await.budget();
            let is_here = match choose(app, &engine_args(), budget, &ollama).await {
                Ok((name, _)) => ollama.find(&name).await.is_ok_and(|model| model.is_some()),
                Err(_) => false,
            };
            if is_here && let Ok(prepared) = prepare(app, &engine_args()).await {
                return prepared;
            }
            break;
        }
        tokio::time::sleep(MINUTE / 12).await;
    }
    app.ui.row("Engine", "built-in rules, without a model");
    Prepared::rules()
}

struct Guard<'a> {
    app: &'a App,
    defender: Defender,
    rails: Guardrails,
    /// What this machine is called in messages.
    name: String,
    messenger: Option<Messenger>,
}

/// The kind of attack comes from a fixed list. The name comes from the other
/// machine, so it is only passed on when that is one of your own.
fn help_text(incident: &IncidentBundle, is_private: bool, others: usize) -> String {
    let who = if is_private { incident.node.as_str() } else { "a machine in the public swarm" };
    let more = match others {
        0 => String::new(),
        n => format!(
            " It helped with {} more since the last message.",
            count(n, "incident", "incidents")
        ),
    };
    format!("helps {who}, which is under attack: {}.{more}", incident.headline())
}

impl Guard<'_> {
    /// Sends a message to the person, if they want any.
    fn tell(&self, what: &str) {
        if let Some(messenger) = &self.messenger {
            messenger.tell(format!("{} {what}", self.name));
        }
    }

    async fn defend(
        &self,
        id: &IncidentId,
        stack: &[String],
        site: Site,
        rules: &[crate::action::Action],
    ) {
        if rules.is_empty() {
            return;
        }
        let ui = &self.app.ui;
        let outcomes = self.defender.defend(id, stack, site, rules).await;
        if outcomes.is_empty() {
            let text = "Nothing on this machine can block that, because visitors come through a proxy. See `cavalry review`";
            ui.event("undefended", json!({ "incident_id": id }), Mark::Caution, text);
            self.tell("cannot block this attack itself, because visitors come through a proxy. Block it there.");
        }
        for outcome in outcomes {
            match outcome.result {
                Ok(0) => {}
                Ok(new) => {
                    let details =
                        json!({ "incident_id": id, "target": outcome.target, "rules": new });
                    let rules = count(new, "new rule", "new rules");
                    let text = format!("Defended with {rules} on {}, for 24 hours", outcome.target);
                    ui.event("defended", details, Mark::Done, &text);
                    self.tell(&format!(
                        "put {rules} in place on {}, for 24 hours.",
                        outcome.target
                    ));
                }
                Err(error) => {
                    self.tell(&format!(
                        "could not put rules in place on {}. The log says why.",
                        outcome.target
                    ));
                    self.report(Err(error));
                }
            }
        }
    }

    fn report(&self, result: Result<()>) {
        if let Err(error) = result {
            let text = format!("{error:#}");
            self.app.ui.event("failed", json!({ "error": text }), Mark::Bad, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sample;

    #[test]
    fn a_stranger_cannot_write_into_a_message() {
        let mut incident = sample();
        incident.node = "evil.example".into();
        let text = help_text(&incident, false, 0);
        assert!(!text.contains("evil") && text.contains("SQL injection"), "{text}");
        assert!(help_text(&incident, true, 2).contains("2 incidents more"));
    }
}
