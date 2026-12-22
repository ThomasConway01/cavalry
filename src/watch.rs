// Written by Thomas Conway
//! Follows logs, notices an attack, and calls the swarm without being asked.
//!
//! It changes nothing on this machine itself. The plan is saved, and a person
//! decides what to do with it, unless that person turned auto mode on.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};

use crate::action::Action;
use crate::auto::own_blocks;
use crate::bundle::{IncidentId, Trigger};
use crate::defence::{self, Response};
use crate::link::Member;
use crate::logs::analyze::{Context, analyze};
use crate::logs::detect::{Alarm, Detector, Thresholds};
use crate::logs::discover::stack;
use crate::logs::parse::parse;
use crate::logs::tail::{Recent, Tail};
use crate::render::Site;
use crate::rescue::Limits;
use crate::safety::Guardrails;

/// How often auto mode looks for new attackers while an attack goes on.
const LOOK_AGAIN_SECS: u64 = 5;
const POLL: Duration = Duration::from_millis(400);
/// How much of the log is kept in memory as evidence.
const MEMORY: usize = 8 << 20;
pub const EVIDENCE_LINES: usize = 120;

pub enum Event {
    /// An attack was noticed and the swarm is being called.
    Alarm(Alarm),
    /// Who to block right now, before the swarm has answered. Only for auto mode.
    /// Without an incident it is about newcomers in the attack of the last alarm.
    Urgent {
        incident_id: Option<IncidentId>,
        stack: Vec<String>,
        site: Site,
        rules: Vec<Action>,
    },
    Answered(Box<Response>),
    Failed(anyhow::Error),
}

/// Somewhere log lines come from.
pub enum Source {
    File(Tail),
    /// Standard input, for example `docker logs --follow web`.
    Stream(Receiver<String>),
    Closed,
}

impl Source {
    pub fn open(path: PathBuf) -> Result<Self> {
        let tail =
            Tail::open(&path).with_context(|| format!("could not read {}", path.display()))?;
        Ok(Source::File(tail))
    }

    /// Reads standard input on its own thread, because a read can block forever.
    pub fn stdin() -> Self {
        let (sender, receiver) = sync_channel(10_000);
        std::thread::spawn(move || {
            read_lines(std::io::stdin().lock(), &sender);
        });
        Source::Stream(receiver)
    }

    /// Follows sshd in the journal, on systems where it writes no file.
    #[cfg(target_os = "linux")]
    pub fn ssh_journal() -> Option<Self> {
        let mut journal = std::process::Command::new("journalctl")
            .args(["--follow", "--lines=0", "--output=short", "--quiet"])
            .args(["--identifier=sshd", "--identifier=sshd-session"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let output = journal.stdout.take()?;
        let (sender, receiver) = sync_channel(10_000);
        std::thread::spawn(move || {
            read_lines(std::io::BufReader::new(output), &sender);
            let _ = journal.kill();
            let _ = journal.wait();
        });
        Some(Source::Stream(receiver))
    }

    fn read_new(&mut self) -> String {
        let mut text = String::new();
        match self {
            Source::File(tail) => return tail.read_new(),
            Source::Closed => return text,
            Source::Stream(lines) => loop {
                match lines.try_recv() {
                    Ok(line) => text.push_str(&line),
                    Err(TryRecvError::Empty) => return text,
                    Err(TryRecvError::Disconnected) => break,
                }
            },
        }
        *self = Source::Closed;
        text
    }
}

fn read_lines(mut input: impl BufRead, sender: &SyncSender<String>) {
    let mut line = Vec::new();
    while input.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
        let mut text = String::from_utf8_lossy(&line).into_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        line.clear();
        if sender.send(text).is_err() {
            break;
        }
    }
}

/// What the watcher needs to know to answer an alarm.
pub struct Settings {
    pub node: String,
    /// The logs being watched. They tell what software runs here.
    pub logs: Vec<PathBuf>,
    pub member: Option<Member>,
    pub rails: Guardrails,
    pub limits: Limits,
    /// Whether to say who to block before the swarm is asked.
    pub is_urgent: bool,
}

/// Watches until every source is closed. Files never close.
pub async fn run(
    mut sources: Vec<Source>,
    thresholds: Thresholds,
    settings: Settings,
    events: UnboundedSender<Event>,
) {
    let settings = Arc::new(settings);
    let started = Instant::now();
    let mut detector = Detector::new(thresholds, 0);
    let mut recent = Recent::new(MEMORY);
    let mut responses = JoinSet::new();
    let mut last_look = 0;
    let mut tick = interval(POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = started.elapsed().as_secs();
        for source in &mut sources {
            let text = source.read_new();
            for line in text.lines().filter_map(parse) {
                detector.observe(&line, now);
            }
            if !text.is_empty() {
                recent.push(text);
            }
        }
        if let Some(alarm) = detector.check(now) {
            let _ = events.send(Event::Alarm(alarm));
            last_look = now;
            responses.spawn(answer(settings.clone(), recent.text(), events.clone()));
        } else if settings.is_urgent
            && now >= last_look + LOOK_AGAIN_SECS
            && detector.is_still_attacked(now)
        {
            last_look = now;
            let _ = events.send(newcomers(&settings, &recent.text()));
        }
        if sources.iter().all(|source| matches!(source, Source::Closed)) {
            while responses.join_next().await.is_some() {}
            return;
        }
        while responses.try_join_next().is_some() {}
    }
}

/// Everyone who attacks by now. The swarm was called already.
fn newcomers(settings: &Settings, text: &str) -> Event {
    let analysis = analyze(text);
    let behind_cloudflare = analysis.behind_cloudflare();
    Event::Urgent {
        incident_id: None,
        stack: stack(&settings.logs, behind_cloudflare),
        site: Site {
            behind_proxy: analysis.behind_proxy() || behind_cloudflare,
            behind_cloudflare,
        },
        rules: own_blocks(&analysis, &settings.rails),
    }
}

async fn answer(settings: Arc<Settings>, text: String, events: UnboundedSender<Event>) {
    let analysis = analyze(&text);
    let context = Context {
        node: settings.node.clone(),
        trigger: Trigger::Watch,
        stack: stack(&settings.logs, analysis.behind_cloudflare()),
        note: None,
    };
    let respond = async {
        let incident = analysis.bundle(context, EVIDENCE_LINES)?;
        if settings.is_urgent {
            let _ = events.send(Event::Urgent {
                incident_id: Some(incident.incident_id.clone()),
                stack: incident.stack.clone(),
                site: Site::of(&incident),
                rules: own_blocks(&analysis, &settings.rails),
            });
        }
        let member = settings.member.as_ref();
        defence::respond(&analysis, incident, member, &settings.rails, settings.limits, |_, _| true)
            .await
    };
    let event = match respond.await {
        Ok(response) => Event::Answered(Box::new(response)),
        Err(error) => Event::Failed(error),
    };
    let _ = events.send(event);
}
