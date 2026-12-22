// Written by Thomas Conway
//! Follows logs, notices an attack, and calls the swarm without being asked.
//!
//! It never changes anything on this machine. The plan is saved, and a person
//! decides what to do with it.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};

use crate::bundle::Trigger;
use crate::defence::{self, Response};
use crate::link::Member;
use crate::logs::analyze::{Context, analyze};
use crate::logs::detect::{Alarm, Detector, Thresholds};
use crate::logs::discover::stack;
use crate::logs::parse::parse;
use crate::logs::tail::{Recent, Tail};
use crate::rescue::Limits;
use crate::safety::Guardrails;

const POLL: Duration = Duration::from_millis(400);
/// How much of the log is kept in memory as evidence.
const MEMORY: usize = 8 << 20;
pub const EVIDENCE_LINES: usize = 120;

pub enum Event {
    /// An attack was noticed and the swarm is being called.
    Alarm(Alarm),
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
            let mut input = std::io::stdin().lock();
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
        });
        Source::Stream(receiver)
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

/// What the watcher needs to know to answer an alarm.
pub struct Settings {
    pub node: String,
    /// The logs being watched. They tell what software runs here.
    pub logs: Vec<PathBuf>,
    pub member: Option<Member>,
    pub rails: Guardrails,
    pub limits: Limits,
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
            responses.spawn(answer(settings.clone(), recent.text(), events.clone()));
        }
        if sources.iter().all(|source| matches!(source, Source::Closed)) {
            while responses.join_next().await.is_some() {}
            return;
        }
        while responses.try_join_next().is_some() {}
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
