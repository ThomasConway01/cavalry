// Written by Thomas Conway
//! The helping side of a node: waits for work, does it, sends back proposals.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::action::Action;
use crate::bundle::{IncidentBundle, IncidentId};
use crate::crypto::{Keyring, Purpose, Signed};
use crate::engine::{Engine, Job, Phase};
use crate::link::{Link, Member, OpenError, denied};
use crate::proposal::{MAX_ITEMS, Role};
use crate::protocol::{Capability, ToNode, ToRelay};

/// What a helper does, for the screen and for notifications.
#[derive(Clone, Debug)]
pub enum Event {
    Connected { helpers: usize },
    Lost { retry_in: Duration },
    Started { incident: Arc<IncidentBundle>, role: Role },
    Finished { incident_id: IncidentId, role: Role, summary: String, elapsed: Duration },
    Cancelled { incident_id: IncidentId, role: Role },
}

pub struct Helper {
    pub member: Member,
    pub engine: Engine,
    pub tier_gb: u64,
}

struct Running {
    incident_id: IncidentId,
    role: Role,
    work: JoinHandle<()>,
}

impl Helper {
    /// Helps until the relay refuses this node. Lost connections are retried
    /// with growing pauses.
    pub async fn run(&self, events: mpsc::UnboundedSender<Event>) -> Result<()> {
        let mut pause = Duration::from_secs(1);
        let mut was_connected = false;
        loop {
            match self.connect().await {
                Ok(link) => {
                    was_connected = true;
                    pause = Duration::from_secs(1);
                    let _ = events.send(Event::Connected { helpers: link.welcome.helpers });
                    self.serve(link, &events).await?;
                }
                Err(OpenError::Denied(error)) => return Err(error),
                // A wrong address should be reported at once, not retried.
                Err(OpenError::Unreachable(error)) if !was_connected => return Err(error),
                Err(OpenError::Unreachable(_)) => {}
            }
            let _ = events.send(Event::Lost { retry_in: pause });
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(60));
        }
    }

    async fn connect(&self) -> Result<Link, OpenError> {
        let helper = Capability { engine: self.engine.info(), tier_gb: self.tier_gb };
        self.member.connect(Some(helper)).await
    }

    /// Works for one connection. Returns when it ends, and fails only when the
    /// relay sent this node away.
    async fn serve(&self, mut link: Link, events: &mpsc::UnboundedSender<Event>) -> Result<()> {
        let running: Arc<Mutex<HashMap<String, Running>>> = Arc::default();
        while let Some(message) = link.next().await {
            match message {
                ToNode::Assign { task_id, incident_id, role, incident, rules } => {
                    let job = match self.accept(
                        &task_id,
                        &incident_id,
                        role,
                        &incident,
                        rules.as_ref(),
                    ) {
                        Ok(job) => job,
                        Err(error) => {
                            let reason = crate::text::clean(&error.to_string(), 160);
                            let _ = link.send(ToRelay::Failed { task_id, reason }).await;
                            continue;
                        }
                    };
                    let _ = events.send(Event::Started { incident: job.incident.clone(), role });
                    // Held until the task is on the list. Fast work could end before
                    // that otherwise, and its answer would never be sent.
                    let mut list = running.lock().unwrap();
                    let work = tokio::spawn(work(
                        self.engine.clone(),
                        self.member.keys.clone(),
                        job,
                        link.sender(),
                        events.clone(),
                        running.clone(),
                    ));
                    list.insert(task_id, Running { incident_id, role, work });
                }
                ToNode::Cancel { task_id } => {
                    if let Some(task) = running.lock().unwrap().remove(&task_id) {
                        task.work.abort();
                        let Running { incident_id, role, .. } = task;
                        let _ = events.send(Event::Cancelled { incident_id, role });
                    }
                }
                ToNode::Denied { reason } => return Err(denied(&reason).into()),
                _ => {}
            }
        }
        for (_, task) in running.lock().unwrap().drain() {
            task.work.abort();
        }
        Ok(())
    }

    /// Opens an assignment. The relay is not trusted, so everything is checked:
    /// who wrote it, that it is for this swarm, and that it is within bounds.
    fn accept(
        &self,
        task_id: &str,
        incident_id: &IncidentId,
        role: Role,
        incident: &Signed,
        rules: Option<&Signed>,
    ) -> Result<Job> {
        crate::proposal::check_task_id(task_id).map_err(anyhow::Error::msg)?;
        let bundle: IncidentBundle = self.member.keys.open(Purpose::Incident, incident)?;
        bundle.check().map_err(anyhow::Error::msg).context("the incident is malformed")?;
        if bundle.incident_id != *incident_id {
            bail!("the incident has another id than announced");
        }
        let rules: Vec<Action> = match rules {
            Some(sealed) if sealed.signer != incident.signer => {
                bail!("the rules come from another node than the incident")
            }
            Some(sealed) => self.member.keys.open(Purpose::Rules, sealed)?,
            None => Vec::new(),
        };
        if rules.len() > MAX_ITEMS || rules.iter().any(|rule| rule.check().is_err()) {
            bail!("the rules to check are malformed");
        }
        Ok(Job {
            task_id: task_id.into(),
            role,
            incident: Arc::new(bundle),
            rules: Arc::new(rules),
        })
    }
}

async fn work(
    engine: Engine,
    keys: Arc<Keyring>,
    job: Job,
    relay: mpsc::Sender<ToRelay>,
    events: mpsc::UnboundedSender<Event>,
    running: Arc<Mutex<HashMap<String, Running>>>,
) {
    let started = Instant::now();
    let progress = {
        let (relay, task_id) = (relay.clone(), job.task_id.clone());
        let last = Mutex::new(None::<(Instant, Phase)>);
        move |phase: Phase| {
            let mut last = last.lock().unwrap();
            // One update a second is plenty for a person watching.
            let due = last.is_none_or(|(at, before)| {
                at.elapsed() >= Duration::from_secs(1)
                    || std::mem::discriminant(&before) != std::mem::discriminant(&phase)
            });
            if due {
                *last = Some((Instant::now(), phase));
                let _ = relay.try_send(ToRelay::Progress { task_id: task_id.clone(), phase });
            }
        }
    };
    let proposal = engine.run(&job, progress).await;
    let message = match keys.seal(Purpose::Proposal, &proposal) {
        Ok(proposal) => ToRelay::Proposal { task_id: job.task_id.clone(), proposal },
        Err(error) => ToRelay::Failed {
            task_id: job.task_id.clone(),
            reason: crate::text::clean(&error.to_string(), 160),
        },
    };
    if running.lock().unwrap().remove(&job.task_id).is_some() && relay.send(message).await.is_ok() {
        let _ = events.send(Event::Finished {
            incident_id: job.incident.incident_id.clone(),
            role: job.role,
            summary: proposal.summary,
            elapsed: started.elapsed(),
        });
    }
}
