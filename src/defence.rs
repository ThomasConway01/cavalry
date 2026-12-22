// Written by Thomas Conway
//! The way from an incident to a plan: call the swarm, weigh what comes back,
//! and never leave an attacked machine without an answer.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::time::{Instant, sleep};

use crate::attack::Family;
use crate::bundle::{IncidentBundle, Trigger};
use crate::consensus;
use crate::crypto::Keyring;
use crate::engine::{Engine, Job};
use crate::fail::fail;
use crate::link::{Link, Member, OpenError};
use crate::logs::analyze::Analysis;
use crate::proposal::{EngineInfo, Role};
use crate::protocol::{Peer, ToRelay};
use crate::report::Report;
use crate::rescue::{Limits, Outcome, Received, Rescue, call_for_help};
use crate::safety::Guardrails;

/// The name in votes that this machine casts for itself.
pub const THIS_MACHINE: &str = "this machine";

pub struct Response {
    pub report: Report,
    /// Why the swarm could not be asked, if that is what happened.
    pub problem: Option<anyhow::Error>,
}

/// Asks the swarm and builds the plan. When nobody answers, the built-in rules
/// on this machine do the work, and the report lists no helpers.
pub async fn respond(
    analysis: &Analysis<'_>,
    incident: IncidentBundle,
    member: Option<&Member>,
    rails: &Guardrails,
    limits: Limits,
    on_change: impl FnMut(&Rescue, Duration) -> bool,
) -> Result<Response> {
    let asked = match member {
        Some(member) => Some(ask(member, &incident, limits, on_change).await),
        None => None,
    };
    let (link, outcome, problem) = match asked {
        Some(Ok((link, outcome))) => (Some(link), outcome, None),
        Some(Err(error)) => (None, Outcome::default(), Some(error)),
        None => (None, Outcome::default(), None),
    };
    let report = if outcome.proposals.is_empty() {
        let own = work_alone(&incident).await?;
        let plan = consensus::build(&own, analysis, rails);
        Report::new(incident, &[], outcome.rejected, plan)
    } else {
        let plan = consensus::build(&outcome.proposals, analysis, rails);
        Report::new(incident, &outcome.proposals, outcome.rejected, plan)
    };
    if let (Some(link), Some(member)) = (link, member) {
        let defended = defended(&report, member);
        link.finish(ToRelay::Close { incident_id: report.id().clone(), defended }).await;
    }
    Ok(Response { report, problem })
}

/// What the relay may count. An attack is defended when the swarm agrees on
/// rules that would have stopped most of it. A private swarm does not say what
/// kind of attack it was.
fn defended(report: &Report, member: &Member) -> Option<Family> {
    let stopped = report.plan.agreed;
    let is_real = report.incident.trigger != Trigger::Simulation;
    let is_stopped = stopped.attack_hits > 0 && stopped.attack_hits * 2 >= stopped.attack_total;
    let worst = report.plan.findings.first().filter(|_| member.keys.secret().is_none());
    (member.may_count && is_real && is_stopped)
        .then(|| worst.map_or(Family::Other, |finding| finding.class.family()))
}

async fn ask(
    member: &Member,
    incident: &IncidentBundle,
    limits: Limits,
    on_change: impl FnMut(&Rescue, Duration) -> bool,
) -> Result<(Link, Outcome)> {
    let started = Instant::now();
    let mut link = loop {
        match member.connect(None).await {
            Ok(link) => break link,
            Err(OpenError::Unreachable(_)) if started.elapsed() < limits.relay => {
                sleep(Duration::from_secs(2)).await;
            }
            Err(error) => return Err(error.into()),
        }
    };
    if link.welcome.public && !member.may_share {
        let what = "Nothing was sent, because strangers can read what goes to a public swarm";
        return Err(fail(what).fix("Agree to it with `--public`").into());
    }
    let outcome = call_for_help(&mut link, &member.keys, incident, limits, on_change).await?;
    Ok((link, outcome))
}

/// One voice, so nothing in the plan can count as agreed.
async fn work_alone(incident: &IncidentBundle) -> Result<Vec<Received>> {
    let from = Peer {
        id: Keyring::generate(None)?.id(),
        name: THIS_MACHINE.into(),
        engine: EngineInfo::Rules,
        tier_gb: 0,
    };
    let incident = Arc::new(incident.clone());
    let mut received = Vec::new();
    for role in [Role::IocExtractor, Role::AttackAnalyst, Role::MitigationDrafter] {
        let job = Job {
            task_id: format!("local-{role:?}"),
            role,
            incident: incident.clone(),
            rules: Arc::default(),
        };
        let proposal = Engine::Rules.run(&job, |_| ()).await;
        received.push(Received { from: from.clone(), proposal });
    }
    Ok(received)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Trigger;
    use crate::consensus::Standing;
    use crate::logs::analyze::{Context, analyze};
    use crate::logs::synthetic::{STUFFING, attack_log};

    #[tokio::test]
    async fn a_machine_without_a_swarm_still_gets_a_plan() {
        let log = attack_log(60);
        let analysis = analyze(&log);
        let context = Context {
            node: "web-01".into(),
            trigger: Trigger::Manual,
            stack: vec!["nginx".into()],
            note: None,
        };
        let incident = analysis.bundle(context, 90).unwrap();
        let limits = Limits::default();
        let rails = Guardrails::default();
        let response =
            respond(&analysis, incident, None, &rails, limits, |_, _| true).await.unwrap();
        assert!(response.problem.is_none() && response.report.helpers.is_empty());

        let plan = response.report.plan;
        assert!(plan.agreed().is_empty(), "one voice is not an agreement");
        let label = format!("Block {}", STUFFING[0]);
        let rule = plan.rules.iter().find(|r| r.action.label() == label).unwrap();
        assert_eq!(rule.standing, Standing::Single);
        assert_eq!(rule.votes[0].who, THIS_MACHINE);
        assert!(!plan.findings.is_empty() && !plan.advice.is_empty());
    }
}
