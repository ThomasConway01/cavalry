// Written by Thomas Conway
//! The way from an incident to a plan: call the swarm, weigh what comes back,
//! and never leave an attacked machine without an answer.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::time::{Instant, sleep};

use crate::bundle::IncidentBundle;
use crate::consensus;
use crate::crypto::Keyring;
use crate::engine::{Engine, Job};
use crate::link::{Member, OpenError};
use crate::logs::analyze::Analysis;
use crate::proposal::{EngineInfo, Role};
use crate::protocol::Peer;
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
        Some(member) => ask(member, &incident, limits, on_change).await,
        None => Ok(Outcome::default()),
    };
    let (outcome, problem) = match asked {
        Ok(outcome) => (outcome, None),
        Err(error) => (Outcome::default(), Some(error)),
    };
    let report = if outcome.proposals.is_empty() {
        let own = work_alone(&incident).await?;
        let plan = consensus::build(&own, analysis, rails);
        Report::new(incident, &[], outcome.rejected, plan)
    } else {
        let plan = consensus::build(&outcome.proposals, analysis, rails);
        Report::new(incident, &outcome.proposals, outcome.rejected, plan)
    };
    Ok(Response { report, problem })
}

async fn ask(
    member: &Member,
    incident: &IncidentBundle,
    limits: Limits,
    on_change: impl FnMut(&Rescue, Duration) -> bool,
) -> Result<Outcome> {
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
    call_for_help(&mut link, &member.keys, incident, limits, on_change).await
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
