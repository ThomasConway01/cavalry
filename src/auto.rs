// Written by Thomas Conway
//! Auto mode: puts rules in place without asking, and takes them back in time.
//!
//! Nobody looks at these rules before they work, so they get less room than the
//! ones a person says yes to. They end after a day. On its own a machine only
//! blocks addresses that attacked it, and anything wider needs two helpers.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::action::Action;
use crate::apply::{Change, Entry, Ledger, Machine};
use crate::bundle::{IncidentBundle, IncidentId, Trigger};
use crate::clock;
use crate::home::{Home, write_private};
use crate::logs::analyze::Analysis;
use crate::render::{Site, Target};
use crate::safety::Guardrails;

/// How long a rule stays. An attacker who comes back is blocked again.
pub const BLOCK_SECS: i64 = 24 * 60 * 60;
/// Each address is a rule of its own in most firewalls.
const MAX_BLOCKS: usize = 256;

/// What `cavalry auto --on` found out for the service. The file is also what
/// says that auto mode is on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub since: String,
    /// Where the person was logged in from. Never blocked.
    pub protect: Vec<IpAddr>,
    /// A model was ready, so it is worth waiting for Ollama after a restart.
    pub has_model: bool,
    /// The program was copied to its place, so it goes away with auto mode.
    pub is_copy: bool,
}

impl State {
    pub fn load(home: &Home) -> Result<Self> {
        let path = home.auto();
        let bytes =
            std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()))
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_private(&home.auto(), serde_json::to_string_pretty(self)?.as_bytes())
    }
}

/// Everyone who attacks this machine right now, without waiting for the swarm.
pub fn own_blocks(analysis: &Analysis, rails: &Guardrails) -> Vec<Action> {
    let blocks =
        analysis.attackers().into_iter().map(|(ip, _)| Action::block_ip(ip.to_canonical()));
    blocks.filter(|block| rails.check(block).is_ok()).take(MAX_BLOCKS).collect()
}

/// Who attacks another machine of the same private swarm. Behind a proxy the
/// addresses come from a header, which is not good enough to act on elsewhere.
pub fn shared_blocks(incident: &IncidentBundle, rails: &Guardrails) -> Vec<Action> {
    if incident.trigger == Trigger::Simulation || incident.stats.behind_proxy {
        return Vec::new();
    }
    let clients = incident.stats.clients.iter();
    let blocks = clients.map(|client| Action::block_ip(client.ip.to_canonical()));
    blocks.filter(|block| rails.check(block).is_ok()).collect()
}

/// What came of putting rules into one place.
pub struct Outcome {
    pub target: Target,
    /// How many rules are new there.
    pub result: Result<usize>,
}

/// Changes this machine without asking.
pub struct Defender {
    ledger: PathBuf,
    nginx_conf: Option<PathBuf>,
}

impl Defender {
    pub fn new(home: &Home, nginx_conf: Option<PathBuf>) -> Self {
        Defender { ledger: home.applied(), nginx_conf }
    }

    async fn machine(&self) -> Machine {
        Machine::detect(self.nginx_conf.as_deref()).await
    }

    /// Adds rules for an incident everywhere they help. One place that does not
    /// work is no reason to leave out the others. Returns nothing if no place
    /// on this machine can stop the attack.
    pub async fn defend(
        &self,
        id: &IncidentId,
        stack: &[String],
        site: Site,
        rules: &[Action],
    ) -> Vec<Outcome> {
        let machine = self.machine().await;
        let mut outcomes = Vec::new();
        for target in machine.every_target(stack, site) {
            let result = self.add(&machine, target, id, site, rules).await;
            outcomes.push(Outcome { target, result });
        }
        outcomes
    }

    async fn add(
        &self,
        machine: &Machine,
        target: Target,
        id: &IncidentId,
        site: Site,
        rules: &[Action],
    ) -> Result<usize> {
        let ledger = Ledger::load(&self.ledger)?;
        let Some((all, new)) = merge(&ledger, target, id, rules) else { return Ok(0) };
        let change = Change::apply(machine, &ledger, target, id, &all, site)?;
        change.until(clock::rfc3339(clock::now() + BLOCK_SECS)).run(|_| ()).await?;
        Ok(new)
    }

    /// Takes back what is due, and returns how many rules that were.
    pub async fn lift(&self, is_due: impl Fn(&Entry) -> bool) -> Result<usize> {
        let mut lifted = 0;
        loop {
            let ledger = Ledger::load(&self.ledger)?;
            let Some(entry) = ledger.entries.iter().find(|entry| is_due(entry)) else {
                return Ok(lifted);
            };
            Change::undo(&self.machine().await, &ledger, entry)?.run(|_| ()).await?;
            lifted += entry.rules.len();
        }
    }

    /// Some firewalls forget everything when the machine restarts.
    pub async fn restore(&self) -> Result<()> {
        let started = i64::try_from(sysinfo::System::boot_time()).unwrap_or(0);
        for target in [Target::Iptables, Target::Pf] {
            let ledger = Ledger::load(&self.ledger)?;
            let is_old = |entry: &Entry| {
                clock::parse_rfc3339(&entry.applied_at).is_some_and(|time| time < started)
            };
            if ledger.entries.iter().any(|entry| entry.target == target && is_old(entry)) {
                Change::restore(&self.machine().await, &ledger, target)?.run(|_| ()).await?;
            }
        }
        Ok(())
    }
}

/// True for a rule whose time is over.
pub fn is_over(entry: &Entry) -> bool {
    let until = entry.until.as_deref().and_then(clock::parse_rfc3339);
    until.is_some_and(|until| until <= clock::now())
}

/// All rules of an incident on a target, and how many of them are new there.
/// `None` if there is nothing to do.
fn merge(
    ledger: &Ledger,
    target: Target,
    id: &IncidentId,
    rules: &[Action],
) -> Option<(Vec<Action>, usize)> {
    let active = ledger.rules(target);
    let entry = ledger.entries.iter().find(|e| e.target == target && e.incident_id == *id);
    let mut all = entry.map(|entry| entry.rules.clone()).unwrap_or_default();
    let before = all.len();
    for rule in rules.iter().filter(|rule| target.can_express(rule)) {
        if !all.iter().any(|known| known.key() == rule.key()) {
            all.push(rule.clone());
        }
    }
    let is_new = |rule: &&Action| !active.iter().any(|known| known.key() == rule.key());
    let new = all[before..].iter().filter(is_new).count();
    (all.len() > before).then_some((all, new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sample;
    use crate::logs::analyze::analyze;
    use crate::logs::synthetic::attack_log;

    fn ip(text: &str) -> Action {
        Action::block_ip(text.parse().unwrap())
    }

    #[test]
    fn it_blocks_everyone_who_attacks_and_nobody_else() {
        let log = attack_log(60);
        let analysis = analyze(&log);
        let blocks = own_blocks(&analysis, &Guardrails::default());
        assert!(blocks.len() >= 2);
        let refs: Vec<&Action> = blocks.iter().collect();
        assert_eq!(analysis.replay(&refs).normal_hits, 0);

        let Action::BlockIp { target } = &blocks[0] else { panic!("only addresses") };
        let mut rails = Guardrails::default();
        rails.protect(*target, "you are logged in from it");
        assert!(!own_blocks(&analysis, &rails).contains(&blocks[0]));
    }

    #[test]
    fn a_swarm_shares_attackers_but_not_simulated_ones() {
        let mut incident = sample();
        incident.trigger = Trigger::Watch;
        incident.stats.behind_proxy = false;
        let rails = Guardrails::default();
        assert_eq!(shared_blocks(&incident, &rails).len(), incident.stats.clients.len());
        incident.stats.behind_proxy = true;
        assert!(shared_blocks(&incident, &rails).is_empty());
        incident.stats.behind_proxy = false;
        incident.trigger = Trigger::Simulation;
        assert!(shared_blocks(&incident, &rails).is_empty());
    }

    #[test]
    fn rules_of_an_incident_add_up() {
        let id = IncidentId::new().unwrap();
        let mut ledger = Ledger::default();
        let entry = |id: &IncidentId, rules: Vec<Action>| Entry {
            incident_id: id.clone(),
            target: Target::Ufw,
            applied_at: clock::now_rfc3339(),
            until: None,
            site: Site::default(),
            rules,
        };
        ledger.entries.push(entry(&IncidentId::new().unwrap(), vec![ip("203.0.113.9")]));
        ledger.entries.push(entry(&id, vec![ip("203.0.113.7")]));

        let more = [ip("203.0.113.7"), ip("203.0.113.8"), ip("203.0.113.9")];
        let (all, new) = merge(&ledger, Target::Ufw, &id, &more).unwrap();
        assert_eq!((all.len(), new), (3, 1), "9 was blocked before, for another incident");
        assert!(merge(&ledger, Target::Ufw, &id, &more[..1]).is_none());
        let limit = Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 };
        assert!(merge(&ledger, Target::Ufw, &id, &[limit]).is_none(), "ufw cannot do that");
    }

    #[test]
    fn only_rules_with_an_end_are_ever_over() {
        let mut entry = Entry {
            incident_id: IncidentId::new().unwrap(),
            target: Target::Ufw,
            applied_at: clock::rfc3339(0),
            until: None,
            site: Site::default(),
            rules: vec![],
        };
        assert!(!is_over(&entry), "a person applied it");
        entry.until = Some(clock::rfc3339(clock::now() + 60));
        assert!(!is_over(&entry));
        entry.until = Some(clock::rfc3339(clock::now() - 1));
        assert!(is_over(&entry));
    }
}
