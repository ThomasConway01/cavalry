// Written by Thomas Conway
//! Turns everything the helpers sent into one plan.
//!
//! A rule is agreed when two different helpers stand behind it. Whatever they
//! say, this machine has the last word: a rule that hits its own visitors, a
//! protected address, or something that never happened in its log does not pass.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::action::Action;
use crate::attack::AttackClass;
use crate::crypto::NodeId;
use crate::logs::analyze::{Analysis, Replay};
use crate::proposal::{EngineInfo, Verdict};
use crate::rescue::Received;
use crate::safety::Guardrails;
use crate::text::{prose, thousands};

/// How many helpers have to stand behind a rule.
pub const QUORUM: usize = 2;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// What happened, most serious first.
    pub findings: Vec<Finding>,
    /// Agreed rules first.
    pub rules: Vec<Rule>,
    /// Changes to the application, for a person to make.
    pub advice: Vec<Advice>,
    /// What all agreed rules together would have stopped.
    pub agreed: Replay,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub class: AttackClass,
    pub technique: Option<String>,
    pub cwe: Option<String>,
    pub hits: u64,
    pub clients: u64,
    pub explanation: String,
    /// Helpers that came to the same conclusion.
    pub helpers: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub action: Action,
    pub standing: Standing,
    pub votes: Vec<Vote>,
    pub objections: Vec<Vote>,
    pub replay: Replay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// At least [`QUORUM`] helpers stand behind it and nothing speaks against it.
    Agreed,
    /// One helper proposed it.
    Single,
    /// It would probably stop normal visitors too.
    Risky,
    /// It can never be applied here.
    Refused,
}

/// What one helper thinks, or `this machine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub who: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advice {
    pub cwe: String,
    pub title: String,
    pub guidance: String,
}

struct Draft {
    action: Action,
    votes: BTreeMap<NodeId, Vote>,
    objections: BTreeMap<NodeId, Vote>,
}

pub fn build(received: &[Received], analysis: &Analysis, rails: &Guardrails) -> Plan {
    let mut rules: Vec<Rule> =
        collect(received).into_iter().map(|draft| judge(draft, analysis, rails)).collect();
    rules.sort_by_key(|r| (r.standing, std::cmp::Reverse(r.replay.attack_hits), r.action.key()));
    let agreed: Vec<&Action> =
        rules.iter().filter(|r| r.standing == Standing::Agreed).map(|r| &r.action).collect();
    Plan {
        findings: findings(received, analysis),
        advice: advice(received, analysis),
        agreed: analysis.replay(&agreed),
        rules,
    }
}

/// Merges proposals for the same rule and counts who stands behind it.
fn collect(received: &[Received]) -> Vec<Draft> {
    let mut drafts: Vec<Draft> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut propose = |from: &Received, action: Action, reason: &str| {
        if action.is_advice() || action.check().is_err() {
            return;
        }
        let at = *index.entry(action.key()).or_insert_with(|| {
            let (votes, objections) = Default::default();
            drafts.push(Draft { action: action.clone(), votes, objections });
            drafts.len() - 1
        });
        drafts[at].merge(&action);
        drafts[at].votes.entry(from.from.id).or_insert_with(|| vote(from, reason));
    };
    for from in received {
        for proposed in &from.proposal.actions {
            propose(from, proposed.action.clone(), &proposed.reason);
        }
        for indicator in &from.proposal.indicators {
            if let Some(action) = indicator.implied_action() {
                propose(from, action, indicator.reason());
            }
        }
    }

    // Opinions about rules that others proposed.
    for from in received {
        for review in &from.proposal.reviews {
            let Some(draft) = index.get(&review.action).map(|at| &mut drafts[*at]) else {
                continue;
            };
            match review.verdict {
                Verdict::Safe => {
                    draft.votes.entry(from.from.id).or_insert_with(|| vote(from, &review.reason));
                }
                Verdict::Risky => {
                    draft.votes.remove(&from.from.id);
                    draft.objections.insert(from.from.id, vote(from, &review.reason));
                }
            }
        }
        for attack in from.proposal.attacks.iter().filter(|a| a.confidence >= 0.5) {
            let key = Action::BlockSignature { class: attack.class }.key();
            if let Some(draft) = index.get(&key).map(|at| &mut drafts[*at]) {
                let reason = format!("found {}", attack.class);
                draft.votes.entry(from.from.id).or_insert_with(|| vote(from, &reason));
            }
        }
    }
    drafts
}

fn vote(from: &Received, reason: &str) -> Vote {
    Vote { who: from.from.name.clone(), reason: prose(reason, 240) }
}

impl Draft {
    /// Helpers pick different numbers for a rate limit. The most generous one
    /// wins, because a visitor who is locked out costs more than a slow attacker.
    fn merge(&mut self, other: &Action) {
        if let (
            Action::RateLimit { per_minute, burst, .. },
            Action::RateLimit { per_minute: more, burst: larger, .. },
        ) = (&mut self.action, other)
        {
            *per_minute = (*per_minute).max(*more);
            *burst = (*burst).max(*larger);
        }
    }
}

fn judge(draft: Draft, analysis: &Analysis, rails: &Guardrails) -> Rule {
    let Draft { action, votes, objections } = draft;
    let mut objections: Vec<Vote> = objections.into_values().collect();
    let replay = analysis.replay(&[&action]);
    let mut object = |reason: String| {
        objections.insert(0, Vote { who: "this machine".into(), reason });
    };

    let standing = if let Err(reason) = rails.check(&action) {
        object(reason);
        Standing::Refused
    } else if !analysis.supports(&action) {
        object("nothing in your log speaks for it".into());
        Standing::Refused
    } else if replay.hurts_visitors() {
        object(format!(
            "it would have stopped {} of {} normal requests",
            thousands(replay.normal_hits),
            thousands(replay.normal_total)
        ));
        Standing::Risky
    } else if !objections.is_empty() && objections.len() >= votes.len() {
        Standing::Risky
    } else if votes.len() >= QUORUM {
        Standing::Agreed
    } else {
        Standing::Single
    };
    Rule { action, standing, votes: votes.into_values().collect(), objections, replay }
}

/// The local log decides what happened. Helpers explain it.
fn findings(received: &[Received], analysis: &Analysis) -> Vec<Finding> {
    let explain = |class: AttackClass| {
        let mut opinions: Vec<_> = by_ability(received)
            .into_iter()
            .flat_map(|r| r.proposal.attacks.iter().map(move |a| (r, a)))
            .filter(|(_, a)| a.class == class)
            .collect();
        let helpers: HashSet<NodeId> = opinions.iter().map(|(r, _)| r.from.id).collect();
        let text = match opinions.is_empty() {
            true => class.explanation().to_owned(),
            false => prose(&opinions.remove(0).1.explanation, 600),
        };
        (text, helpers.len())
    };
    analysis
        .attacks
        .iter()
        .map(|attack| {
            let (explanation, helpers) = explain(attack.class);
            Finding {
                class: attack.class,
                technique: attack.class.technique().map(Into::into),
                cwe: attack.class.cwe().map(Into::into),
                hits: attack.hits,
                clients: attack.clients,
                explanation,
                helpers,
            }
        })
        .collect()
}

/// One piece of advice for each weakness that was really attacked.
fn advice(received: &[Received], analysis: &Analysis) -> Vec<Advice> {
    let mut found: Vec<Advice> = Vec::new();
    for attack in &analysis.attacks {
        let Some(wanted) = attack.class.cwe() else { continue };
        if found.iter().any(|a| a.cwe == wanted) {
            continue;
        }
        let fix = by_ability(received).into_iter().flat_map(|r| &r.proposal.actions).find_map(
            |p| match &p.action {
                Action::CodeFix { cwe, title, guidance } if cwe == wanted => Some(Advice {
                    cwe: cwe.clone(),
                    title: prose(title, 120),
                    guidance: prose(guidance, 800),
                }),
                _ => None,
            },
        );
        found.extend(fix);
    }
    found
}

/// Models before built-in rules, large ones first.
fn by_ability(received: &[Received]) -> Vec<&Received> {
    let mut sorted: Vec<&Received> = received.iter().collect();
    sorted.sort_by_key(|r| {
        let is_model = !matches!(r.proposal.engine, EngineInfo::Rules);
        (std::cmp::Reverse(is_model), std::cmp::Reverse(r.from.tier_gb))
    });
    sorted
}

impl Plan {
    /// Rules that may be applied without picking them one by one.
    pub fn agreed(&self) -> Vec<&Rule> {
        self.rules.iter().filter(|r| r.standing == Standing::Agreed).collect()
    }
}

impl Rule {
    /// The strongest argument against the rule.
    pub fn objection(&self) -> Option<&Vote> {
        self.objections.first()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sample;
    use crate::crypto::Keyring;
    use crate::logs::analyze::analyze;
    use crate::proposal::{
        AttackFinding, Indicator, MitigationProposal, ProposedAction, Review, Role,
    };
    use crate::protocol::Peer;

    fn log() -> String {
        let line = |ip: &str, request: &str, status: u16| {
            format!(
                "{ip} - - [22/Dec/2026:11:12:03 +0000] \"{request} HTTP/1.1\" {status} 5 \"-\" \"Mozilla/5.0 (X11)\"\n"
            )
        };
        let mut log = String::new();
        for i in 0..100 {
            log += &line(&format!("192.0.2.{}", i % 9 + 1), "GET /shop?id=4", 200);
        }
        for _ in 0..50 {
            log += &line("203.0.113.7", "POST /login", 401);
            log += &line("198.51.100.23", "GET /shop?id=4%27%20OR%201=1--", 500);
        }
        log
    }

    fn node(name: &str) -> Peer {
        let id = Keyring::generate(None).unwrap().id();
        Peer { id, name: name.into(), engine: EngineInfo::Rules, tier_gb: 8 }
    }

    fn from(peer: &Peer, role: Role, fill: impl FnOnce(&mut MitigationProposal)) -> Received {
        let mut proposal =
            MitigationProposal::new(sample().incident_id, "task-1".into(), role, EngineInfo::Rules);
        fill(&mut proposal);
        assert_eq!(proposal.check(), Ok(()));
        Received { from: peer.clone(), proposal }
    }

    fn drafts(peer: &Peer, actions: Vec<Action>) -> Received {
        from(peer, Role::MitigationDrafter, |p| {
            p.actions = actions
                .into_iter()
                .map(|action| ProposedAction { action, reason: "because".into() })
                .collect();
        })
    }

    fn ip(text: &str) -> Action {
        Action::block_ip(text.parse().unwrap())
    }

    fn standing(plan: &Plan, action: &Action) -> Standing {
        plan.rules.iter().find(|r| r.action.key() == action.key()).unwrap().standing
    }

    fn plan(received: &[Received]) -> Plan {
        build(received, &analyze(&log()), &Guardrails::default())
    }

    const SQLI: Action = Action::BlockSignature { class: AttackClass::SqlInjection };

    #[test]
    fn two_helpers_make_an_agreement() {
        let (a, b, c) = (node("a"), node("b"), node("c"));
        let spotted = from(&b, Role::IocExtractor, |p| {
            let value = "203.0.113.7".parse().unwrap();
            p.indicators = vec![Indicator::Ip { value, reason: "stuffing".into() }];
        });
        let analysed = from(&c, Role::AttackAnalyst, |p| {
            p.attacks = vec![AttackFinding {
                class: AttackClass::SqlInjection,
                technique: None,
                cwe: None,
                explanation: "Quotes in id.".into(),
                confidence: 0.9,
            }];
        });
        let plan = plan(&[
            drafts(&a, vec![ip("203.0.113.7"), ip("198.51.100.23"), SQLI]),
            spotted,
            analysed,
        ]);
        assert_eq!(standing(&plan, &ip("203.0.113.7")), Standing::Agreed);
        assert_eq!(standing(&plan, &SQLI), Standing::Agreed);
        assert_eq!(standing(&plan, &ip("198.51.100.23")), Standing::Single);
        assert_eq!((plan.agreed.attack_hits, plan.agreed.normal_hits), (100, 0));
        let sqli = plan.findings.iter().find(|f| f.class == AttackClass::SqlInjection).unwrap();
        assert_eq!((sqli.helpers, sqli.explanation.as_str()), (1, "Quotes in id."));
    }

    #[test]
    fn one_helper_cannot_vote_twice() {
        let a = node("a");
        let checked = from(&a, Role::FpVerifier, |p| {
            p.reviews = vec![Review {
                action: ip("203.0.113.7").key(),
                verdict: Verdict::Safe,
                reason: "mine".into(),
            }];
        });
        let plan = plan(&[
            drafts(&a, vec![ip("203.0.113.7")]),
            drafts(&a, vec![ip("203.0.113.7")]),
            checked,
        ]);
        assert_eq!(standing(&plan, &ip("203.0.113.7")), Standing::Single);
    }

    /// Even a unanimous swarm cannot talk this machine into these.
    #[test]
    fn votes_cannot_override_this_machine() {
        let (a, b) = (node("a"), node("b"));
        let harmful = vec![
            Action::BlockPath { path: "/shop".into(), prefix: false }, // the visitors' page
            ip("192.0.2.1"),                                           // a visitor
            ip("8.8.8.8"),                                             // a stranger
            ip("162.158.1.1"),                                         // the CDN
            ip("10.0.0.1"),
        ];
        let plan = plan(&[drafts(&a, harmful.clone()), drafts(&b, harmful)]);
        assert_eq!(plan.rules.len(), 5);
        assert!(plan.agreed().is_empty());
        assert_eq!(plan.rules[0].standing, Standing::Risky);
        assert!(plan.rules[0].objection().unwrap().reason.contains("100 of 100 normal"));
        assert!(plan.rules[1..].iter().all(|r| r.standing == Standing::Refused));
    }

    #[test]
    fn an_objection_stops_a_rule_unless_it_is_outvoted() {
        let nodes = ["a", "b", "c", "d"].map(node);
        let object = |peer: &Peer| {
            from(peer, Role::FpVerifier, |p| {
                let (action, verdict) = (SQLI.key(), Verdict::Risky);
                p.reviews = vec![Review { action, verdict, reason: "blocks search".into() }];
            })
        };
        let draft = |peer: &Peer| drafts(peer, vec![SQLI]);
        assert_eq!(standing(&plan(&[draft(&nodes[0]), object(&nodes[1])]), &SQLI), Standing::Risky);
        let outvoted =
            plan(&[draft(&nodes[0]), draft(&nodes[1]), draft(&nodes[2]), object(&nodes[3])]);
        assert_eq!(standing(&outvoted, &SQLI), Standing::Agreed);
        assert_eq!(outvoted.rules[0].objections.len(), 1, "it is still shown");
    }

    #[test]
    fn the_most_generous_rate_limit_wins() {
        let (a, b) = (node("a"), node("b"));
        let limit =
            |per_minute, burst| Action::RateLimit { path: "/login".into(), per_minute, burst };
        let plan = plan(&[drafts(&a, vec![limit(5, 10)]), drafts(&b, vec![limit(20, 2)])]);
        assert_eq!(plan.rules[0].action, limit(20, 10));
        assert_eq!(plan.rules[0].standing, Standing::Agreed);
    }

    #[test]
    fn advice_has_to_fit_the_attack() {
        let fix = |cwe: &str| Action::CodeFix {
            cwe: cwe.into(),
            title: "Fix it".into(),
            guidance: "Like this.".into(),
        };
        let plan = plan(&[drafts(&node("a"), vec![fix("CWE-89"), fix("CWE-502")])]);
        assert_eq!(plan.advice.iter().map(|a| a.cwe.as_str()).collect::<Vec<_>>(), ["CWE-89"]);
        assert!(plan.rules.is_empty());
    }
}
