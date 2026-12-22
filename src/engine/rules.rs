// Written by Thomas Conway
//! The built-in rules. They need no model, answer within a millisecond, and
//! cover the attacks Cavalry can recognise by itself.

use std::net::IpAddr;

use super::{Job, tool_name};
use crate::action::{Action, check_path};
use crate::attack::AttackClass::{self, *};
use crate::bundle::{ClientStat, IncidentBundle};
use crate::logs::parse::is_login_path;
use crate::proposal::{
    AttackFinding, EngineInfo, Indicator, MitigationProposal, ProposedAction, Review, Role, Verdict,
};
use crate::text::{count, thousands};

const MAX_ADDRESSES: usize = 24;

pub fn work(job: &Job) -> MitigationProposal {
    let incident = &job.incident;
    let mut proposal = job.proposal(EngineInfo::Rules);
    match job.role {
        Role::IocExtractor => {
            proposal.indicators = indicators(incident);
            proposal.summary =
                format!("Found {}.", count(proposal.indicators.len(), "indicator", "indicators"));
        }
        Role::AttackAnalyst => {
            proposal.attacks = findings(incident);
            proposal.summary = format!("This is {}.", incident.headline());
        }
        Role::MitigationDrafter => {
            proposal.actions = actions(incident);
            let rules = proposal.actions.iter().filter(|a| !a.action.is_advice()).count();
            proposal.summary = format!("Drafted {}.", count(rules, "rule", "rules"));
        }
        Role::FpVerifier => {
            proposal.reviews =
                job.rules.iter().take(64).map(|rule| review(incident, rule)).collect();
            let risky = proposal.reviews.iter().filter(|r| r.verdict == Verdict::Risky).count();
            proposal.summary = match risky {
                0 => "None of the rules would stop normal visitors.".into(),
                n => format!("{} would stop normal visitors.", count(n, "rule", "rules")),
            };
        }
    }
    proposal
}

fn indicators(incident: &IncidentBundle) -> Vec<Indicator> {
    let stats = &incident.stats;
    let mut found: Vec<Indicator> = stats
        .clients
        .iter()
        .take(MAX_ADDRESSES)
        .map(|c| Indicator::Ip { value: c.ip.to_canonical(), reason: describe(c) })
        .collect();
    for (tool, hits) in attack_tools(incident) {
        let reason = format!("{} requests, none from normal visitors", thousands(hits));
        found.push(Indicator::UserAgent { value: tool, reason });
    }
    for path in stats.paths.iter().filter(|p| check_path(&p.path).is_ok()).take(8) {
        let reason = format!("{} hostile requests", thousands(path.hostile));
        found.push(Indicator::Endpoint { value: path.path.clone(), reason });
    }
    for attack in stats.attacks.iter().filter(|a| AttackClass::BLOCKABLE.contains(&a.class)) {
        let reason = format!("payload seen in {} requests", thousands(attack.hits));
        found.push(Indicator::Signature { value: attack.class, reason });
    }
    found
}

/// `3,800 failed logins`, or the most serious thing the client did.
fn describe(client: &ClientStat) -> String {
    let worst = client.attacks.iter().max_by_key(|a| a.weight());
    match worst {
        Some(CredentialStuffing | BruteForce) | None if client.auth_failures > 0 => {
            format!("{} failed logins", thousands(client.auth_failures))
        }
        Some(class) => format!("{} in {} requests", class.title(), thousands(client.requests)),
        None => format!("{} requests", thousands(client.requests)),
    }
}

/// Tools that only the attackers use, with the number of requests they made.
fn attack_tools(incident: &IncidentBundle) -> Vec<(String, u64)> {
    let agents = &incident.stats.agents;
    let mut tools: Vec<(String, u64)> = Vec::new();
    for agent in agents.iter().filter(|a| a.normal == 0 && a.hostile >= 3) {
        let Some(tool) = tool_name(&agent.agent) else { continue };
        let lower = tool.to_lowercase();
        // The same tool in another version may serve normal visitors.
        if agents.iter().any(|a| a.normal > 0 && a.agent.to_lowercase().contains(&lower)) {
            continue;
        }
        match tools.iter_mut().find(|(name, _)| *name == tool) {
            Some((_, hits)) => *hits += agent.hostile,
            None => tools.push((tool, agent.hostile)),
        }
    }
    tools
}

fn findings(incident: &IncidentBundle) -> Vec<AttackFinding> {
    let attacks = &incident.stats.attacks;
    attacks
        .iter()
        .map(|attack| {
            let example = incident.evidence.iter().find_map(|line| example_of(attack.class, line));
            let mut explanation = attack.class.explanation().to_owned();
            if let Some(example) = example {
                explanation.push_str(&format!(" Seen here: {example}"));
            }
            AttackFinding {
                class: attack.class,
                technique: attack.class.technique().map(Into::into),
                cwe: attack.class.cwe().map(Into::into),
                explanation,
                confidence: if attack.hits >= 10 { 0.95 } else { 0.7 },
            }
        })
        .collect()
}

/// The request in a log line that carries the payload of a class.
fn example_of(class: AttackClass, line: &str) -> Option<String> {
    let parsed = crate::logs::parse::parse(line)?;
    (class.uri_pattern().is_some() && parsed.classes.contains(class) && !parsed.target.is_empty())
        .then(|| crate::text::clean(&parsed.target, 160))
}

fn actions(incident: &IncidentBundle) -> Vec<ProposedAction> {
    let stats = &incident.stats;
    let mut actions = Vec::new();
    let mut add = |action: Action, reason: String| {
        if action.check().is_ok() {
            actions.push(ProposedAction { action, reason });
        }
    };
    let hits = |class| stats.attacks.iter().find(|a| a.class == class).map(|a| a.hits);

    for client in stats.clients.iter().take(MAX_ADDRESSES) {
        add(Action::block_ip(client.ip.to_canonical()), describe(client));
    }
    for class in AttackClass::BLOCKABLE {
        if let Some(hits) = hits(class) {
            let reason = format!("payload seen in {} requests", thousands(hits));
            add(Action::BlockSignature { class }, reason);
        }
    }
    if hits(CredentialStuffing).or(hits(BruteForce)).is_some() {
        for login in stats.paths.iter().filter(|p| is_login_path(&p.path)).take(3) {
            let limit = Action::RateLimit { path: login.path.clone(), per_minute: 10, burst: 5 };
            add(limit, "slows password guessing from addresses that are not blocked yet".into());
        }
    }
    if hits(Flood).is_some()
        && let Some(target) = stats.paths.first()
    {
        let limit = Action::RateLimit { path: target.path.clone(), per_minute: 120, burst: 60 };
        add(limit, "the flood goes to this path".into());
    }
    for (tool, hits) in attack_tools(incident) {
        let reason = format!("{} requests, none from normal visitors", thousands(hits));
        add(Action::BlockUserAgent { contains: tool }, reason);
    }
    for attack in &stats.attacks {
        if let Some((cwe, title, guidance)) = code_fix(attack.class) {
            let fix =
                Action::CodeFix { cwe: cwe.into(), title: title.into(), guidance: guidance.into() };
            add(fix, "fixes the cause instead of the symptom".into());
        }
    }
    let mut seen = std::collections::HashSet::new();
    actions.retain(|proposed: &ProposedAction| seen.insert(proposed.action.key()));
    actions.truncate(crate::proposal::MAX_ITEMS);
    actions
}

fn code_fix(class: AttackClass) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match class {
        SqlInjection => (
            "CWE-89",
            "Use parameterised queries",
            "Pass request values to the database as bound parameters, never as part of the SQL text. Give the application's database user only the rights it needs.",
        ),
        Xss => (
            "CWE-79",
            "Escape output and add a Content-Security-Policy",
            "Escape request values for the place they appear in, HTML, attribute or script. A policy without unsafe-inline stops most payloads that slip through.",
        ),
        PathTraversal => (
            "CWE-22",
            "Resolve file names inside one folder",
            "Turn the requested name into an absolute path, then refuse it unless it is still inside the folder you serve. Better, look files up by id.",
        ),
        CommandInjection => (
            "CWE-78",
            "Never build shell commands from request values",
            "Call programs with a list of arguments instead of a shell string, and allow only known values. Update logging libraries that expand lookups.",
        ),
        CredentialStuffing | BruteForce => (
            "CWE-307",
            "Limit login attempts per account",
            "Count failures per account as well as per address, slow down after a few, and offer a second factor. Refuse passwords that appear in known leaks.",
        ),
        SensitiveFileProbe => (
            "CWE-538",
            "Keep secrets out of the web root",
            "Move .env files, repositories and backups outside the folder the server exposes, and change any secret that was reachable.",
        ),
        Flood | Scanner | PromptInjection => return None,
    })
}

/// Checks one rule against the normal requests in the bundle.
fn review(incident: &IncidentBundle, rule: &Action) -> Review {
    let stats = &incident.stats;
    let normal_agent = |text: &str| {
        let text = text.to_lowercase();
        stats
            .agents
            .iter()
            .filter(|a| a.agent.to_lowercase().contains(&text))
            .map(|a| a.normal)
            .sum()
    };
    let path_hits = |test: &dyn Fn(&str) -> bool| {
        stats.paths.iter().filter(|p| test(&p.path)).map(|p| p.normal).sum::<u64>()
    };
    let baseline: Vec<_> =
        incident.baseline.iter().filter_map(|line| crate::logs::parse::parse(line)).collect();
    let in_baseline = |test: &dyn Fn(&str) -> bool| {
        baseline.iter().filter(|line| test(&line.target)).count() as u64
    };

    let (hits, risky, safe) = match rule {
        Action::BlockIp { target } => {
            let known = |ip: IpAddr| stats.clients.iter().any(|c| c.ip.to_canonical() == ip);
            let covers_more = !crate::action::is_single(target) || !known(target.addr());
            (
                u64::from(covers_more),
                "covers addresses that did not attack",
                "only the attacker uses this address",
            )
        }
        Action::BlockSignature { class } => {
            let matches = |uri: &str| class.uri_regex().is_some_and(|re| re.is_match(uri));
            (in_baseline(&matches), "normal requests match it too", "no normal request matches it")
        }
        Action::BlockUserAgent { contains } => (
            normal_agent(contains),
            "normal visitors use this agent",
            "normal visitors do not use it",
        ),
        Action::BlockPath { path, prefix } => {
            let test = |p: &str| if *prefix { p.starts_with(path.as_str()) } else { p == path };
            let target = |uri: &str| test(crate::logs::parse::path_of(uri));
            (
                path_hits(&test) + in_baseline(&target),
                "normal visitors need it",
                "normal visitors do not request it",
            )
        }
        Action::RateLimit { per_minute, .. } => (
            u64::from(*per_minute < 5),
            "a person could reach this limit",
            "a person does not reach this limit",
        ),
        Action::CodeFix { .. } => (0, "", "advice only"),
    };
    let (verdict, reason) = if hits > 0 { (Verdict::Risky, risky) } else { (Verdict::Safe, safe) };
    Review { action: rule.key(), verdict, reason: reason.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{AttackCount, sample};
    use std::sync::Arc;

    fn job(role: Role, rules: Vec<Action>) -> Job {
        Job { task_id: "t-0001".into(), role, incident: Arc::new(sample()), rules: Arc::new(rules) }
    }

    #[test]
    fn every_role_gives_a_valid_answer() {
        for role in Role::ALL {
            let rules = actions(&sample()).into_iter().map(|a| a.action).collect();
            let proposal = work(&job(role, rules));
            assert_eq!(proposal.check(), Ok(()), "{role}");
            assert!(!proposal.summary.is_empty());
        }
    }

    #[test]
    fn the_obvious_rules_are_drafted() {
        let keys: Vec<String> = actions(&sample()).iter().map(|a| a.action.key()).collect();
        for wanted in [
            "block_ip:203.0.113.7/32",
            "block_ip:198.51.100.23/32",
            "block_signature:sql_injection",
            "rate_limit:/login",
            "block_user_agent:sqlmap",
            "code_fix:CWE-89",
        ] {
            assert!(keys.iter().any(|k| k == wanted), "{wanted} is missing from {keys:?}");
        }
    }

    #[test]
    fn findings_quote_the_request() {
        let findings = findings(&sample());
        assert_eq!(findings[0].class, SqlInjection);
        assert_eq!(findings[0].technique.as_deref(), Some("T1190"));
        assert!(findings[0].explanation.contains("/item?id=1' OR '1'='1"));
    }

    #[test]
    fn risky_rules_are_flagged() {
        let rules = vec![
            Action::block_ip("203.0.113.7".parse().unwrap()),
            Action::block_ip("192.0.2.77".parse().unwrap()),
            Action::BlockIp { target: "203.0.113.0/24".parse().unwrap() },
            Action::BlockPath { path: "/item".into(), prefix: false },
            Action::BlockSignature { class: SqlInjection },
            Action::RateLimit { path: "/login".into(), per_minute: 1, burst: 0 },
        ];
        let verdicts: Vec<Verdict> =
            work(&job(Role::FpVerifier, rules)).reviews.iter().map(|r| r.verdict).collect();
        use Verdict::*;
        assert_eq!(verdicts, [Safe, Risky, Risky, Risky, Safe, Risky]);
    }

    #[test]
    fn a_tool_that_visitors_use_is_left_alone() {
        let mut incident = sample();
        incident.stats.agents = vec![
            crate::bundle::AgentStat {
                agent: "python-requests/2.31".into(),
                hostile: 90,
                normal: 0,
            },
            crate::bundle::AgentStat {
                agent: "python-requests/2.28".into(),
                hostile: 1,
                normal: 40,
            },
        ];
        assert!(attack_tools(&incident).is_empty());
    }

    #[test]
    fn a_flood_is_limited() {
        let mut incident = sample();
        incident.stats.attacks = vec![AttackCount { class: Flood, hits: 20_000, clients: 1 }];
        assert!(actions(&incident).iter().any(|a| a.action.key() == "rate_limit:/login"));
    }
}
