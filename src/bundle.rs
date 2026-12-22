// Written by Thomas Conway
//! The `IncidentBundle`: everything the swarm gets to see about an attack.
//!
//! Every string in here has already been through [`crate::redact`]. The published
//! JSON Schema lives in `schemas/incident-bundle.schema.json`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::action::check_prose;
use crate::attack::AttackClass;
use crate::clock;
use crate::crypto::random_hex;

pub const INCIDENT_SCHEMA: &str = "cavalry/incident/v1";
pub const MAX_EVIDENCE_LINES: usize = 400;
pub const MAX_LINE_CHARS: usize = 600;

/// `cav-20261222-7f3ac2`. Sorts by day, and is easy to read out loud.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IncidentId(String);

impl IncidentId {
    pub fn new() -> anyhow::Result<Self> {
        Ok(IncidentId(format!("cav-{}-{}", clock::day_stamp(), random_hex::<3>()?)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for IncidentId {
    type Error = String;

    /// The id becomes a file name and a firewall comment, so its shape is fixed.
    fn try_from(text: String) -> Result<Self, String> {
        let valid =
            text.strip_prefix("cav-").and_then(|r| r.split_once('-')).is_some_and(|(d, h)| {
                d.len() == 8
                    && d.bytes().all(|b| b.is_ascii_digit())
                    && h.len() == 6
                    && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
        if valid { Ok(IncidentId(text)) } else { Err("not an incident id".into()) }
    }
}

impl From<IncidentId> for String {
    fn from(id: IncidentId) -> String {
        id.0
    }
}

impl fmt::Display for IncidentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What raised the alarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Manual,
    Watch,
    Simulation,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentBundle {
    pub schema: String,
    pub incident_id: IncidentId,
    pub created_at: String,
    /// The display name of the attacked node.
    pub node: String,
    pub trigger: Trigger,
    /// For example `["nginx", "cloudflare", "linux"]`.
    pub stack: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub stats: Stats,
    /// Redacted lines from hostile clients, percent decoded for readability.
    pub evidence: Vec<String>,
    /// Redacted lines from ordinary clients, for false positive checks.
    pub baseline: Vec<String>,
    /// How many items of each kind were removed before sharing.
    pub redactions: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub lines: u64,
    pub window_secs: u64,
    /// Requests by status group: `2xx`, `3xx`, `4xx`, `5xx`.
    pub status: BTreeMap<String, u64>,
    pub attacks: Vec<AttackCount>,
    /// Hostile clients only.
    pub clients: Vec<ClientStat>,
    /// The paths hostile clients requested most.
    pub paths: Vec<PathStat>,
    pub agents: Vec<AgentStat>,
    /// True when requests reach this server through a proxy or CDN, so a host
    /// firewall sees the proxy and not the attacker.
    pub behind_proxy: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackCount {
    pub class: AttackClass,
    pub hits: u64,
    pub clients: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientStat {
    pub ip: std::net::IpAddr,
    pub requests: u64,
    pub errors: u64,
    pub auth_failures: u64,
    pub attacks: Vec<AttackClass>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathStat {
    pub path: String,
    pub hostile: u64,
    pub normal: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStat {
    pub agent: String,
    pub hostile: u64,
    pub normal: u64,
}

impl IncidentBundle {
    /// Bounds and shape check for bundles that arrive from the network.
    pub fn check(&self) -> Result<(), String> {
        if self.schema != INCIDENT_SCHEMA {
            return Err(format!("unknown schema {:?}", self.schema));
        }
        check_prose(&self.node, 64)?;
        if self.node.trim().is_empty() {
            return Err("the node name is empty".into());
        }
        check_prose(self.note.as_deref().unwrap_or_default(), 500)?;
        if self.evidence.len() > MAX_EVIDENCE_LINES || self.baseline.len() > MAX_EVIDENCE_LINES {
            return Err("too many log lines".into());
        }
        let bounded = |list: usize| list <= 64;
        let stats = &self.stats;
        if ![
            self.stack.len(),
            self.redactions.len(),
            stats.status.len(),
            stats.attacks.len(),
            stats.clients.len(),
            stats.paths.len(),
            stats.agents.len(),
        ]
        .into_iter()
        .all(bounded)
        {
            return Err("too many entries".into());
        }
        let lines = self.evidence.iter().chain(&self.baseline);
        let words = self.stack.iter().chain(stats.paths.iter().map(|p| &p.path));
        for line in lines.chain(words).chain(stats.agents.iter().map(|a| &a.agent)) {
            check_prose(line, MAX_LINE_CHARS)?;
        }
        Ok(())
    }

    /// `SQL injection and credential stuffing`, worst first.
    pub fn headline(&self) -> String {
        let names: Vec<String> =
            self.stats.attacks.iter().take(3).map(|a| a.class.title().to_owned()).collect();
        if names.is_empty() { "suspicious traffic".into() } else { crate::text::list(&names) }
    }
}

#[cfg(test)]
pub(crate) fn sample() -> IncidentBundle {
    IncidentBundle {
        schema: INCIDENT_SCHEMA.into(),
        incident_id: IncidentId::try_from("cav-20261222-7f3ac2".to_owned()).unwrap(),
        created_at: "2026-12-22T11:12:03Z".into(),
        node: "web-01".into(),
        trigger: Trigger::Manual,
        stack: vec!["nginx".into(), "linux".into()],
        note: None,
        stats: Stats {
            lines: 5000,
            window_secs: 60,
            status: [("2xx".into(), 900), ("4xx".into(), 4100)].into(),
            attacks: vec![
                AttackCount { class: AttackClass::SqlInjection, hits: 200, clients: 1 },
                AttackCount { class: AttackClass::CredentialStuffing, hits: 3800, clients: 1 },
            ],
            clients: vec![
                ClientStat {
                    ip: "203.0.113.7".parse().unwrap(),
                    requests: 3800,
                    errors: 3800,
                    auth_failures: 3800,
                    attacks: vec![AttackClass::CredentialStuffing],
                },
                ClientStat {
                    ip: "198.51.100.23".parse().unwrap(),
                    requests: 200,
                    errors: 150,
                    auth_failures: 0,
                    attacks: vec![AttackClass::SqlInjection],
                },
            ],
            paths: vec![
                PathStat { path: "/login".into(), hostile: 3800, normal: 12 },
                PathStat { path: "/item".into(), hostile: 200, normal: 40 },
            ],
            agents: vec![AgentStat { agent: "sqlmap/1.8".into(), hostile: 200, normal: 0 }],
            behind_proxy: false,
        },
        evidence: vec![
            r#"203.0.113.7 - - [22/Dec/2026:11:12:03 +0000] "POST /login HTTP/1.1" 401 12 "-" "Mozilla/5.0""#.into(),
            r#"198.51.100.23 - - [22/Dec/2026:11:12:03 +0000] "GET /item?id=1' OR '1'='1 HTTP/1.1" 500 12 "-" "sqlmap/1.8""#.into(),
        ],
        baseline: vec![
            r#"[CLIENT_1] - - [22/Dec/2026:11:12:03 +0000] "GET /item?id=4 HTTP/1.1" 200 812 "-" "Mozilla/5.0 Chrome/131.0.0.0""#.into(),
        ],
        redactions: [("email".into(), 3)].into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_a_fixed_shape() {
        let id = IncidentId::new().unwrap();
        assert_eq!(IncidentId::try_from(id.as_str().to_owned()), Ok(id));
        for bad in
            ["", "cav-1-2", "cav-20261222-../../", "cav-20261222-7F3AC2", "cav-2026122x-7f3ac2"]
        {
            assert!(IncidentId::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn bundles_are_bounded() {
        assert_eq!(sample().check(), Ok(()));

        let mut long = sample();
        long.evidence = vec!["x".repeat(MAX_LINE_CHARS + 1)];
        assert!(long.check().is_err());

        let mut many = sample();
        many.evidence = vec!["x".into(); MAX_EVIDENCE_LINES + 1];
        assert!(many.check().is_err());

        let mut escape = sample();
        escape.node = "web\x1b[2J".into();
        assert!(escape.check().is_err());
    }

    /// Keeps the published schema true, for programs that read bundles.
    #[test]
    fn the_published_schema_describes_real_incidents() {
        let text = include_str!("../schemas/incident-bundle.schema.json");
        let schema = jsonschema::validator_for(&serde_json::from_str(text).unwrap()).unwrap();
        let log = crate::logs::synthetic::attack_log(120);
        let context = crate::logs::analyze::Context {
            node: "shop-01".into(),
            trigger: Trigger::Simulation,
            stack: vec!["nginx".into(), "linux".into()],
            note: Some("It started after lunch.".into()),
        };
        let real = crate::logs::analyze::analyze(&log).bundle(context, 100).unwrap();
        for bundle in [sample(), real] {
            let json = serde_json::to_value(&bundle).unwrap();
            let errors: Vec<_> = schema.iter_errors(&json).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "{errors:?}");
        }

        let mut escape = sample();
        escape.evidence[0].push('\u{1b}');
        let mut long = sample();
        long.evidence = vec!["x".into(); MAX_EVIDENCE_LINES + 1];
        for bad in [escape, long] {
            assert!(bad.check().is_err());
            assert!(!schema.is_valid(&serde_json::to_value(&bad).unwrap()));
        }
    }

    #[test]
    fn headline_reads_naturally() {
        assert_eq!(sample().headline(), "SQL injection and credential stuffing");
    }
}
