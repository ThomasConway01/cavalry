// Written by Thomas Conway
//! Does the work of one role on one incident, with a local model or with the
//! built-in rules. Both produce the same typed proposal.

mod llm;
mod rules;

pub use llm::Llm;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::action::{Action, check_agent, check_path};
use crate::attack::scanner_in;
use crate::bundle::IncidentBundle;
use crate::logs::parse::path_of;
use crate::proposal::{EngineInfo, MitigationProposal, Role};

/// One piece of work, as a helper sees it after decrypting it.
#[derive(Clone, Debug)]
pub struct Job {
    pub task_id: String,
    pub role: Role,
    pub incident: Arc<IncidentBundle>,
    /// The candidate rules, for the false positive check.
    pub rules: Arc<Vec<Action>>,
}

/// What a helper is doing right now, for the attacked node's screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The model is loading or reading the evidence.
    Reading,
    /// The model has produced this many tokens so far.
    Writing(u32),
}

#[derive(Clone, Debug)]
pub enum Engine {
    Rules,
    Llm(Llm),
}

impl Engine {
    pub fn info(&self) -> EngineInfo {
        match self {
            Engine::Rules => EngineInfo::Rules,
            Engine::Llm(llm) => EngineInfo::Ollama { model: llm.model().into() },
        }
    }

    /// Always returns a proposal that passes [`MitigationProposal::check`]. When
    /// a model fails to give a usable answer the built-in rules take over, and
    /// the proposal says so.
    pub async fn run(
        &self,
        job: &Job,
        progress: impl Fn(Phase) + Send + Sync,
    ) -> MitigationProposal {
        let started = Instant::now();
        let mut proposal = match self {
            Engine::Rules => rules::work(job),
            Engine::Llm(llm) => match llm.work(job, progress).await {
                Ok(proposal) => proposal,
                Err(error) => {
                    let mut proposal = rules::work(job);
                    let why = crate::text::clean(&error.to_string(), 160);
                    proposal.summary = format!("Built-in rules, because the model failed: {why}");
                    proposal
                }
            },
        };
        proposal.elapsed_ms = started.elapsed().as_millis() as u64;
        debug_assert_eq!(proposal.check(), Ok(()));
        proposal
    }
}

impl Job {
    fn proposal(&self, engine: EngineInfo) -> MitigationProposal {
        MitigationProposal::new(
            self.incident.incident_id.clone(),
            self.task_id.clone(),
            self.role,
            engine,
        )
    }
}

/// Reduces a user agent to the part that identifies the tool, `sqlmap` out of
/// `sqlmap/1.8.2#stable (https://sqlmap.org)`. Browsers give `None`.
fn tool_name(agent: &str) -> Option<String> {
    let lower = agent.to_lowercase();
    if let Some(scanner) = scanner_in(&lower) {
        return Some(scanner.to_owned());
    }
    let name = agent.trim().split(['/', ' ', ';', '(', ',']).next()?;
    check_agent(name).is_ok().then(|| name.to_owned())
}

/// Accepts `203.0.113.7`, `203.0.113.7/32` and `203.0.113.7:443`.
fn parse_address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let bare = text.split_once('/').map_or(text, |(ip, _)| ip);
    crate::logs::parse::parse_ip(bare).map(|ip| ip.to_canonical())
}

/// The path of a request, if it can be used in a rule.
fn parse_path(text: &str) -> Option<String> {
    let path = path_of(text.trim()).trim_end_matches('*');
    check_path(path).is_ok().then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_are_named_and_browsers_are_not() {
        let name = |agent| tool_name(agent);
        assert_eq!(name("sqlmap/1.8.2#stable (https://sqlmap.org)").as_deref(), Some("sqlmap"));
        assert_eq!(name("Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)").as_deref(), Some("nikto"));
        assert_eq!(name("python-requests/2.31.0").as_deref(), Some("python-requests"));
        assert_eq!(name("Go-http-client/1.1").as_deref(), Some("Go-http-client"));
        assert_eq!(name("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"), None);
        assert_eq!(name("-"), None);
    }

    #[test]
    fn values_are_read_leniently_but_never_loosely() {
        let ip = "203.0.113.7".parse().ok();
        for text in ["203.0.113.7", " 203.0.113.7/32", "203.0.113.7:443"] {
            assert_eq!(parse_address(text), ip, "{text}");
        }
        assert_eq!(parse_address("[VISITOR_IP_1]"), None);
        assert_eq!(parse_address("203.0.113.7; rm -rf /"), None);
        assert_eq!(parse_path("/login?user=bob").as_deref(), Some("/login"));
        assert_eq!(parse_path("/admin/*").as_deref(), Some("/admin/"));
        assert_eq!(parse_path("/a\"; return 200"), None);
    }
}
