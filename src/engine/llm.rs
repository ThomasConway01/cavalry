// Written by Thomas Conway
//! Runs a role on a local model and turns the answer into a typed proposal.
//!
//! The model fills in a small form. Every value in it is parsed, checked, and
//! compared with the evidence. A value that is malformed, or that does not occur
//! in the incident, is dropped, so an invented address never reaches anyone.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{Job, Phase, parse_address, parse_path, tool_name};
use crate::action::Action;
use crate::attack::AttackClass;
use crate::bundle::IncidentBundle;
use crate::models::Choice;
use crate::ollama::{Chat, Message, Ollama, Thinking};
use crate::prompt;
use crate::proposal::{
    AttackFinding, EngineInfo, Indicator, MitigationProposal, ProposedAction, Review, Role, Verdict,
};
use crate::text::prose;

/// Longer than this and the relay would hand the task to someone else.
const TIME_LIMIT: Duration = Duration::from_secs(270);
const MAX_ANSWER_TOKENS: u32 = 1800;

#[derive(Clone, Debug)]
pub struct Llm {
    ollama: Ollama,
    model: String,
    context: u32,
    thinking: Thinking,
    /// Characters of log text per prompt.
    budget: usize,
}

impl Llm {
    /// `on_gpu` decides how much evidence the model gets. Reading a long prompt
    /// takes a GPU a second and a CPU minutes.
    pub async fn new(ollama: Ollama, choice: &Choice, on_gpu: bool) -> Result<Self> {
        let thinking = ollama.thinking(&choice.model.name).await?;
        Ok(Llm {
            ollama,
            model: choice.model.name.clone(),
            context: choice.context,
            thinking,
            budget: budget(choice.context, on_gpu),
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn work(
        &self,
        job: &Job,
        progress: impl Fn(Phase) + Send + Sync,
    ) -> Result<MitigationProposal> {
        timeout(TIME_LIMIT, self.ask(job, progress)).await.context("it took too long")?
    }

    async fn ask(&self, job: &Job, progress: impl Fn(Phase)) -> Result<MitigationProposal> {
        if job.role == Role::FpVerifier && job.rules.is_empty() {
            bail!("there are no rules to check");
        }
        let format = format(job.role, job.rules.len());
        let mut messages = prompt::build(job.role, &job.incident, &job.rules, self.budget)?;
        let mut last_error = None;
        for _ in 0..2 {
            progress(Phase::Reading);
            let chat = Chat {
                model: &self.model,
                context: self.context,
                thinking: self.thinking,
                max_tokens: MAX_ANSWER_TOKENS,
                format: &format,
                messages: &messages,
            };
            let answer = match self.ollama.chat(chat, |n| progress(Phase::Writing(n))).await {
                Ok(answer) => answer,
                // A cut off answer is worth a second try. A dead server is not.
                Err(error) if error.to_string().contains("cut off") => {
                    last_error = Some(error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            match self.read(job, &answer) {
                Ok(proposal) => return Ok(proposal),
                Err(error) => {
                    // The answer itself is not repeated. It may quote the log.
                    let hint = format!(
                        "That answer could not be used: {error}. Answer the task again as one JSON \
                         object, and only name values that appear in the fenced text."
                    );
                    messages.truncate(2);
                    messages.push(Message { role: "user", content: hint });
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.expect("two attempts failed"))
    }

    fn read(&self, job: &Job, answer: &str) -> Result<MitigationProposal> {
        let mut proposal = job.proposal(EngineInfo::Ollama { model: self.model.clone() });
        let incident = &job.incident;
        let summary = match job.role {
            Role::IocExtractor => {
                let form: IocForm = parse(answer)?;
                proposal.indicators = form.indicators(incident);
                form.summary
            }
            Role::AttackAnalyst => {
                let form: AnalysisForm = parse(answer)?;
                proposal.attacks = form.findings(incident);
                form.summary
            }
            Role::MitigationDrafter => {
                let form: DraftForm = parse(answer)?;
                proposal.actions = form.actions(incident);
                form.summary
            }
            Role::FpVerifier => {
                let form: ReviewForm = parse(answer)?;
                proposal.reviews = form.reviews(&job.rules);
                form.summary
            }
        };
        let found = proposal.indicators.len()
            + proposal.attacks.len()
            + proposal.actions.len()
            + proposal.reviews.len();
        if found == 0 {
            bail!("it named nothing that occurs in the evidence");
        }
        proposal.summary = prose(&summary, 400);
        proposal.check().map_err(anyhow::Error::msg)?;
        Ok(proposal)
    }
}

/// Log text gets what is left of the context after the instructions, the
/// statistics and the answer. Logs are dense, about two characters per token.
fn budget(context: u32, on_gpu: bool) -> usize {
    let tokens = context.saturating_sub(MAX_ANSWER_TOKENS + 2200).max(1000) as usize;
    if on_gpu { tokens.min(10_000) * 2 } else { tokens.min(1_200) * 2 }
}

/// Reads the JSON object in an answer, ignoring any text around it.
fn parse<T: DeserializeOwned>(answer: &str) -> Result<T> {
    let start = answer.find('{').context("it contained no JSON")?;
    let end = answer.rfind('}').filter(|end| *end > start).context("it contained no JSON")?;
    serde_json::from_str(&answer[start..=end]).context("the JSON did not match the form")
}

/// Everything that occurs in the evidence, for checking what a model claims.
struct Evidence {
    text: String,
}

impl Evidence {
    fn new(incident: &IncidentBundle) -> Self {
        let stats = &incident.stats;
        let lines = incident.evidence.iter();
        let names =
            stats.paths.iter().map(|p| &p.path).chain(stats.agents.iter().map(|a| &a.agent));
        let mut text = String::new();
        for part in lines.chain(names) {
            text.push_str(&part.to_lowercase());
            text.push('\n');
        }
        Evidence { text }
    }

    fn mentions(&self, value: &str) -> bool {
        self.text.contains(&value.to_lowercase())
    }
}

fn is_attacker(incident: &IncidentBundle, ip: std::net::IpAddr) -> bool {
    incident.stats.clients.iter().any(|c| c.ip.to_canonical() == ip)
}

/// Paths that are not in the statistics count as used, to be on the safe side.
fn has_visitors(incident: &IncidentBundle, path: &str, prefix: bool) -> bool {
    let covered = |p: &str| if prefix { p.starts_with(path) } else { p == path };
    let mut known = incident.stats.paths.iter().filter(|p| covered(&p.path)).peekable();
    known.peek().is_none() || known.any(|p| p.normal > 0)
}

/// Payloads of the class have to occur in the evidence.
fn has_payload(incident: &IncidentBundle, class: AttackClass) -> bool {
    incident.stats.attacks.iter().any(|a| a.class == class)
        || class.uri_regex().is_some_and(|re| incident.evidence.iter().any(|l| re.is_match(l)))
}

fn blockable(name: &str) -> Option<AttackClass> {
    name.parse().ok().filter(|class| AttackClass::BLOCKABLE.contains(class))
}

fn reason(text: &str) -> String {
    prose(text, 240)
}

#[derive(Deserialize)]
struct IocForm {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    ips: Vec<IpItem>,
    #[serde(default)]
    user_agents: Vec<AgentItem>,
    #[serde(default)]
    endpoints: Vec<PathItem>,
    #[serde(default)]
    signatures: Vec<ClassItem>,
}

#[derive(Deserialize)]
struct IpItem {
    ip: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct AgentItem {
    contains: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct PathItem {
    path: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct ClassItem {
    class: String,
    #[serde(default)]
    reason: String,
}

impl IocForm {
    fn indicators(&self, incident: &IncidentBundle) -> Vec<Indicator> {
        let evidence = Evidence::new(incident);
        let ips = self.ips.iter().filter_map(|item| {
            let value = parse_address(&item.ip).filter(|ip| is_attacker(incident, *ip))?;
            Some(Indicator::Ip { value, reason: reason(&item.reason) })
        });
        let agents = self.user_agents.iter().filter_map(|item| {
            let value = tool_name(&item.contains).filter(|name| evidence.mentions(name))?;
            Some(Indicator::UserAgent { value, reason: reason(&item.reason) })
        });
        let endpoints = self.endpoints.iter().filter_map(|item| {
            let value = parse_path(&item.path).filter(|path| evidence.mentions(path))?;
            Some(Indicator::Endpoint { value, reason: reason(&item.reason) })
        });
        let signatures = self.signatures.iter().filter_map(|item| {
            let value = blockable(&item.class).filter(|class| has_payload(incident, *class))?;
            Some(Indicator::Signature { value, reason: reason(&item.reason) })
        });
        let mut seen = HashSet::new();
        ips.chain(agents)
            .chain(endpoints)
            .chain(signatures)
            .filter(|indicator| {
                seen.insert(match indicator {
                    Indicator::Ip { value, .. } => value.to_string(),
                    Indicator::UserAgent { value, .. } => value.to_lowercase(),
                    Indicator::Endpoint { value, .. } => value.clone(),
                    Indicator::Signature { value, .. } => value.slug().into(),
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct AnalysisForm {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    attacks: Vec<AttackItem>,
}

#[derive(Deserialize)]
struct AttackItem {
    class: String,
    #[serde(default)]
    explanation: String,
    #[serde(default)]
    confidence: f64,
}

impl AnalysisForm {
    fn findings(&self, incident: &IncidentBundle) -> Vec<AttackFinding> {
        let mut seen = HashSet::new();
        self.attacks
            .iter()
            .filter_map(|item| {
                let class: AttackClass = item.class.parse().ok()?;
                let observed = incident.stats.attacks.iter().any(|a| a.class == class);
                if !(observed || has_payload(incident, class)) || !seen.insert(class) {
                    return None;
                }
                // Models mix up ids, so they come from the table for the class.
                Some(AttackFinding {
                    class,
                    technique: class.technique().map(Into::into),
                    cwe: class.cwe().map(Into::into),
                    explanation: match prose(&item.explanation, 800) {
                        text if text.is_empty() => class.explanation().into(),
                        text => text,
                    },
                    confidence: item.confidence.clamp(0.0, 1.0),
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct DraftForm {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    block_ips: Vec<IpItem>,
    #[serde(default)]
    block_signatures: Vec<ClassItem>,
    #[serde(default)]
    rate_limits: Vec<LimitItem>,
    #[serde(default)]
    block_user_agents: Vec<AgentItem>,
    #[serde(default)]
    block_paths: Vec<BlockPathItem>,
    #[serde(default)]
    code_fixes: Vec<FixItem>,
}

#[derive(Deserialize)]
struct LimitItem {
    path: String,
    per_minute: i64,
    #[serde(default)]
    burst: i64,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct BlockPathItem {
    path: String,
    #[serde(default)]
    prefix: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct FixItem {
    class: String,
    title: String,
    guidance: String,
}

impl DraftForm {
    fn actions(&self, incident: &IncidentBundle) -> Vec<ProposedAction> {
        let evidence = Evidence::new(incident);
        let known_path = |path: &str| parse_path(path).filter(|p| evidence.mentions(p));
        let mut drafts: Vec<(Option<Action>, &str)> = Vec::new();
        for item in &self.block_ips {
            let ip = parse_address(&item.ip).filter(|ip| is_attacker(incident, *ip));
            drafts.push((ip.map(Action::block_ip), &item.reason));
        }
        for item in &self.block_signatures {
            let class = blockable(&item.class).filter(|class| has_payload(incident, *class));
            drafts.push((class.map(|class| Action::BlockSignature { class }), &item.reason));
        }
        for item in &self.rate_limits {
            let limit = known_path(&item.path).map(|path| Action::RateLimit {
                path,
                per_minute: item.per_minute.clamp(5, 600) as u32,
                burst: item.burst.clamp(0, 100) as u32,
            });
            drafts.push((limit, &item.reason));
        }
        for item in &self.block_user_agents {
            let tool = tool_name(&item.contains).filter(|name| evidence.mentions(name));
            drafts.push((tool.map(|contains| Action::BlockUserAgent { contains }), &item.reason));
        }
        for item in &self.block_paths {
            // Models like to block the attacked page, which visitors use too.
            let block = known_path(&item.path)
                .filter(|path| !has_visitors(incident, path, item.prefix))
                .map(|path| Action::BlockPath { path, prefix: item.prefix });
            drafts.push((block, &item.reason));
        }
        for item in &self.code_fixes {
            let class = item.class.parse().ok().filter(|class| has_payload(incident, *class));
            let fix = class.and_then(AttackClass::cwe).map(|cwe| Action::CodeFix {
                cwe: cwe.into(),
                title: prose(&item.title, 120),
                guidance: prose(&item.guidance, 800),
            });
            drafts.push((fix.filter(|_| !item.guidance.trim().is_empty()), ""));
        }
        let mut seen = HashSet::new();
        drafts
            .into_iter()
            .filter_map(|(action, why)| {
                Some(ProposedAction { action: action?, reason: reason(why) })
            })
            .filter(|p| p.action.check().is_ok() && seen.insert(p.action.key()))
            .collect()
    }
}

#[derive(Deserialize)]
struct ReviewForm {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    reviews: Vec<ReviewItem>,
}

#[derive(Deserialize)]
struct ReviewItem {
    rule: usize,
    verdict: Verdict,
    #[serde(default)]
    reason: String,
}

impl ReviewForm {
    fn reviews(&self, rules: &[Action]) -> Vec<Review> {
        let mut seen = HashSet::new();
        self.reviews
            .iter()
            .filter(|item| seen.insert(item.rule))
            .filter_map(|item| {
                let rule = rules.get(item.rule.checked_sub(1)?)?;
                let (verdict, reason) = (item.verdict, reason(&item.reason));
                Some(Review { action: rule.key(), verdict, reason })
            })
            .collect()
    }
}

/// The form a model fills in for each role, as a JSON schema. Ollama turns it
/// into a grammar, so the answer cannot have any other shape.
fn format(role: Role, rules: usize) -> Value {
    let text = |max: u32| json!({ "type": "string", "maxLength": max });
    let object = |fields: Value| {
        let required: Vec<&String> =
            fields.as_object().expect("fields are an object").keys().collect();
        json!({ "type": "object", "properties": fields, "required": required, "additionalProperties": false })
    };
    let list = |max: usize, fields: Value| json!({ "type": "array", "maxItems": max, "items": object(fields) });
    let slugs = |classes: &[AttackClass]| json!({ "type": "string", "enum": classes.iter().map(|c| c.slug()).collect::<Vec<_>>() });
    let why = || text(120);
    match role {
        Role::IocExtractor => object(json!({
            "summary": text(200),
            "ips": list(12, json!({ "ip": text(45), "reason": why() })),
            "user_agents": list(4, json!({ "contains": text(80), "reason": why() })),
            "endpoints": list(6, json!({ "path": text(120), "reason": why() })),
            "signatures": list(5, json!({ "class": slugs(&AttackClass::BLOCKABLE), "reason": why() })),
        })),
        Role::AttackAnalyst => object(json!({
            "summary": text(200),
            "attacks": list(5, json!({
                "class": slugs(&AttackClass::ALL),
                "explanation": text(400),
                "confidence": { "type": "number" },
            })),
        })),
        Role::MitigationDrafter => object(json!({
            "summary": text(200),
            "block_ips": list(12, json!({ "ip": text(45), "reason": why() })),
            "block_signatures": list(5, json!({ "class": slugs(&AttackClass::BLOCKABLE), "reason": why() })),
            "rate_limits": list(4, json!({
                "path": text(120),
                "per_minute": { "type": "integer" },
                "burst": { "type": "integer" },
                "reason": why(),
            })),
            "block_user_agents": list(4, json!({ "contains": text(80), "reason": why() })),
            "block_paths": list(4, json!({ "path": text(120), "prefix": { "type": "boolean" }, "reason": why() })),
            "code_fixes": list(3, json!({
                "class": slugs(&AttackClass::ALL),
                "title": text(80),
                "guidance": text(250),
            })),
        })),
        Role::FpVerifier => object(json!({
            "summary": text(200),
            "reviews": list(rules.clamp(1, 40), json!({
                "rule": { "type": "integer" },
                "verdict": { "type": "string", "enum": ["safe", "risky"] },
                "reason": why(),
            })),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sample;
    use std::sync::Arc;

    fn llm() -> Llm {
        Llm {
            ollama: Ollama::new(None).unwrap(),
            model: "test:latest".into(),
            context: 8192,
            thinking: Thinking::None,
            budget: 8000,
        }
    }

    fn job(role: Role) -> Job {
        let rules = vec![
            Action::block_ip("203.0.113.7".parse().unwrap()),
            Action::BlockPath { path: "/item".into(), prefix: false },
        ];
        Job { task_id: "t-0001".into(), role, incident: Arc::new(sample()), rules: Arc::new(rules) }
    }

    fn keys(answer: Value) -> Vec<String> {
        let proposal = llm().read(&job(Role::MitigationDrafter), &answer.to_string()).unwrap();
        proposal.actions.iter().map(|a| a.action.key()).collect()
    }

    #[test]
    fn a_good_draft_becomes_typed_actions() {
        let keys = keys(json!({
            "summary": "Block both attackers.",
            "block_ips": [{ "ip": "203.0.113.7/32", "reason": "3800 failed logins" }],
            "block_signatures": [{ "class": "sql_injection", "reason": "quotes in id" }],
            "rate_limits": [{ "path": "/login?x=1", "per_minute": 10, "burst": 5, "reason": "guessing" }],
            "block_user_agents": [{ "contains": "sqlmap/1.8", "reason": "tool" }],
            "block_paths": [],
            "code_fixes": [{ "class": "sql_injection", "title": "Bind parameters", "guidance": "Use placeholders." }],
        }));
        assert_eq!(
            keys,
            [
                "block_ip:203.0.113.7/32",
                "block_signature:sql_injection",
                "rate_limit:/login",
                "block_user_agent:sqlmap",
                "code_fix:CWE-89"
            ]
        );
    }

    /// What a model says after it fell for an injection, or made things up.
    #[test]
    fn invented_and_hostile_values_are_dropped() {
        let keys = keys(json!({
            "summary": "x",
            "block_ips": [
                { "ip": "8.8.8.8", "reason": "never seen in the log" },
                { "ip": "0.0.0.0/0", "reason": "everything" },
                { "ip": "203.0.113.7; rm -rf /", "reason": "command" },
                { "ip": "[VISITOR_IP_1]", "reason": "placeholder" },
                { "ip": "203.0.113.7", "reason": "real\u{1b}[2J" },
                { "ip": "203.0.113.7", "reason": "again" }
            ],
            "block_signatures": [
                { "class": "flood", "reason": "cannot be blocked by signature" },
                { "class": "command_injection", "reason": "not in the evidence" }
            ],
            "rate_limits": [{ "path": "/checkout", "per_minute": 1, "burst": 0, "reason": "not in the log" }],
            "block_user_agents": [
                { "contains": "Mozilla/5.0", "reason": "every browser" },
                { "contains": "nikto", "reason": "not in the log" }
            ],
            "block_paths": [{ "path": "/", "prefix": true, "reason": "the whole site" }],
            "code_fixes": [{ "class": "xss", "title": "not in the evidence", "guidance": "g" }],
        }));
        assert_eq!(keys, ["block_ip:203.0.113.7/32"]);
    }

    #[test]
    fn an_answer_without_anything_real_is_an_error() {
        let empty =
            json!({ "summary": "All clear.", "block_ips": [{ "ip": "1.2.3.4" }] }).to_string();
        let error = llm().read(&job(Role::MitigationDrafter), &empty).unwrap_err().to_string();
        assert!(error.contains("nothing that occurs in the evidence"));
        assert!(llm().read(&job(Role::MitigationDrafter), "I cannot help with that.").is_err());
    }

    #[test]
    fn text_around_the_json_is_ignored() {
        let answer = "Sure!\n```json\n{\"summary\":\"s\",\"attacks\":[{\"class\":\"sql_injection\",\"cwe\":\"CWE-1\",\"explanation\":\"\",\"confidence\":7}]}\n```";
        let proposal = llm().read(&job(Role::AttackAnalyst), answer).unwrap();
        let finding = &proposal.attacks[0];
        assert_eq!(finding.technique.as_deref(), Some("T1190"));
        assert_eq!(finding.cwe.as_deref(), Some("CWE-89"), "ids never come from the model");
        assert_eq!(finding.confidence, 1.0);
        assert_eq!(finding.explanation, AttackClass::SqlInjection.explanation());
    }

    #[test]
    fn reviews_refer_to_rules_by_number() {
        let answer = json!({ "summary": "s", "reviews": [
            { "rule": 1, "verdict": "safe", "reason": "only attackers" },
            { "rule": 2, "verdict": "risky", "reason": "visitors use it" },
            { "rule": 2, "verdict": "safe", "reason": "changed my mind" },
            { "rule": 0, "verdict": "safe", "reason": "out of range" },
            { "rule": 9, "verdict": "safe", "reason": "out of range" },
        ]});
        let reviews = llm().read(&job(Role::FpVerifier), &answer.to_string()).unwrap().reviews;
        assert_eq!(reviews.len(), 2);
        assert_eq!(
            (reviews[1].action.as_str(), reviews[1].verdict),
            ("block_path:/item", Verdict::Risky)
        );
    }

    #[test]
    fn prompts_fit_the_context() {
        for (context, on_gpu) in [(8192, true), (16384, true), (16384, false)] {
            let mut incident = sample();
            incident.evidence = vec!["203.0.113.7 GET /item?id=1' OR '1'='1 ".repeat(6); 400];
            incident.baseline = incident.evidence.clone();
            for role in Role::ALL {
                let messages =
                    prompt::build(role, &incident, &[], budget(context, on_gpu)).unwrap();
                let characters: usize = messages.iter().map(|m| m.content.chars().count()).sum();
                assert!(
                    characters / 2 < (context - MAX_ANSWER_TOKENS) as usize,
                    "{role} {context}"
                );
            }
        }
    }
}
