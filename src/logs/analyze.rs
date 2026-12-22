// Written by Thomas Conway
//! Works out who is attacking, how, and which lines prove it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::thread;

use serde::{Deserialize, Serialize};

use super::parse::{Line, parse};
use crate::action::Action;
use crate::attack::{AttackClass, ClassSet};
use crate::bundle::{
    AgentStat, AttackCount, ClientStat, INCIDENT_SCHEMA, IncidentBundle, IncidentId,
    MAX_LINE_CHARS, PathStat, Stats, Trigger,
};
use crate::clock;
use crate::redact::Redactor;
use crate::safety::{is_cdn, is_private};

/// What one client did.
#[derive(Clone, Debug, Default)]
pub struct Client {
    pub requests: u64,
    pub errors: u64,
    pub auth_failures: u64,
    pub payloads: u64,
    pub probes: u64,
    pub classes: ClassSet,
}

pub struct Analysis<'a> {
    pub lines: Vec<Line<'a>>,
    pub clients: HashMap<IpAddr, Client>,
    pub hostile: HashSet<IpAddr>,
    /// Attack classes seen, most serious first.
    pub attacks: Vec<AttackCount>,
    pub window_secs: u64,
}

/// Where a rule would have applied, measured on this machine's own log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    pub attack_hits: u64,
    pub attack_total: u64,
    pub normal_hits: u64,
    pub normal_total: u64,
}

impl Replay {
    /// True when the rule would have turned away a noticeable share of ordinary
    /// requests: more than one in two hundred, and more than two in total.
    pub fn hurts_visitors(&self) -> bool {
        self.normal_hits > 2 && self.normal_hits * 200 > self.normal_total
    }
}

/// Parses `text` and finds the hostile clients. Large logs are split across
/// all cores.
pub fn analyze(text: &str) -> Analysis<'_> {
    let lines = parse_all(text);

    let mut clients: HashMap<IpAddr, Client> = HashMap::new();
    let (mut first, mut last) = (i64::MAX, i64::MIN);
    for line in &lines {
        if let Some(time) = line.time {
            first = first.min(time);
            last = last.max(time);
        }
        let Some(ip) = line.ip else { continue };
        let client = clients.entry(ip).or_default();
        client.requests += 1;
        client.errors += u64::from(line.is_error());
        client.auth_failures += u64::from(line.auth_failure);
        client.payloads += u64::from(line.classes.has_payload());
        client.probes += u64::from(line.classes.contains(AttackClass::SensitiveFileProbe));
        for class in line.classes.iter() {
            client.classes.insert(class);
        }
    }
    let window_secs = last.saturating_sub(first).max(0) as u64;

    let failures: u64 = clients.values().map(|c| c.auth_failures).sum();
    let busy = flood_threshold(&clients, window_secs);
    let mut hostile = HashSet::new();
    for (ip, client) in &mut clients {
        if client.requests >= busy {
            client.classes.insert(AttackClass::Flood);
        }
        if is_hostile(client, failures) {
            hostile.insert(*ip);
        }
    }

    let attacks = count_attacks(&lines, &clients, &hostile);
    Analysis { lines, clients, hostile, attacks, window_secs }
}

fn is_hostile(client: &Client, all_failures: u64) -> bool {
    let share = |part: u64, percent: u64| part * 100 >= client.requests * percent;
    // Payloads are never innocent, but one odd search should not condemn a visitor.
    client.payloads >= 3
        || (client.payloads >= 1 && share(client.payloads, 50))
        || client.auth_failures >= 10
        // A botnet spreads its guesses thin, a few per address.
        || (client.auth_failures >= 3 && share(client.auth_failures, 80) && all_failures >= 50)
        || client.probes >= 5
        || (client.classes.contains(AttackClass::Scanner) && client.requests >= 3)
        || client.classes.contains(AttackClass::Flood)
}

/// Requests from one client that count as a flood: ten a second, and twenty
/// times what the median client does.
fn flood_threshold(clients: &HashMap<IpAddr, Client>, window_secs: u64) -> u64 {
    let mut counts: Vec<u64> = clients.values().map(|c| c.requests).collect();
    if counts.len() < 3 {
        return u64::MAX;
    }
    counts.sort_unstable();
    let median = counts[counts.len() / 2];
    (window_secs.max(30) * 10).max(median * 20)
}

fn count_attacks(
    lines: &[Line],
    clients: &HashMap<IpAddr, Client>,
    hostile: &HashSet<IpAddr>,
) -> Vec<AttackCount> {
    let mut found: HashMap<AttackClass, (u64, HashSet<IpAddr>)> = HashMap::new();
    for line in lines {
        let from_hostile = line.ip.is_some_and(|ip| hostile.contains(&ip));
        for class in line.classes.iter() {
            // A visitor who mistypes a password is not an attack.
            if from_hostile || ClassSet::from(class).has_payload() {
                let entry = found.entry(class).or_default();
                entry.0 += 1;
                entry.1.extend(line.ip);
            }
        }
    }
    let floods = || clients.iter().filter(|(_, c)| c.classes.contains(AttackClass::Flood));
    if floods().next().is_some() {
        let requests = floods().map(|(_, c)| c.requests).sum();
        found.insert(AttackClass::Flood, (requests, floods().map(|(ip, _)| *ip).collect()));
    }

    let mut counts: Vec<AttackCount> = found
        .into_iter()
        .map(|(class, (hits, clients))| AttackCount { class, hits, clients: clients.len() as u64 })
        .collect();
    let score = |a: &AttackCount| f64::from(a.class.weight()) * (1.0 + a.hits as f64).log2();
    counts.sort_by(|a, b| score(b).total_cmp(&score(a)).then(a.class.cmp(&b.class)));
    counts
}

fn parse_all(text: &str) -> Vec<Line<'_>> {
    const WORTH_SPLITTING: usize = 1 << 20;
    let cores = thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    if text.len() < WORTH_SPLITTING || cores == 1 {
        return text.lines().filter_map(parse).collect();
    }
    let parts: Vec<Vec<Line>> = thread::scope(|scope| {
        let workers: Vec<_> = split_at_lines(text, cores)
            .into_iter()
            .map(|part| scope.spawn(move || part.lines().filter_map(parse).collect()))
            .collect();
        workers.into_iter().map(|w| w.join().expect("the parser does not panic")).collect()
    });
    parts.into_iter().flatten().collect()
}

/// Cuts `text` into about `parts` pieces without splitting a line.
fn split_at_lines(text: &str, parts: usize) -> Vec<&str> {
    let size = text.len() / parts + 1;
    let mut pieces = Vec::with_capacity(parts);
    let mut rest = text;
    while rest.len() > size {
        match memchr::memchr(b'\n', &rest.as_bytes()[size..]) {
            Some(offset) => {
                let (piece, tail) = rest.split_at(size + offset + 1);
                pieces.push(piece);
                rest = tail;
            }
            None => break,
        }
    }
    pieces.push(rest);
    pieces
}

/// Everything about an incident that does not come from the log.
pub struct Context {
    pub node: String,
    pub trigger: Trigger,
    pub stack: Vec<String>,
    pub note: Option<String>,
}

impl<'a> Analysis<'a> {
    pub fn is_attack(&self) -> bool {
        !self.hostile.is_empty() || !self.attacks.is_empty()
    }

    pub fn is_hostile_line(&self, line: &Line) -> bool {
        line.classes.has_payload() || line.ip.is_some_and(|ip| self.hostile.contains(&ip))
    }

    /// True when requests arrive through a proxy or CDN. One that passes on the
    /// client's address leaves no doubt. Without that, most requests have to
    /// come from inside, because health checks do too.
    pub fn behind_proxy(&self) -> bool {
        let share = |test: &dyn Fn(&Line) -> bool, percent| {
            self.lines.iter().filter(|l| test(l)).count() * 100 > self.lines.len() * percent
        };
        let from_inside =
            |l: &Line| l.ip.is_some_and(|ip| is_cdn(ip) || (is_private(ip) && l.status > 0));
        share(&|l| l.proxy.is_some(), 10) || share(&|l| l.proxy.is_some() || from_inside(l), 50)
    }

    /// True when Cloudflare is the proxy.
    pub fn behind_cloudflare(&self) -> bool {
        let through = |l: &&Line| l.proxy.or(l.ip).is_some_and(is_cdn);
        self.lines.iter().filter(through).count() * 10 > self.lines.len()
    }

    /// Hostile clients with a public address, busiest first.
    pub fn attackers(&self) -> Vec<(IpAddr, &Client)> {
        let mut found: Vec<_> = self
            .hostile
            .iter()
            .filter(|ip| !is_private(**ip) && !is_cdn(**ip))
            .filter_map(|ip| self.clients.get(ip).map(|c| (*ip, c)))
            .collect();
        found.sort_by_key(|(ip, c)| {
            (std::cmp::Reverse(c.payloads * 5 + c.auth_failures + c.probes), *ip)
        });
        found
    }

    /// Builds the redacted bundle for the swarm. `max_lines` bounds the evidence.
    pub fn bundle(&self, context: Context, max_lines: usize) -> anyhow::Result<IncidentBundle> {
        const LISTED: usize = 12;
        let attackers = self.attackers();
        let mut redactor = Redactor::new(attackers.iter().map(|(ip, _)| *ip));

        let evidence = self.redact(&mut redactor, self.evidence(max_lines));
        let baseline = self.redact(&mut redactor, self.baseline(max_lines / 3));
        let note = context
            .note
            .as_deref()
            .map(|note| redactor.line(note, 500))
            .filter(|note| !note.is_empty() && redactor.is_clean(note));

        let mut status = BTreeMap::new();
        let mut paths = HashMap::new();
        let mut agents = HashMap::new();
        for line in &self.lines {
            if (100..600).contains(&line.status) {
                *status.entry(format!("{}xx", line.status / 100)).or_default() += 1;
            }
            let hostile = self.is_hostile_line(line);
            if !line.method.is_empty() {
                tally(&mut paths, line.path(), hostile);
            }
            if line.agent.len() > 2 {
                tally(&mut agents, line.agent.as_ref(), hostile);
            }
        }

        let mut clean = |text: &str, max| {
            let out = redactor.line(text, max);
            redactor.is_clean(&out).then_some(out)
        };
        let paths = top(paths, LISTED)
            .into_iter()
            .filter_map(|(path, (hostile, normal))| {
                Some(PathStat { path: clean(path, 200)?, hostile, normal })
            })
            .collect();
        let agents = top(agents, LISTED)
            .into_iter()
            .filter_map(|(agent, (hostile, normal))| {
                Some(AgentStat { agent: clean(agent, 160)?, hostile, normal })
            })
            .collect();

        Ok(IncidentBundle {
            schema: INCIDENT_SCHEMA.into(),
            incident_id: IncidentId::new()?,
            created_at: clock::now_rfc3339(),
            node: context.node,
            trigger: context.trigger,
            stack: context.stack,
            note,
            stats: Stats {
                lines: self.lines.len() as u64,
                window_secs: self.window_secs,
                status,
                attacks: self.attacks.clone(),
                clients: attackers
                    .iter()
                    .take(24)
                    .map(|(ip, c)| ClientStat {
                        ip: *ip,
                        requests: c.requests,
                        errors: c.errors,
                        auth_failures: c.auth_failures,
                        attacks: c.classes.iter().collect(),
                    })
                    .collect(),
                paths,
                agents,
                behind_proxy: self.behind_proxy(),
            },
            evidence,
            baseline,
            redactions: redactor.counts(),
        })
    }

    /// Lines that still look sensitive after redaction are dropped, not sent.
    fn redact(&self, redactor: &mut Redactor, lines: Vec<&Line>) -> Vec<String> {
        lines
            .into_iter()
            .map(|line| redactor.line(line.raw, MAX_LINE_CHARS))
            .collect::<Vec<_>>()
            .into_iter()
            .filter(|line| redactor.is_clean(line))
            .collect()
    }

    /// Picks varied hostile lines: every attack class gets a fair share, and at
    /// most three lines look alike.
    fn evidence(&self, max: usize) -> Vec<&Line<'a>> {
        let share = max / self.attacks.len().max(1);
        let mut picked = Vec::new();
        for attack in &self.attacks {
            let of_class = |line: &&Line| {
                if attack.class == AttackClass::Flood {
                    line.ip
                        .and_then(|ip| self.clients.get(&ip))
                        .is_some_and(|c| c.classes.contains(AttackClass::Flood))
                } else {
                    line.classes.contains(attack.class) && self.is_hostile_line(line)
                }
            };
            picked.extend(varied(
                self.lines.iter().enumerate().filter(|(_, l)| of_class(l)),
                3,
                share,
            ));
        }
        if picked.is_empty() {
            // No known pattern. Errors are the best lead there is.
            picked = varied(
                self.lines.iter().enumerate().filter(|(_, l)| l.is_error() || l.status == 0),
                3,
                max,
            );
        }
        picked.sort_by_key(|(index, _)| *index);
        picked.dedup_by_key(|(index, _)| *index);
        picked.into_iter().map(|(_, line)| line).collect()
    }

    /// Ordinary requests, one per path.
    fn baseline(&self, max: usize) -> Vec<&Line<'a>> {
        let normal = self.lines.iter().enumerate().filter(|(_, l)| {
            l.classes.is_empty() && !l.is_error() && l.status > 0 && !self.is_hostile_line(l)
        });
        varied(normal, 1, max).into_iter().map(|(_, line)| line).collect()
    }

    /// Measures what a set of rules would have stopped in the local log.
    pub fn replay(&self, rules: &[&Action]) -> Replay {
        let mut replay = Replay::default();
        let mut windows: HashMap<(usize, IpAddr, i64), u32> = HashMap::new();
        for line in &self.lines {
            let mut blocked = false;
            for (index, rule) in rules.iter().enumerate() {
                blocked |= match rule {
                    Action::RateLimit { path, per_minute, burst } if line.path() == path => {
                        line.ip.is_some_and(|ip| {
                            let minute = line.time.unwrap_or_default() / 60;
                            let seen = windows.entry((index, ip, minute)).or_default();
                            *seen += 1;
                            *seen > per_minute + burst
                        })
                    }
                    other => !blocked && matches(other, line),
                };
            }
            if self.is_hostile_line(line) {
                replay.attack_total += 1;
                replay.attack_hits += u64::from(blocked);
            } else {
                replay.normal_total += 1;
                replay.normal_hits += u64::from(blocked);
            }
        }
        replay
    }

    /// True when a rule is about something hostile clients really did here. A
    /// helper cannot use this machine to block someone who never attacked it.
    pub fn supports(&self, rule: &Action) -> bool {
        match rule {
            Action::BlockIp { target } => self.hostile.iter().any(|ip| target.contains(ip)),
            Action::RateLimit { path, .. } => {
                self.lines.iter().any(|line| line.path() == path && self.is_hostile_line(line))
            }
            other => {
                self.lines.iter().any(|line| matches(other, line) && self.is_hostile_line(line))
            }
        }
    }
}

fn matches(action: &Action, line: &Line) -> bool {
    match action {
        Action::BlockIp { target } => line.ip.is_some_and(|ip| target.contains(&ip)),
        Action::BlockSignature { class } => {
            class.uri_regex().is_some_and(|re| re.is_match(&line.target))
        }
        Action::BlockUserAgent { contains } => {
            line.agent.to_lowercase().contains(&contains.to_lowercase())
        }
        Action::BlockPath { path, prefix: false } => line.path() == path,
        Action::BlockPath { path, prefix: true } => line.path().starts_with(path.as_str()),
        Action::RateLimit { .. } | Action::CodeFix { .. } => false,
    }
}

/// Takes up to `max` lines, allowing at most `repeat` with the same client,
/// path and status.
fn varied<'l, 'a: 'l>(
    lines: impl Iterator<Item = (usize, &'l Line<'a>)>,
    repeat: usize,
    max: usize,
) -> Vec<(usize, &'l Line<'a>)> {
    let mut seen: HashMap<(Option<IpAddr>, &str, u16), usize> = HashMap::new();
    lines
        .filter(|(_, line)| {
            let who = if repeat == 1 { None } else { line.ip };
            let count = seen.entry((who, line.path(), line.status)).or_default();
            *count += 1;
            *count <= repeat
        })
        .take(max)
        .collect()
}

/// Counts a request as (hostile, normal).
fn tally<'l>(map: &mut HashMap<&'l str, (u64, u64)>, key: &'l str, hostile: bool) {
    let entry = map.entry(key).or_default();
    if hostile { entry.0 += 1 } else { entry.1 += 1 }
}

/// The `n` entries hit most by hostile clients.
fn top<K: Ord + Hash>(map: HashMap<K, (u64, u64)>, n: usize) -> Vec<(K, (u64, u64))> {
    let mut all: Vec<_> = map.into_iter().filter(|(_, (hostile, _))| *hostile > 0).collect();
    all.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    all.truncate(n);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(ip: &str, second: usize, request: &str, status: u16, agent: &str) -> String {
        let (m, s) = (second / 60 % 60, second % 60);
        format!(
            "{ip} - - [22/Dec/2026:11:{m:02}:{s:02} +0000] \"{request} HTTP/1.1\" {status} 512 \"-\" \"{agent}\"\n"
        )
    }

    const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0";

    /// Ten ordinary visitors, one of whom mistypes a password, plus three attackers.
    fn mixed_log() -> String {
        let mut log = String::new();
        for i in 0..300 {
            let visitor = format!("192.0.2.{}", i % 10 + 1);
            log += &access(&visitor, i / 5, &format!("GET /item?id={i}"), 200, BROWSER);
        }
        log += &access("192.0.2.1", 5, "POST /login", 401, BROWSER);
        log += &access("192.0.2.1", 9, "POST /login", 302, BROWSER);
        for i in 0..400 {
            log += &access("203.0.113.7", i / 8, "POST /login", 401, "python-requests/2.31");
        }
        for i in 0..40 {
            log += &access(
                "198.51.100.23",
                i,
                &format!("GET /item?id={i}%27%20OR%201=1--"),
                500,
                "sqlmap/1.8",
            );
            log += &access("198.51.100.99", i, "GET /dl?f=../../../etc/passwd", 403, BROWSER);
        }
        log
    }

    fn context() -> Context {
        Context {
            node: "web-01".into(),
            trigger: Trigger::Manual,
            stack: vec!["nginx".into()],
            note: None,
        }
    }

    #[test]
    fn finds_the_attackers_and_only_them() {
        let log = mixed_log();
        let analysis = analyze(&log);
        let expected: HashSet<IpAddr> =
            ["203.0.113.7", "198.51.100.23", "198.51.100.99"].map(|ip| ip.parse().unwrap()).into();
        assert_eq!(analysis.hostile, expected);
        let classes: HashSet<_> = analysis.attacks.iter().map(|a| a.class).collect();
        assert!(classes.contains(&AttackClass::CredentialStuffing));
        assert!(classes.contains(&AttackClass::SqlInjection));
        assert!(classes.contains(&AttackClass::PathTraversal));
        let stuffing = analysis.attacks.iter().find(|a| a.class == AttackClass::CredentialStuffing);
        assert_eq!(stuffing.unwrap().hits, 400, "the visitor's typo does not count");
        assert!(!analysis.behind_proxy());
    }

    #[test]
    fn quiet_logs_raise_no_alarm() {
        let log: String = (0..500)
            .map(|i| {
                access(
                    &format!("192.0.2.{}", i % 20 + 1),
                    i / 8,
                    &format!("GET /p/{i}"),
                    200,
                    BROWSER,
                )
            })
            .collect();
        assert!(!analyze(&log).is_attack());
        assert!(!analyze("").is_attack());
        assert!(!analyze("\n\n garbage \n").is_attack());
    }

    #[test]
    fn the_bundle_names_attackers_and_hides_visitors() {
        let log = mixed_log();
        let bundle = analyze(&log).bundle(context(), 90).unwrap();
        assert_eq!(bundle.check(), Ok(()));
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(json.contains("203.0.113.7") && json.contains("198.51.100.23"));
        assert!(!json.contains("192.0.2."), "visitor addresses must stay local");
        assert!(bundle.evidence.len() <= 90 && bundle.evidence.len() >= 5);
        assert!(!bundle.baseline.is_empty());
        for wanted in ["/login", "OR 1=1", "etc/passwd"] {
            assert!(bundle.evidence.iter().any(|l| l.contains(wanted)), "no evidence of {wanted}");
        }
        assert_eq!(bundle.stats.paths[0].path, "/login");
    }

    #[test]
    fn json_logs_are_counted_too() {
        let log: String = (0..60)
            .map(|i| {
                format!(
                    r#"{{"ts":{},"request":{{"remote_ip":"203.0.113.7","method":"POST","uri":"/api/login","headers":{{"User-Agent":["curl/8.5"]}}}},"status":401}}"#,
                    1_797_938_000 + i
                ) + "\n"
            })
            .collect();
        let bundle = analyze(&log).bundle(context(), 30).unwrap();
        assert_eq!(
            bundle.stats.paths[0],
            PathStat { path: "/api/login".into(), hostile: 60, normal: 0 }
        );
        assert_eq!(bundle.stats.agents[0].agent, "curl/8.5");
        assert_eq!(bundle.stats.clients[0].auth_failures, 60);
    }

    #[test]
    fn replay_measures_collateral_damage() {
        let log = mixed_log();
        let analysis = analyze(&log);

        let attacker = analysis.replay(&[&Action::block_ip("203.0.113.7".parse().unwrap())]);
        assert_eq!((attacker.attack_hits, attacker.normal_hits), (400, 0));

        let signature = Action::BlockSignature { class: AttackClass::SqlInjection };
        let sqli = analysis.replay(&[&signature]);
        assert_eq!((sqli.attack_hits, sqli.normal_hits), (40, 0));

        let limit = Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 };
        let limited = analysis.replay(&[&limit]);
        assert!(limited.attack_hits > 300 && limited.normal_hits == 0, "{limited:?}");

        let clumsy = Action::BlockPath { path: "/item".into(), prefix: false };
        assert!(analysis.replay(&[&clumsy]).hurts_visitors());
        assert!(!attacker.hurts_visitors());

        let together = analysis.replay(&[&limit, &signature]);
        assert_eq!(together.attack_hits, limited.attack_hits + sqli.attack_hits);
    }

    #[test]
    fn rules_need_a_reason_in_the_local_log() {
        let log = mixed_log();
        let analysis = analyze(&log);
        let ip = |text: &str| Action::block_ip(text.parse().unwrap());
        assert!(analysis.supports(&ip("203.0.113.7")));
        assert!(!analysis.supports(&ip("192.0.2.1")), "a visitor");
        assert!(!analysis.supports(&ip("8.8.8.8")), "never seen here");
        let limit = |path: &str| Action::RateLimit { path: path.into(), per_minute: 9, burst: 0 };
        assert!(analysis.supports(&limit("/login")));
        assert!(!analysis.supports(&limit("/checkout")));
        assert!(!analysis.supports(&Action::BlockSignature { class: AttackClass::Xss }));
    }

    #[test]
    fn a_distributed_attack_is_still_seen() {
        let mut log = mixed_log();
        for bot in 1..=40 {
            for i in 0..4 {
                log += &access(&format!("203.0.113.{}", bot + 100), i, "POST /login", 401, BROWSER);
            }
        }
        assert!(analyze(&log).hostile.len() >= 43);
    }

    #[test]
    fn floods_are_seen() {
        let mut log = mixed_log();
        for i in 0..20_000 {
            log += &access("203.0.113.200", i / 400, "GET /", 200, BROWSER);
        }
        let analysis = analyze(&log);
        assert!(analysis.hostile.contains(&"203.0.113.200".parse().unwrap()));
        assert!(analysis.attacks.iter().any(|a| a.class == AttackClass::Flood && a.hits == 20_000));
    }

    #[test]
    fn splitting_loses_nothing() {
        let log = mixed_log().repeat(12);
        assert!(log.len() > 1 << 20, "large enough to run in parallel");
        assert_eq!(parse_all(&log).len(), log.lines().count());
        assert_eq!(split_at_lines(&log, 7).concat(), log);
        assert_eq!(split_at_lines("no newline at all", 5), ["no newline at all"]);
    }
}
