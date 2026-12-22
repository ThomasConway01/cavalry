// Written by Thomas Conway
//! Whole swarms over real sockets, with the built-in rules as the engine.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cavalry::action::Action;
use cavalry::attack::Family;
use cavalry::bundle::Trigger;
use cavalry::consensus::{self, Standing};
use cavalry::crypto::{Keyring, NodeId, Secret};
use cavalry::defence::{Response, respond};
use cavalry::engine::Engine;
use cavalry::helper::{Event, Helper};
use cavalry::link::{Address, Card, KnownRelays, Link, Member, OpenError};
use cavalry::logs::analyze::{Context, analyze};
use cavalry::logs::detect::{Alarm, Thresholds};
use cavalry::logs::synthetic::{INJECTION, STUFFING, attack_log};
use cavalry::proposal::Role;
use cavalry::relay::{self, Admission, Relay, Settings};
use cavalry::rescue::{Limits, Outcome, call_for_help};
use cavalry::safety::Guardrails;
use cavalry::watch::{self, Source};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const LIMITS: Limits = Limits {
    relay: Duration::ZERO,
    first_helper: Duration::from_secs(3),
    total: Duration::from_secs(20),
};

fn keys(secret: Option<&Secret>) -> Keyring {
    Keyring::generate(secret.cloned()).unwrap()
}

async fn relay(admission: Admission, listen: SocketAddr) -> (Address, JoinHandle<()>) {
    let settings = Settings { listen, admission, keys: keys(None), tls: None, stats: None };
    let (address, relay, _) = relay_with(settings).await;
    (address, relay)
}

async fn relay_with(
    settings: Settings,
) -> (Address, JoinHandle<()>, UnboundedReceiver<relay::Event>) {
    let (events, receiver) = unbounded_channel();
    let relay = Relay::bind(settings, events).await.unwrap();
    let address = relay.address().unwrap().to_string().parse().unwrap();
    (address, tokio::spawn(relay.run()), receiver)
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn member(address: &Address, name: &str, keys: Keyring) -> Member {
    Member {
        address: address.clone(),
        keys: Arc::new(keys),
        name: name.into(),
        known: None,
        may_share: false,
        may_count: true,
    }
}

fn helper(
    address: &Address,
    name: &str,
    keys: Keyring,
) -> (JoinHandle<()>, UnboundedReceiver<Event>) {
    let (events, receiver) = unbounded_channel();
    let helper = Helper { member: member(address, name, keys), engine: Engine::Rules, tier_gb: 8 };
    (tokio::spawn(async move { helper.run(events).await.unwrap() }), receiver)
}

async fn connected(events: &mut UnboundedReceiver<Event>) {
    let wait = async {
        while let Some(event) = events.recv().await {
            if matches!(event, Event::Connected { .. }) {
                return;
            }
        }
        panic!("the helper stopped");
    };
    timeout(Duration::from_secs(10), wait).await.expect("the helper connects");
}

async fn victim(address: &Address, keys: &Keyring) -> Result<Link, OpenError> {
    Link::open(address, keys, &Card { name: "web-01".into(), helper: None }, None).await
}

fn context(trigger: Trigger) -> Context {
    Context { node: "web-01".into(), trigger, stack: vec!["nginx".into()], note: None }
}

/// Everything `cavalry sos` does after it has read the log.
async fn defend(member: &Member, log: &str, trigger: Trigger) -> Response {
    let analysis = analyze(log);
    let incident = analysis.bundle(context(trigger), 90).unwrap();
    let rails = Guardrails::default();
    respond(&analysis, incident, Some(member), &rails, LIMITS, |_, _| true).await.unwrap()
}

/// Reads one page from the relay, the way a browser does.
async fn browse(address: &Address, path: &str) -> String {
    let mut stream = TcpStream::connect((&*address.host, address.port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

async fn sos(address: &Address, keys: &Keyring, log: &str) -> Outcome {
    let incident = analyze(log).bundle(context(Trigger::Simulation), 90).unwrap();
    let mut link = victim(address, keys).await.map_err(anyhow::Error::from).unwrap();
    call_for_help(&mut link, keys, &incident, LIMITS, |_, _| true).await.unwrap()
}

#[tokio::test]
async fn a_swarm_defends_a_node() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    let mut helpers = Vec::new();
    for name in ["gpu-box", "mac-studio", "tower"] {
        let (task, mut events) = helper(&address, name, keys(Some(&secret)));
        connected(&mut events).await;
        helpers.push((task, events));
    }

    let log = attack_log(90);
    let outcome = sos(&address, &keys(Some(&secret)), &log).await;
    assert_eq!(outcome.rejected, []);
    assert_eq!(outcome.helpers.len(), 3);
    for role in Role::ALL {
        assert!(outcome.proposals.iter().any(|p| p.proposal.role == role), "nobody did {role}");
    }

    let analysis = analyze(&log);
    let plan = consensus::build(&outcome.proposals, &analysis, &Guardrails::default());
    for attacker in STUFFING.into_iter().chain([INJECTION]) {
        let label = format!("Block {attacker}");
        let rule = plan.rules.iter().find(|r| r.action.label() == label).expect(&label);
        assert_eq!(rule.standing, Standing::Agreed, "{label}");
    }
    let share = plan.agreed.attack_hits * 100 / plan.agreed.attack_total;
    assert!(share >= 95 && !plan.agreed.hurts_visitors(), "{:?}", plan.agreed);
}

#[tokio::test]
async fn one_helper_is_enough() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    let (_task, mut events) = helper(&address, "gpu-box", keys(Some(&secret)));
    connected(&mut events).await;
    let log = attack_log(60);
    let outcome = sos(&address, &keys(Some(&secret)), &log).await;
    assert_eq!(outcome.proposals.len(), Role::ALL.len());
    let plan = consensus::build(&outcome.proposals, &analyze(&log), &Guardrails::default());
    assert!(!plan.rules.is_empty() && plan.agreed().is_empty(), "one voice is not an agreement");
}

#[tokio::test]
async fn a_helper_that_joins_late_still_helps() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    let late = {
        let (address, secret) = (address.clone(), secret.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            helper(&address, "late", keys(Some(&secret)))
        })
    };
    let outcome = sos(&address, &keys(Some(&secret)), &attack_log(30)).await;
    assert_eq!(outcome.helpers.len(), 1);
    drop(late.await);
}

#[tokio::test]
async fn nobody_answers_when_nobody_is_there() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    let outcome = sos(&address, &keys(Some(&secret)), &attack_log(30)).await;
    assert!(outcome.proposals.is_empty());
}

#[tokio::test]
async fn an_open_relay_keeps_swarms_apart() {
    let (address, _relay) = relay(Admission::Open, local()).await;
    let (ours, theirs) = (Secret::generate().unwrap(), Secret::generate().unwrap());
    let (_task, mut events) = helper(&address, "stranger", keys(Some(&theirs)));
    connected(&mut events).await;
    let outcome = sos(&address, &keys(Some(&ours)), &attack_log(30)).await;
    assert!(outcome.proposals.is_empty(), "a stranger must never see the incident");
    assert!(events.try_recv().is_err(), "nor hear about it");
}

fn why(result: Result<Link, OpenError>) -> String {
    match result {
        Ok(_) => "it was let in".into(),
        Err(OpenError::Denied(error)) => error.to_string(),
        Err(OpenError::Unreachable(error)) => format!("unreachable: {error}"),
    }
}

#[tokio::test]
async fn only_members_get_in() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    assert!(victim(&address, &keys(Some(&secret))).await.is_ok());
    let wrong = keys(Some(&Secret::generate().unwrap()));
    assert!(why(victim(&address, &wrong).await).contains("secret is missing or wrong"));
    assert!(why(victim(&address, &keys(None)).await).contains("secret is missing or wrong"));
}

#[tokio::test]
async fn nothing_goes_to_strangers_without_a_yes() {
    let (address, _relay) = relay(Admission::Open, local()).await;
    let mut helpers = Vec::new();
    for name in ["stranger-1", "stranger-2"] {
        let (task, mut events) = helper(&address, name, keys(None));
        connected(&mut events).await;
        helpers.push((task, events));
    }
    let link = victim(&address, &keys(None)).await.ok().unwrap();
    assert!(link.welcome.public && link.welcome.helpers == 2);
    drop(link);

    let log = attack_log(30);
    let mut node = member(&address, "web-01", keys(None));
    let response = defend(&node, &log, Trigger::Manual).await;
    assert!(response.problem.unwrap().to_string().contains("Nothing was sent"));
    assert!(response.report.helpers.is_empty() && !response.report.plan.rules.is_empty());
    for (_, events) in &mut helpers {
        assert!(events.try_recv().is_err(), "nobody heard about it");
    }

    node.may_share = true;
    let response = defend(&node, &log, Trigger::Manual).await;
    assert!(response.problem.is_none());
    assert_eq!(response.report.helpers.len(), 2);
    assert!(!response.report.plan.agreed().is_empty());
}

#[tokio::test]
async fn defended_attacks_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let stats = Some(dir.path().join("relay-stats.json"));
    let settings = |keys| Settings {
        listen: local(),
        admission: Admission::Open,
        keys,
        tls: None,
        stats: stats.clone(),
    };
    let (address, first, mut told) = relay_with(settings(keys(None))).await;
    let mut helpers = Vec::new();
    for name in ["gpu-box", "mac-studio"] {
        let (task, mut events) = helper(&address, name, keys(None));
        connected(&mut events).await;
        helpers.push((task, events));
    }
    let total = async |address| {
        let page = browse(address, "/stats").await;
        assert!(page.contains("Access-Control-Allow-Origin: *"), "{page}");
        let report: serde_json::Value =
            serde_json::from_str(page.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        report["total"].as_u64().unwrap()
    };
    assert_eq!(total(&address).await, 0);

    let log = attack_log(60);
    let mut quiet = member(&address, "quiet", keys(None));
    (quiet.may_share, quiet.may_count) = (true, false);
    defend(&quiet, &log, Trigger::Manual).await;
    let node = Member { name: "web-01".into(), may_count: true, ..quiet };
    defend(&node, &log, Trigger::Simulation).await;
    assert_eq!(total(&address).await, 0, "a simulation is not an attack");
    let report = defend(&node, &log, Trigger::Watch).await.report;
    assert!(report.plan.agreed.attack_hits > 0);
    let defended = async {
        loop {
            if let relay::Event::Defended { name, total } = told.recv().await.unwrap() {
                return (name, total);
            }
        }
    };
    let defended = timeout(Duration::from_secs(5), defended).await.unwrap();
    assert_eq!(defended, ("web-01".to_owned(), 1));
    assert_eq!(total(&address).await, 1);

    first.abort();
    let _ = first.await;
    let (address, _second, _) = relay_with(settings(keys(None))).await;
    assert_eq!(total(&address).await, 1, "a restart does not reset it");
    let page = browse(&address, "/stats").await;
    assert_eq!(report.plan.findings[0].class.family(), Family::Credential);
    assert!(page.contains(r#""credential":1"#), "{page}");
}

/// Runs against an open relay that is already there, such as the one in
/// `cloudflare/` with `wrangler dev`:
/// `CAVALRY_TEST_RELAY=127.0.0.1:8787 cargo test --test swarm -- --ignored`
#[tokio::test]
#[ignore = "needs a relay in CAVALRY_TEST_RELAY"]
async fn a_relay_that_sleeps_keeps_its_swarm() {
    let address: Address = std::env::var("CAVALRY_TEST_RELAY").unwrap().parse().unwrap();
    let total = async || {
        let page = browse(&address, "/stats").await;
        let body = page.split("\r\n\r\n").nth(1).unwrap().lines().find(|l| l.starts_with('{'));
        let report: serde_json::Value = serde_json::from_str(body.expect(&page)).unwrap();
        report["total"].as_u64().unwrap()
    };
    let before = total().await;
    let mut helpers = Vec::new();
    for name in ["gpu-box", "mac-studio"] {
        let (task, mut events) = helper(&address, name, keys(None));
        connected(&mut events).await;
        helpers.push((task, events));
    }
    for round in 1..=2 {
        let mut node = member(&address, "web-01", keys(None));
        node.may_share = true;
        let response = defend(&node, &attack_log(60), Trigger::Watch).await;
        assert!(response.problem.is_none(), "{:?}", response.problem);
        assert_eq!(response.report.helpers.len(), 2, "round {round}");
        assert!(!response.report.plan.agreed().is_empty());
        let counted = async {
            while total().await != before + round {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        timeout(Duration::from_secs(15), counted).await.expect("the attack is counted");
        // Longer than it takes a Durable Object to fall asleep, and than the time
        // between two pings.
        if round == 1 {
            tokio::time::sleep(Duration::from_secs(25)).await;
        }
    }
    for (_, mut events) in helpers {
        while let Ok(event) = events.try_recv() {
            assert!(!matches!(event, Event::Lost { .. }), "the connection survives");
        }
    }
}

#[tokio::test]
async fn a_private_relay_keeps_its_count_to_itself() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    assert!(browse(&address, "/stats").await.starts_with("HTTP/1.1 404"));
    assert!(browse(&address, "/health").await.starts_with("HTTP/1.1 200"));
    assert!(browse(&address, "/").await.contains("<title>Cavalry"));
}

#[tokio::test]
async fn listed_keys_get_in_without_a_secret() {
    let (web, gpu, stranger) = (keys(None), keys(None), keys(None));
    let listed: Vec<NodeId> = vec![web.id(), gpu.id()];
    let (address, _relay) = relay(Admission::Keys(listed.into_iter().collect()), local()).await;
    let reason = why(victim(&address, &stranger).await);
    assert!(reason.contains(&stranger.id().to_string()), "it says which key to add: {reason}");

    let (_task, mut events) = helper(&address, "gpu-box", gpu);
    connected(&mut events).await;
    let outcome = sos(&address, &web, &attack_log(30)).await;
    assert_eq!(outcome.helpers.len(), 1);
}

#[tokio::test]
async fn helpers_come_back_after_the_relay_restarts() {
    let secret = Secret::generate().unwrap();
    let admission = Admission::Swarm(secret.swarm());
    let (address, first) = relay(admission.clone(), local()).await;
    let (_task, mut events) = helper(&address, "gpu-box", keys(Some(&secret)));
    connected(&mut events).await;
    first.abort();
    let _ = first.await;
    let listen = format!("127.0.0.1:{}", address.port).parse().unwrap();
    let (_, _second) = relay(admission, listen).await;
    connected(&mut events).await;
}

#[tokio::test]
async fn a_swapped_relay_is_noticed() {
    let secret = Secret::generate().unwrap();
    let admission = Admission::Swarm(secret.swarm());
    let dir = tempfile::tempdir().unwrap();
    let known = KnownRelays(dir.path().join("known.json"));
    let node = keys(Some(&secret));
    let card = Card { name: "web-01".into(), helper: None };

    let (address, first) = relay(admission.clone(), local()).await;
    assert!(Link::open(&address, &node, &card, Some(&known)).await.is_ok());
    first.abort();
    let _ = first.await;
    let listen = format!("127.0.0.1:{}", address.port).parse().unwrap();
    let (_, _impostor) = relay(admission, listen).await;
    assert!(why(Link::open(&address, &node, &card, Some(&known)).await).contains("different key"));
}

#[tokio::test]
async fn an_unreachable_relay_says_what_to_do() {
    let port = tokio::net::TcpListener::bind(local()).await.unwrap().local_addr().unwrap().port();
    let address: Address = format!("127.0.0.1:{port}").parse().unwrap();
    let reason = why(victim(&address, &keys(None)).await);
    assert!(reason.contains("Could not reach the relay"), "{reason}");
}

/// A log that grows into an attack ends in a plan, without anyone asking.
#[tokio::test]
async fn the_watcher_calls_the_swarm_on_its_own() {
    let secret = Secret::generate().unwrap();
    let (address, _relay) = relay(Admission::Swarm(secret.swarm()), local()).await;
    let mut helpers = Vec::new();
    for name in ["gpu-box", "mac-studio"] {
        let (task, mut events) = helper(&address, name, keys(Some(&secret)));
        connected(&mut events).await;
        helpers.push((task, events));
    }

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("nginx-access.log");
    std::fs::write(&log, "").unwrap();
    let settings = watch::Settings {
        node: "web-01".into(),
        logs: vec![log.clone()],
        member: Some(member(&address, "web-01", keys(Some(&secret)))),
        rails: Guardrails::default(),
        limits: LIMITS,
        is_urgent: true,
    };
    let (events, mut seen) = unbounded_channel();
    let source = Source::open(log.clone()).unwrap();
    let watcher = tokio::spawn(watch::run(vec![source], Thresholds::default(), settings, events));

    let text = attack_log(90);
    let calm: String = text.lines().take(100).map(|line| format!("{line}\n")).collect();
    std::fs::write(&log, &calm).unwrap();
    assert!(timeout(Duration::from_secs(1), seen.recv()).await.is_err(), "normal traffic is quiet");

    std::fs::write(&log, &text).unwrap();
    let mut next = async || timeout(Duration::from_secs(20), seen.recv()).await.unwrap().unwrap();
    let watch::Event::Alarm(Alarm { reasons, .. }) = next().await else {
        panic!("expected an alarm")
    };
    assert!(reasons.iter().any(|r| r.contains("failed logins")), "{reasons:?}");
    let watch::Event::Urgent { rules, incident_id: Some(incident_id), .. } = next().await else {
        panic!("expected to hear who to block before the swarm answers")
    };
    assert!(rules.len() >= 2);
    let watch::Event::Answered(response) = next().await else { panic!("expected an answer") };
    assert!(response.problem.is_none());
    assert_eq!(*response.report.id(), incident_id);
    assert_eq!(response.report.incident.trigger, Trigger::Watch);
    assert_eq!(response.report.helpers.len(), 2);
    assert!(response.report.plan.agreed().len() >= 4);

    // Someone else joins the attack while the alarm is still quiet.
    let more: String = text
        .lines()
        .filter(|line| line.starts_with("192.0.2.66"))
        .map(|line| format!("{}\n", line.replacen("192.0.2.66", "203.0.113.250", 1)))
        .collect();
    std::fs::write(&log, text + &more).unwrap();
    let newcomer = Action::block_ip("203.0.113.250".parse().unwrap());
    loop {
        let watch::Event::Urgent { rules, incident_id: None, .. } = next().await else {
            panic!("the swarm is not called twice")
        };
        if rules.contains(&newcomer) {
            break;
        }
    }
    watcher.abort();
}
