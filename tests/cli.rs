// Written by Thomas Conway
//! Runs the program the way people and scripts do, as separate processes.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

/// A machine with its own Cavalry folder. Dropping it stops what it started.
struct Node {
    dir: tempfile::TempDir,
}

impl Node {
    fn new() -> Self {
        Node { dir: tempfile::tempdir().unwrap() }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cavalry"));
        for name in
            ["CAVALRY_RELAY", "CAVALRY_SECRET", "PORT", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]
        {
            command.env_remove(name);
        }
        command.env("CAVALRY_HOME", self.dir.path().join("home"));
        command.args(args).stdin(Stdio::null()).current_dir(self.dir.path());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Runs a command with `--json` and returns its exit code and answer.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let output = self.run(&[args, &["--json"]].concat());
        let text = String::from_utf8(output.stdout).unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        let value = serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("{args:?}: {error}\n{text}\n{errors}"));
        (output.status.code().unwrap(), value)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    /// A log with an attack in it, in a folder that says it belongs to nginx.
    fn attacked(&self) -> String {
        let log = cavalry::logs::synthetic::attack_log(60);
        self.write("nginx/access.log", &log).to_str().unwrap().to_owned()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.run(&["stop"]);
    }
}

fn free_address() -> String {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string()
}

fn agreed(report: &Value) -> usize {
    let rules = report["plan"]["rules"].as_array().unwrap();
    rules.iter().filter(|rule| rule["standing"] == "agreed").count()
}

#[test]
fn simulate_shows_a_whole_defence() {
    let node = Node::new();
    let (code, report) = node.json(&["simulate", "--engine", "rules"]);
    assert_eq!(code, 0);
    assert_eq!(report["schema"], "cavalry/report/v1");
    assert_eq!(report["helpers"].as_array().unwrap().len(), 3);
    assert!(agreed(&report) >= 8, "{report:#}");
    assert_eq!(report["rules_for"][0]["target"], "nginx");
    assert_eq!(report["rules_for"][0]["applied"], false);
    assert!(report["rules_for"][0]["text"].as_str().unwrap().contains("limit_req"));

    // The plan stays, also for other targets, and can never be applied.
    let raw = node.run(&["review", "--raw", "--target", "cloudflare"]);
    let raw = String::from_utf8(raw.stdout).unwrap();
    assert!(raw.contains("ip.src in {") && raw.contains("http.user_agent"), "{raw}");
    let (code, error) = node.json(&["review", "--apply", "--yes"]);
    assert_eq!(code, 1);
    assert!(error["error"].as_str().unwrap().contains("simulation"), "{error}");
}

#[test]
fn text_for_pipes_is_plain() {
    let node = Node::new();
    let output = node.run(&["simulate", "--engine", "rules"]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(!text.contains('\x1b'), "no colours or cursor movements");
    for part in
        ["What happened", "Credential stuffing", "3 agree", "For nginx", "Nothing was changed"]
    {
        assert!(text.contains(part), "{part} is missing:\n{text}");
    }
}

#[test]
fn a_swarm_of_processes_defends_a_node() {
    let (relay, helpers, shop) = (Node::new(), [Node::new(), Node::new()], Node::new());
    let address = free_address();

    // Capturing the output must not wait for the background process to end.
    let (code, started) = relay.json(&["relay", "--listen", &address, "--background"]);
    assert_eq!((code, started["name"].as_str()), (0, Some("relay")));
    let (_, invite) = relay.json(&["invite"]);
    let secret = invite["secret"].as_str().unwrap();
    for (node, name) in helpers.iter().zip(["gaming-pc", "mac-studio"]) {
        let args = ["join", &address, "--secret", secret, "--name", name, "--engine", "rules"];
        let output = node.run(&[&args[..], &["--background"]].concat());
        assert!(output.status.success(), "{output:?}");
    }

    let log = shop.attacked();
    let args = ["sos", "--log", &log, "--relay", &address, "--secret", secret, "--name", "shop-01"];
    let (code, report) = shop.json(&args);
    assert_eq!(code, 0);
    assert_eq!(report["incident"]["node"], "shop-01");
    assert_eq!(report["helpers"].as_array().unwrap().len(), 2, "{:#}", report["helpers"]);
    assert!(agreed(&report) >= 8, "{report:#}");

    // Asking for help is enough to find the same swarm again.
    let (_, checkup) = shop.json(&["doctor"]);
    assert_eq!(checkup["node"]["helpers"], 2);

    let log = String::from_utf8(helpers[0].run(&["logs", "join"]).stdout).unwrap();
    assert!(log.contains("shop-01 is under attack"), "{log}");
    let (_, status) = helpers[0].json(&["status"]);
    assert_eq!(status["background"][0]["name"], "join");
    let (code, error) = helpers[0].json(&["join", "--engine", "rules", "--background"]);
    assert_eq!(code, 1);
    assert!(error["error"].as_str().unwrap().contains("already runs"), "{error}");

    let (_, stopped) = helpers[0].json(&["stop", "join"]);
    assert_eq!(stopped["stopped"].as_array().unwrap().len(), 1);
    let (_, status) = helpers[0].json(&["status"]);
    assert_eq!(status["background"], serde_json::json!([]));
}

#[test]
fn a_wrong_secret_stops_a_background_start() {
    let (relay, other, node) = (Node::new(), Node::new(), Node::new());
    let address = free_address();
    relay.json(&["relay", "--listen", &address, "--background"]);
    other.json(&["relay", "--listen", &free_address(), "--background"]);
    let (_, invite) = other.json(&["invite"]);
    let secret = invite["secret"].as_str().unwrap();

    let log = node.attacked();
    let args = ["watch", "--log", &log, "--relay", &address, "--secret", secret, "--background"];
    let (code, error) = node.json(&args);
    assert_eq!(code, 4, "{error}");
    assert!(error["error"].as_str().unwrap().contains("secret is missing or wrong"), "{error}");
    let (_, status) = node.json(&["status"]);
    assert_eq!(status["background"], serde_json::json!([]));
}

#[test]
fn without_a_swarm_one_voice_never_counts_as_agreement() {
    let node = Node::new();
    let log = node.attacked();
    let (code, report) = node.json(&["sos", "--log", &log]);
    assert_eq!(code, 0);
    assert_eq!(agreed(&report), 0);
    assert!(!report["plan"]["rules"].as_array().unwrap().is_empty());
    assert_eq!(report["rules_for"], serde_json::json!([]));

    // With a swarm that does not answer, scripts can tell from the exit code.
    let secret = "cav_ssh64jggoksynndwgj3g5vjx2xtyzov4";
    let (code, _) =
        node.json(&["sos", "--log", &log, "--relay", &free_address(), "--secret", secret]);
    assert_eq!(code, 5);

    // One voice is not enough to skip the question.
    let (code, error) = node.json(&["review", "--only", "1", "--apply", "--yes"]);
    assert_eq!(code, 2, "{error}");
}

#[test]
fn the_preview_is_what_would_be_shared() {
    let node = Node::new();
    let log = node.attacked();
    let output = node.run(&["sos", "--log", &log, "--preview"]);
    let bundle: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(bundle["schema"], "cavalry/incident/v1");
    assert_eq!(bundle["stack"][0], "nginx");
    assert!(bundle["redactions"].as_object().is_some_and(|kinds| kinds.contains_key("visitor_ip")));
    let name = bundle["node"].as_str().unwrap();
    assert!(name.starts_with("node-") && name.len() == 9, "strangers could read it: {name}");
    let raw = std::fs::read_to_string(&log).unwrap();
    let email = raw.split_whitespace().find_map(|w| w.split("email=").nth(1)).unwrap();
    assert!(!String::from_utf8(output.stdout).unwrap().contains(email), "{email} leaked");
    assert_eq!(node.json(&["review"]).0, 1, "nothing is stored");
}

#[test]
fn logs_can_come_from_a_pipe() {
    use std::io::Write;
    let node = Node::new();
    let text = std::fs::read(node.attacked()).unwrap();
    let mut child = node
        .command(&["sos", "--log", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&text).unwrap();
    let report: Value = serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap();
    assert!(report["incident"]["stats"]["lines"].as_u64().unwrap() > 500);

    // A watcher on a pipe ends with it, and has a plan by then.
    let mut child = node
        .command(&["watch", "--log", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&text).unwrap();
    let output = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    let events: Vec<Value> =
        output.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let names: Vec<&str> = events.iter().map(|event| event["event"].as_str().unwrap()).collect();
    assert_eq!(names, ["watching", "alarm", "plan"], "{output}");
}

#[test]
fn problems_have_stable_exit_codes() {
    let node = Node::new();
    let calm = node.write("calm.log", "");
    let calm = calm.to_str().unwrap();
    for (args, code, part) in [
        (vec!["join", "127.0.0.1:1", "--engine", "rules"], 4, "Could not reach the relay"),
        (vec!["sos", "--log", "missing.log"], 1, "Could not read missing.log"),
        (vec!["review"], 1, "no incident"),
        (vec!["review", "cav-20261222-abcdef"], 1, "cav-20261222-abcdef"),
        (vec!["invite"], 1, "not in a swarm"),
        (vec!["logs", "join"], 1, "has not run"),
        (vec!["stop", "join"], 1, "does not run"),
    ] {
        let (actual, error) = node.json(&args);
        let text = error["error"].as_str().unwrap_or_default().to_lowercase();
        assert_eq!(actual, code, "{args:?} {error}");
        assert!(text.contains(&part.to_lowercase()), "{args:?} {error}");
        assert_eq!(error["exit_code"], code);
    }
    assert_eq!(node.run(&["bogus"]).status.code(), Some(2));
    let (code, answer) = node.json(&["sos", "--log", calm]);
    assert_eq!((code, &answer["attack"]), (0, &Value::Bool(false)));
}

#[test]
fn auto_mode_says_whether_it_is_on() {
    let (code, answer) = Node::new().json(&["auto"]);
    assert_eq!(code, 0);
    assert!(answer["on"].is_boolean(), "{answer}");
}

/// Microsoft Defender would delete Cavalry in the middle of it.
#[cfg(windows)]
#[test]
fn auto_mode_changes_nothing_on_windows() {
    let program = std::path::Path::new(r"C:\Program Files\Cavalry\cavalry.exe");
    let written = || program.metadata().and_then(|file| file.modified()).ok();
    let before = written();
    let (code, answer) = Node::new().json(&["auto", "--on"]);
    assert_ne!(code, 0);
    assert!(answer.to_string().contains("nothing was changed"), "{answer}");
    assert_eq!(written(), before);
}
