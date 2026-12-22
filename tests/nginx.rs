// Written by Thomas Conway
//! Loads the generated file into a real nginx and compares what it blocks with
//! what the local replay predicts. Skipped when nginx is not installed, unless
//! `CAVALRY_REQUIRE_NGINX` is set.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use cavalry::action::Action;
use cavalry::apply::{Change, Ledger, Machine};
use cavalry::attack::AttackClass;
use cavalry::bundle::IncidentId;
use cavalry::logs::analyze::analyze;
use cavalry::logs::parse::parse;
use cavalry::logs::synthetic::attack_log;
use cavalry::render::{Site, Target, nginx};

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/146.0";

fn program() -> Option<&'static str> {
    let found = ["nginx", "/usr/sbin/nginx", "/opt/homebrew/bin/nginx"]
        .into_iter()
        .find(|program| Command::new(program).arg("-v").output().is_ok());
    if found.is_none() {
        assert!(std::env::var_os("CAVALRY_REQUIRE_NGINX").is_none(), "nginx is required");
        eprintln!("skipped, nginx is not installed");
    }
    found
}

struct Nginx {
    process: Child,
    /// A server with the recommended line, and one without it.
    strict: u16,
    plain: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Nginx {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn start(program: &str, rules: &[Action], site: Site) -> Nginx {
    let dir = tempfile::tempdir().unwrap();
    let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (strict, plain) = (free(), free());
    fs::write(dir.path().join("cavalry.conf"), nginx::config(rules, site, "test")).unwrap();
    let conf = dir.path().join("nginx.conf");
    let root = dir.path().display();
    let line = nginx::SERVER_LINE;
    let text = format!(
        "daemon off; master_process off; pid {root}/pid; error_log {root}/error.log;
         events {{}}
         http {{
             access_log off;
             client_body_temp_path {root}/a; proxy_temp_path {root}/b; fastcgi_temp_path {root}/c;
             uwsgi_temp_path {root}/d; scgi_temp_path {root}/e;
             include {root}/cavalry.conf;
             server {{ listen 127.0.0.1:{strict}; {line} location / {{ return 200 ok; }} }}
             server {{ listen 127.0.0.1:{plain}; location / {{ try_files /none @ok; }} location @ok {{ root {root}; try_files /page =404; }} }}
         }}"
    );
    fs::write(&conf, text).unwrap();
    fs::write(dir.path().join("page"), "ok").unwrap();
    check(program, &conf);
    let process = Command::new(program).arg("-c").arg(&conf).stderr(Stdio::null()).spawn().unwrap();
    let server = Nginx { process, strict, plain, _dir: dir };
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", server.plain)).is_ok() {
            return server;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("nginx did not start");
}

fn check(program: &str, conf: &Path) {
    let output = Command::new(program).arg("-t").arg("-c").arg(conf).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

fn status(port: u16, target: &str, agent: &str, headers: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(stream, "GET {target} HTTP/1.1\r\nHost: x\r\nUser-Agent: {agent}\r\n{headers}Connection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// What the replay on the attacked machine says about a single request.
fn predicted(rules: &[Action], target: &str, agent: &str) -> bool {
    let line = format!(
        "198.18.0.1 - - [22/Dec/2026:11:12:03 +0000] \"GET {target} HTTP/1.1\" 200 5 \"-\" \"{agent}\""
    );
    let replay = analyze(&line).replay(&rules.iter().collect::<Vec<_>>());
    replay.attack_hits + replay.normal_hits > 0
}

#[test]
fn nginx_blocks_what_the_replay_predicts() {
    let Some(program) = program() else { return };
    let mut rules: Vec<Action> = AttackClass::BLOCKABLE
        .map(|class| Action::BlockSignature { class })
        .into_iter()
        .chain([
            Action::BlockUserAgent { contains: "sqlmap".into() },
            Action::BlockUserAgent { contains: "Fuzz (v2.1+x)".into() },
            Action::BlockPath { path: "/old.admin".into(), prefix: false },
            Action::BlockPath { path: "/backup/".into(), prefix: true },
        ])
        .collect();
    let server = start(program, &rules, Site::default());

    let log = attack_log(60);
    let mut requests: Vec<(String, String)> = log
        .lines()
        .filter_map(parse)
        .map(|line| (line.target.to_string(), line.agent.to_string()))
        .collect();
    requests.sort();
    requests.dedup();
    let browser = |target: &str| (target.to_owned(), BROWSER.to_owned());
    requests.extend(
        [
            "/old.admin",
            "/oldxadmin",
            "/old.admin/x",
            "/backup/db.zip",
            "/backups",
            "/",
            "/a?q=union+select",
            "/a?q=union%20all%20select%201",
            "/a?q=student+union+selection",
            "/a?q=1%27%20or%20%271%27=%271",
            "/a?q=o%27neill",
            "/a?f=..%5c..%5cwin.ini",
            "/a?f=....//",
            "/a?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/a?q=%3Csvg/onload=x%3E",
            "/a?q=javascript:alert(1)",
            "/a?q=learn+javascript",
            "/a?x=%24%7Bjndi:ldap://e/a%7D",
            "/a?x=;cat%20/etc/passwd",
            "/a?x=cats+and+dogs",
            "/a?x=$(id)",
            "/a?price=$(10)",
            "/.git/config",
            "/.github",
            "/dump.sql",
            "/sql",
            "/a.bak?x=1",
            "/wp-config.php",
            "/a?f=C:%5cboot.ini",
            "/a?f=php://filter/x",
            "/docs/on-load=fast",
            "/a?and=1&or=2",
        ]
        .map(browser),
    );
    for agent in ["SQLMAP/1.8", "Fuzz (v2.1+x)", "Fuzz (v2x1+x)", "curl/8.5"] {
        requests.push(("/".into(), agent.into()));
    }

    let mut blocked = 0;
    for (target, agent) in &requests {
        let got = status(server.strict, target, agent, "");
        // nginx itself answers 400 to a path that climbs above the root.
        let is_blocked = got == 403 || got == 400;
        assert_eq!(is_blocked, predicted(&rules, target, agent), "{got} for {target} from {agent}");
        blocked += usize::from(is_blocked);
    }
    assert!(blocked > 20 && blocked < requests.len() - 20, "{blocked} of {}", requests.len());

    // Without the recommended line, attackers share one request a minute.
    let attack = "/a?q=1%27%20or%20%271%27=%271";
    let answers: Vec<u16> = (0..5).map(|_| status(server.plain, attack, BROWSER, "")).collect();
    assert!(answers.iter().filter(|s| **s == 200).count() <= 1, "{answers:?}");
    assert_eq!(status(server.plain, "/", BROWSER, ""), 200, "visitors are not affected");
    rules.clear();
    drop(server);

    let server = start(program, &rules, Site::default());
    assert_eq!(status(server.strict, attack, BROWSER, ""), 200, "an empty file blocks nothing");
}

#[test]
fn addresses_and_limits_look_through_proxies() {
    let Some(program) = program() else { return };
    let rules = [
        Action::block_ip("203.0.113.7".parse().unwrap()),
        Action::BlockIp { target: "198.51.100.0/24".parse().unwrap() },
        Action::block_ip("2001:db8::7".parse().unwrap()),
        Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 },
    ];

    let proxied = Site { behind_proxy: true, behind_cloudflare: false };
    let server = start(program, &rules, proxied);
    let from =
        |chain: &str| status(server.strict, "/", BROWSER, &format!("X-Forwarded-For: {chain}\r\n"));
    assert_eq!(from("203.0.113.7"), 403);
    assert_eq!(from("198.51.100.9"), 403);
    assert_eq!(from("2001:db8::7"), 403);
    assert_eq!(from("192.0.2.1"), 200);
    assert_eq!(from("203.0.113.7, 162.158.1.1"), 403, "through Cloudflare and a local proxy");
    assert_eq!(from("203.0.113.7, 192.0.2.1"), 200, "a header the visitor made up");

    let login = |visitor: &str| {
        let header = format!("X-Forwarded-For: {visitor}\r\n");
        (0..12).filter(|_| status(server.plain, "/login", BROWSER, &header) == 200).count()
    };
    assert_eq!(login("192.0.2.10"), 6, "one and a burst of five");
    assert_eq!(login("192.0.2.11"), 6, "every visitor has a limit of their own");
    assert_eq!(status(server.plain, "/other", BROWSER, "X-Forwarded-For: 192.0.2.10\r\n"), 200);
    drop(server);

    let direct = start(program, &rules, Site::default());
    let spoofed = "X-Forwarded-For: 203.0.113.7\r\n";
    assert_eq!(status(direct.strict, "/", BROWSER, spoofed), 200, "headers mean nothing here");

    let cloudflare = Site { behind_proxy: true, behind_cloudflare: true };
    let server = start(program, &rules, cloudflare);
    let header = "CF-Connecting-IP: 192.0.2.10\r\nX-Forwarded-For: 192.0.2.10\r\n";
    let allowed =
        (0..12).filter(|_| status(server.plain, "/login", BROWSER, header) == 200).count();
    assert_eq!(allowed, 6);
}

/// Applies, undoes and rolls back on a running nginx, the way the CLI does it.
#[tokio::test]
async fn rules_go_in_and_come_out_again() {
    let Some(program) = program() else { return };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().display();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let conf = dir.path().join("nginx.conf");
    fs::create_dir(dir.path().join("conf.d")).unwrap();
    let write_conf = |extra: &str| {
        let text = format!(
            "pid {root}/pid; error_log {root}/error.log;
             events {{}}
             http {{
                 access_log off;
                 client_body_temp_path {root}/a; proxy_temp_path {root}/b; fastcgi_temp_path {root}/c;
                 uwsgi_temp_path {root}/d; scgi_temp_path {root}/e;
                 {extra}
                 include conf.d/*.conf;
                 server {{ listen 127.0.0.1:{port}; location / {{ return 200 ok; }} }}
             }}"
        );
        fs::write(&conf, text).unwrap();
    };
    write_conf("");
    check(program, &conf);
    let mut process = Command::new(program)
        .args(["-g", "daemon off;", "-c"])
        .arg(&conf)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        std::thread::sleep(Duration::from_millis(30));
    }

    let machine = Machine::detect(Some(&conf)).await;
    let file = dir.path().join("conf.d/cavalry.conf");
    let ledger_file = dir.path().join("applied.json");
    let ledger = || Ledger::load(&ledger_file).unwrap();
    let apply = |rules: Vec<Action>| {
        let id = IncidentId::new().unwrap();
        Change::apply(&machine, &ledger(), Target::Nginx, &id, &rules, Site::default()).unwrap()
    };
    let agent = |name: &str| Action::BlockUserAgent { contains: name.into() };

    apply(vec![agent("sqlmap")]).run(|_| ()).await.unwrap();
    apply(vec![agent("nikto")]).run(|_| ()).await.unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.contains("sqlmap") && text.contains("nikto"), "both incidents count");

    // A clash with the rest of the configuration takes nothing down.
    write_conf("limit_req_zone $host zone=cavalry_limit_1:1m rate=9r/s;");
    let limit = Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 };
    let error = apply(vec![limit]).run(|_| ()).await.unwrap_err();
    assert!(error.to_string().contains("cavalry_limit_1"), "{error}");
    assert_eq!(fs::read_to_string(&file).unwrap(), text, "the old rules are back");
    assert_eq!(ledger().entries.len(), 2);
    write_conf("");

    let undo = async |index: usize| {
        let change = Change::undo(&machine, &ledger(), &ledger().entries[index]).unwrap();
        change.run(|_| ()).await.unwrap();
    };
    undo(0).await;
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains("sqlmap") && text.contains("nikto"));
    undo(0).await;
    assert!(!file.exists());
    assert_eq!(status(port, "/", "nikto", ""), 200);
    let _ = Command::new(program).args(["-s", "stop", "-c"]).arg(&conf).status();
    let _ = process.wait();
}
