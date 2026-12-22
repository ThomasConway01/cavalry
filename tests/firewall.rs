// Written by Thomas Conway
//! Changes the real firewall of this machine and puts it back. The addresses are
//! reserved for documentation, so nothing real is ever blocked. Needs root:
//!
//!     sudo -E cargo test --test firewall -- --ignored

use std::process::Command;

use cavalry::action::Action;
use cavalry::apply::{Change, Ledger, Machine, Step};
use cavalry::bundle::IncidentId;
use cavalry::render::{Site, Target};

/// What the system itself says about its rules.
fn listing(target: Target) -> String {
    let show = |program: &str, args: &[&str]| {
        let output = Command::new(program).args(args).output().unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    match target {
        Target::Iptables => {
            show("iptables", &["-S", "INPUT"]) + &show("ip6tables", &["-S", "INPUT"])
        }
        Target::Ufw => show("ufw", &["show", "added"]),
        Target::Pf => show("pfctl", &["-a", "com.apple/cavalry", "-s", "rules"]),
        Target::Windows => {
            show("netsh", &["advfirewall", "firewall", "show", "rule", "name=all", "dir=in"])
        }
        Target::Nginx | Target::Cloudflare => unreachable!(),
    }
}

#[tokio::test]
#[ignore = "changes the firewall of this machine, needs root"]
async fn the_firewall_of_this_machine_takes_and_drops_rules() {
    let machine = Machine::detect(None).await;
    let target = match std::env::var("CAVALRY_TEST_FIREWALL").as_deref() {
        Ok("ufw") => Target::Ufw,
        _ => machine.firewall.expect("this machine has a supported firewall"),
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("applied.json");
    let mut addresses = vec!["203.0.113.7", "198.51.100.0"];
    let mut rules = vec![
        Action::block_ip("203.0.113.7".parse().unwrap()),
        Action::BlockIp { target: "198.51.100.0/24".parse().unwrap() },
    ];
    if !cfg!(target_os = "linux") || std::path::Path::new("/proc/sys/net/ipv6").exists() {
        addresses.push("2001:db8::7");
        rules.push(Action::block_ip("2001:db8::7".parse().unwrap()));
    }

    let id = IncidentId::new().unwrap();
    let ledger = Ledger::load(&file).unwrap();
    let change = Change::apply(&machine, &ledger, target, &id, &rules, Site::default()).unwrap();
    change.authorise().await.unwrap();
    change.run(|step| println!("{}", step.title())).await.unwrap();
    let active = listing(target);
    for address in &addresses {
        assert!(active.contains(address), "{address} is missing in\n{active}");
    }

    let ledger = Ledger::load(&file).unwrap();
    let change = Change::undo(&machine, &ledger, &ledger.entries[0]).unwrap();
    change.run(|step: &Step| println!("{}", step.title())).await.unwrap();
    let active = listing(target);
    for address in &addresses {
        assert!(!active.contains(address), "{address} is still in\n{active}");
    }
}
