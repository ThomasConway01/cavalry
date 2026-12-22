// Written by Thomas Conway
//! Turns agreed actions into rules for real software.
//!
//! Helpers never write any of this text. They name an action, and the attacked
//! node fills in its own templates.

pub mod cloudflare;
pub mod firewall;
pub mod nginx;

use std::fmt;

use clap::ValueEnum;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::action::Action;
use crate::bundle::IncidentBundle;

/// Where a rule can live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Nginx,
    Cloudflare,
    Ufw,
    Iptables,
    /// The macOS firewall.
    Pf,
    /// The Windows firewall.
    Windows,
}

impl Target {
    pub const ALL: [Target; 6] = [
        Target::Nginx,
        Target::Cloudflare,
        Target::Ufw,
        Target::Iptables,
        Target::Pf,
        Target::Windows,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Target::Nginx => "nginx",
            Target::Cloudflare => "Cloudflare",
            Target::Ufw => "ufw",
            Target::Iptables => "iptables",
            Target::Pf => "the macOS firewall",
            Target::Windows => "the Windows firewall",
        }
    }

    /// The name on the command line.
    pub fn slug(self) -> &'static str {
        match self {
            Target::Nginx => "nginx",
            Target::Cloudflare => "cloudflare",
            Target::Ufw => "ufw",
            Target::Iptables => "iptables",
            Target::Pf => "pf",
            Target::Windows => "windows",
        }
    }

    /// Host firewalls only know addresses.
    pub fn can_express(self, action: &Action) -> bool {
        match self {
            Target::Nginx | Target::Cloudflare => !action.is_advice(),
            _ => matches!(action, Action::BlockIp { .. }),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.title())
    }
}

/// How requests reach the attacked server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub behind_proxy: bool,
    pub behind_cloudflare: bool,
}

impl Site {
    pub fn of(incident: &IncidentBundle) -> Self {
        let behind_cloudflare = incident.stack.iter().any(|s| s == "cloudflare");
        Site { behind_proxy: incident.stats.behind_proxy || behind_cloudflare, behind_cloudflare }
    }
}

/// The complete rule text for a person to copy.
pub fn text(target: Target, rules: &[Action], site: Site, note: &str) -> String {
    match target {
        Target::Nginx => nginx::config(rules, site, note),
        Target::Cloudflare => cloudflare::text(rules, note),
        Target::Pf => firewall::pf_anchor(&networks(rules), note),
        _ => {
            let mut out = format!("# {note}\n");
            for net in networks(rules) {
                for command in firewall::block(target, &net, false) {
                    out.push_str(&shell_line(&command));
                    out.push('\n');
                }
            }
            out
        }
    }
}

/// The addresses to block, sorted so that output is stable.
pub fn networks(rules: &[Action]) -> Vec<IpNet> {
    let mut nets: Vec<IpNet> = rules
        .iter()
        .filter_map(|rule| match rule {
            Action::BlockIp { target } => Some(target.trunc()),
            _ => None,
        })
        .collect();
    nets.sort();
    nets.dedup();
    nets
}

/// A single address without its `/32`, which is easier to read.
pub fn plain(net: &IpNet) -> String {
    if crate::action::is_single(net) { net.addr().to_string() } else { net.to_string() }
}

/// Writes a command the way a person would type it. This is for reading and
/// copying only. Cavalry itself passes arguments as a list and never uses a shell.
pub fn shell_line(command: &[String]) -> String {
    let word = |word: &String| {
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c);
        if !word.is_empty() && word.chars().all(plain) {
            word.clone()
        } else {
            format!("'{}'", word.replace('\'', r"'\''"))
        }
    };
    command.iter().map(word).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::attack::AttackClass;

    pub fn everything() -> Vec<Action> {
        let mut rules = vec![
            Action::block_ip("203.0.113.7".parse().unwrap()),
            Action::BlockIp { target: "198.51.100.77/24".parse().unwrap() },
            Action::block_ip("2001:db8::7".parse().unwrap()),
            Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 },
            Action::RateLimit { path: "/api/v1.0/token".into(), per_minute: 60, burst: 0 },
            Action::BlockUserAgent { contains: "sqlmap".into() },
            Action::BlockUserAgent { contains: "Fuzz Faster U (v2.1+x)".into() },
            Action::BlockPath { path: "/old.admin".into(), prefix: false },
            Action::BlockPath { path: "/backup/".into(), prefix: true },
        ];
        rules.extend(AttackClass::BLOCKABLE.map(|class| Action::BlockSignature { class }));
        assert!(rules.iter().all(|r| r.check().is_ok()));
        rules
    }

    #[test]
    fn commands_are_quoted_for_copying() {
        let line =
            |words: &[&str]| shell_line(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>());
        assert_eq!(line(&["ufw", "deny", "from", "2001:db8::/64"]), "ufw deny from 2001:db8::/64");
        assert_eq!(line(&["echo", "a b", "it's", ""]), r"echo 'a b' 'it'\''s' ''");
    }

    #[test]
    fn host_firewalls_only_take_addresses() {
        let rules = everything();
        let able = |target: Target| rules.iter().filter(|r| target.can_express(r)).count();
        assert_eq!(able(Target::Nginx), rules.len());
        assert_eq!(able(Target::Ufw), 3);
        for target in [Target::Ufw, Target::Iptables, Target::Windows, Target::Pf] {
            let text = text(target, &rules, Site::default(), "note");
            assert!(text.contains("203.0.113.7") && text.contains("198.51.100.0/24"), "{text}");
            assert!(!text.contains("sqlmap") && !text.contains("/login"), "{text}");
        }
    }
}
