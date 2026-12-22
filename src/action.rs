// Written by Thomas Conway
//! Typed defensive actions.
//!
//! This is the heart of the trust boundary. A peer never sends a command, a
//! config snippet or a pattern. It sends one of these intents, and the attacked
//! node renders the actual rule text itself from its own templates.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::attack::AttackClass;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Drop traffic from an address or a small network.
    BlockIp { target: IpNet },
    /// Limit how often one client can request a path.
    RateLimit { path: String, per_minute: u32, burst: u32 },
    /// Reject requests that match the built-in signature of an attack class.
    BlockSignature { class: AttackClass },
    /// Reject requests whose user agent contains this text.
    BlockUserAgent { contains: String },
    /// Reject requests for a path, or for everything below it.
    BlockPath { path: String, prefix: bool },
    /// Advice for a person to change code. Never applied by the tool.
    CodeFix { cwe: String, title: String, guidance: String },
}

pub const MAX_RATE_PER_MINUTE: u32 = 6000;
pub const MIN_PREFIX_V4: u8 = 24;
pub const MIN_PREFIX_V6: u8 = 48;

impl Action {
    pub fn block_ip(ip: IpAddr) -> Self {
        Action::BlockIp { target: IpNet::from(ip) }
    }

    /// Two peers agree when their actions share a key. Rate limits agree on the
    /// path alone, because sensible peers still pick different numbers.
    pub fn key(&self) -> String {
        match self {
            Action::BlockIp { target } => format!("block_ip:{}", target.trunc()),
            Action::RateLimit { path, .. } => format!("rate_limit:{path}"),
            Action::BlockSignature { class } => format!("block_signature:{}", class.slug()),
            Action::BlockUserAgent { contains } => {
                format!("block_user_agent:{}", contains.to_lowercase())
            }
            Action::BlockPath { path, prefix } => {
                format!("block_path:{path}{}", if *prefix { "*" } else { "" })
            }
            Action::CodeFix { cwe, .. } => format!("code_fix:{cwe}"),
        }
    }

    /// What the rule does, in a few words.
    pub fn label(&self) -> String {
        match self {
            Action::BlockIp { target } if is_single(target) => format!("Block {}", target.addr()),
            Action::BlockIp { target } => format!("Block {}", target.trunc()),
            Action::RateLimit { path, per_minute, .. } => {
                format!("Limit {path} to {per_minute}/min per client")
            }
            Action::BlockSignature { class } => format!("Block {} requests", class.title()),
            Action::BlockUserAgent { contains } => format!("Block user agent {contains}"),
            Action::BlockPath { path, prefix: false } => format!("Block {path}"),
            Action::BlockPath { path, prefix: true } => format!("Block everything under {path}"),
            Action::CodeFix { title, .. } => title.clone(),
        }
    }

    /// Advice is shown to a person and never rendered into a rule.
    pub fn is_advice(&self) -> bool {
        matches!(self, Action::CodeFix { .. })
    }

    /// Strict syntax check. Everything that later reaches a rule template or a
    /// terminal has to pass this first.
    pub fn check(&self) -> Result<(), String> {
        match self {
            Action::BlockIp { target } => {
                let min = if target.addr().is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
                if target.prefix_len() < min {
                    return Err(format!(
                        "{target} is too broad, the widest allowed block is /{min}"
                    ));
                }
                Ok(())
            }
            Action::RateLimit { path, per_minute, burst } => {
                check_path(path)?;
                if !(1..=MAX_RATE_PER_MINUTE).contains(per_minute) {
                    return Err(format!("{per_minute} requests per minute is out of range"));
                }
                if *burst > MAX_RATE_PER_MINUTE {
                    return Err(format!("a burst of {burst} is out of range"));
                }
                Ok(())
            }
            Action::BlockSignature { class } => match class.uri_pattern() {
                Some(_) => Ok(()),
                None => Err(format!("{class} has no request signature to block")),
            },
            Action::BlockUserAgent { contains } => check_agent(contains),
            Action::BlockPath { path, .. } => {
                check_path(path)?;
                if path.trim_matches('/').is_empty() {
                    return Err("blocking the whole site is not a mitigation".into());
                }
                Ok(())
            }
            Action::CodeFix { cwe, title, guidance } => {
                check_cwe(cwe)?;
                check_prose(title, 120)?;
                check_prose(guidance, 1200)
            }
        }
    }
}

pub fn is_single(net: &IpNet) -> bool {
    net.prefix_len() == net.max_prefix_len()
}

/// URL paths made of unreserved and sub-delimiter characters only. There are no
/// quotes, spaces, braces, semicolons, backslashes, dollar signs or percent
/// signs, so a path cannot break out of any rule template.
pub fn check_path(path: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "/-_.~@:+,=!".contains(c);
    if !path.starts_with('/') || path.starts_with("//") {
        return Err("a path has to start with a single /".into());
    }
    if path.len() > 200 {
        return Err("the path is too long".into());
    }
    if path.contains("..") {
        return Err("a path cannot contain ..".into());
    }
    match path.chars().find(|c| !allowed(*c)) {
        Some(c) => Err(format!("a path cannot contain {c:?}")),
        None => Ok(()),
    }
}

/// User agent fragments. Short or generic ones would block real browsers.
pub fn check_agent(text: &str) -> Result<(), String> {
    const TOO_GENERIC: [&str; 14] = [
        "mozilla",
        "chrome",
        "safari",
        "firefox",
        "edge",
        "webkit",
        "gecko",
        "windows",
        "macintosh",
        "linux",
        "iphone",
        "android",
        "opera",
        "compatible",
    ];
    if !(3..=80).contains(&text.len()) {
        return Err("a user agent fragment needs 3 to 80 characters".into());
    }
    if let Some(c) = text.chars().find(|c| !c.is_ascii_alphanumeric() && !" -_./:+()".contains(*c))
    {
        return Err(format!("a user agent fragment cannot contain {c:?}"));
    }
    let lower = text.trim().to_lowercase();
    if TOO_GENERIC
        .iter()
        .any(|g| lower == *g || g.starts_with(&lower) || lower.starts_with("mozilla/"))
    {
        return Err(format!("{text:?} would match ordinary browsers"));
    }
    Ok(())
}

pub fn check_cwe(text: &str) -> Result<(), String> {
    let digits = text.strip_prefix("CWE-").unwrap_or_default();
    if (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(format!("{text:?} is not a CWE id"))
    }
}

pub fn check_technique(text: &str) -> Result<(), String> {
    let four = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let valid = text.strip_prefix('T').is_some_and(|rest| match rest.split_once('.') {
        Some((base, sub)) => four(base, 4) && four(sub, 3),
        None => four(rest, 4),
    });
    if valid { Ok(()) } else { Err(format!("{text:?} is not an ATT&CK technique id")) }
}

/// Free text for people. It may say anything, but it may not hide anything.
pub fn check_prose(text: &str, max: usize) -> Result<(), String> {
    if text.chars().count() > max {
        return Err(format!("text is longer than {max} characters"));
    }
    if text.chars().any(|c| c != '\n' && crate::text::is_hidden(c)) {
        return Err("text contains control or invisible characters".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(net: &str) -> Action {
        Action::BlockIp { target: net.parse().unwrap() }
    }

    #[test]
    fn keys_ignore_details_that_do_not_matter() {
        assert_eq!(block("203.0.113.7/32").key(), "block_ip:203.0.113.7/32");
        assert_eq!(block("203.0.113.7/24").key(), block("203.0.113.0/24").key());
        let limit = |n| Action::RateLimit { path: "/login".into(), per_minute: n, burst: 5 };
        assert_eq!(limit(5).key(), limit(20).key());
    }

    #[test]
    fn broad_blocks_are_rejected() {
        assert!(block("203.0.113.7/32").check().is_ok());
        assert!(block("203.0.113.0/24").check().is_ok());
        assert!(block("203.0.0.0/16").check().is_err());
        assert!(block("0.0.0.0/0").check().is_err());
        assert!(block("2001:db8::/32").check().is_err());
        assert!(block("2001:db8::1/128").check().is_ok());
    }

    #[test]
    fn paths_cannot_carry_syntax() {
        assert!(check_path("/api/v1/login").is_ok());
        for bad in [
            "login", "//evil", "/a b", "/a\"b", "/a;b", "/a{b}", "/a$(id)", "/a\nb", "/a%00",
            "/../etc", "/a\\b", "/a'b", "/a`id`",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?} should be rejected");
        }
        let everything = Action::BlockPath { path: "/".into(), prefix: true };
        assert!(everything.check().is_err());
    }

    #[test]
    fn generic_user_agents_are_rejected() {
        assert!(check_agent("sqlmap").is_ok());
        assert!(check_agent("python-requests/2.31").is_ok());
        for bad in ["Mozilla", "Mozilla/5.0", "chrome", "a", "x\" 1; }", "win", "sql\nmap"] {
            assert!(check_agent(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn unknown_kinds_and_fields_do_not_parse() {
        let parse = |text: &str| serde_json::from_str::<Action>(text);
        assert!(parse(r#"{"kind":"block_ip","target":"203.0.113.7/32"}"#).is_ok());
        assert!(parse(r#"{"kind":"run_command","command":"id"}"#).is_err());
        assert!(parse(r#"{"kind":"block_ip","target":"203.0.113.7/32","shell":"id"}"#).is_err());
        assert!(parse(r#"{"kind":"block_ip","target":"203.0.113.7; id"}"#).is_err());
        assert!(parse(r#"{"kind":"block_signature","class":"everything"}"#).is_err());
    }

    #[test]
    fn identifiers_are_checked() {
        assert!(check_cwe("CWE-89").is_ok());
        assert!(check_cwe("CWE-").is_err());
        assert!(check_cwe("89").is_err());
        assert!(check_technique("T1190").is_ok());
        assert!(check_technique("T1110.004").is_ok());
        assert!(check_technique("T11").is_err());
        assert!(check_technique("T1110.4").is_err());
    }
}
