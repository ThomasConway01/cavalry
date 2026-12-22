// Written by Thomas Conway
//! One nginx file for the `http` block, which is where `conf.d` is included.
//!
//! nginx cannot refuse a request from there by a variable, only slow it down. So
//! the file works at once by giving all attackers together one request a minute,
//! and one line in a server block turns that into a full block.

use std::fmt::Write;

use ipnet::IpNet;

use super::{Site, networks, plain};
use crate::action::Action;
use crate::safety::{PRIVATE_NETWORKS, cdn_networks};

/// The line that turns away blocked requests completely.
pub const SERVER_LINE: &str = "if ($cavalry_block) { return 403; }";

pub fn config(rules: &[Action], site: Site, note: &str) -> String {
    let mut out = format!("# {note}\n");
    if rules.is_empty() {
        // Server blocks may still use the variable.
        out.push_str("\nmap \"\" $cavalry_block {\n    default \"\";\n}\n");
        return out;
    }
    blocks(&mut out, rules, site);
    limits(&mut out, rules, site);
    out
}

fn blocks(out: &mut String, rules: &[Action], site: Site) {
    let mut parts = Vec::new();

    let addresses = networks(rules);
    if !addresses.is_empty() {
        parts.push("$cavalry_address");
        out.push_str("\ngeo $cavalry_address {\n    default 0;\n");
        if site.behind_proxy {
            out.push_str("    # Believe these proxies about who is calling.\n");
            for line in proxies().chunks(4) {
                let line: Vec<String> = line.iter().map(|net| format!("proxy {net};")).collect();
                let _ = writeln!(out, "    {}", line.join(" "));
            }
            out.push_str("    proxy_recursive;\n");
        }
        for net in &addresses {
            let _ = writeln!(out, "    {} 1;", plain(net));
        }
        out.push_str("}\n");
    }

    let mut table = |variable: &'static str, source: &str, patterns: Vec<(String, String)>| {
        if patterns.is_empty() {
            return;
        }
        parts.push(variable);
        let _ = writeln!(out, "\nmap {source} {variable} {{\n    default 0;");
        for (pattern, about) in patterns {
            if !about.is_empty() {
                let _ = writeln!(out, "    # {about}");
            }
            let _ = writeln!(out, "    {} 1;", quoted(&pattern));
        }
        out.push_str("}\n");
    };
    table(
        "$cavalry_agent",
        "$http_user_agent",
        pick(rules, |rule| match rule {
            Action::BlockUserAgent { contains } => {
                Some((format!("~*{}", regex::escape(contains)), String::new()))
            }
            _ => None,
        }),
    );
    table(
        "$cavalry_path",
        "$uri",
        pick(rules, |rule| match rule {
            Action::BlockPath { path, prefix } => {
                let end = if *prefix { "" } else { "$" };
                Some((format!("~^{}{end}", regex::escape(path)), String::new()))
            }
            _ => None,
        }),
    );
    table(
        "$cavalry_payload",
        "$request_uri",
        pick(rules, |rule| match rule {
            Action::BlockSignature { class } => {
                Some((format!("~*{}", class.uri_pattern()?), class.title().to_owned()))
            }
            _ => None,
        }),
    );

    if parts.is_empty() {
        out.push_str("\nmap \"\" $cavalry_block {\n    default \"\";\n}\n");
        return;
    }
    let _ = write!(
        out,
        "\nmap \"{}\" $cavalry_block {{\n    default 1;\n    \"{}\" \"\";\n}}\n\n\
         # Attackers share one request a minute. To turn them away completely, add this\n\
         # line to your server blocks:  {SERVER_LINE}\n\
         limit_req_zone $cavalry_block zone=cavalry_block:64k rate=1r/m;\n\
         limit_req zone=cavalry_block;\n",
        parts.concat(),
        "0".repeat(parts.len()),
    );
}

fn limits(out: &mut String, rules: &[Action], site: Site) {
    let mut client = "$binary_remote_addr";
    let limits = rules.iter().filter_map(|rule| match rule {
        Action::RateLimit { path, per_minute, burst } => Some((path, per_minute, burst)),
        _ => None,
    });
    for (index, (path, per_minute, burst)) in limits.enumerate() {
        if index == 0 && site.behind_proxy {
            // Behind a proxy every request has the same remote address.
            let (header, pattern) = match site.behind_cloudflare {
                true => ("$http_cf_connecting_ip", r"^(?<cavalry_visitor>[0-9a-fA-F.:]+)$"),
                false => ("$http_x_forwarded_for", r"(?<cavalry_visitor>[0-9a-fA-F.:]+)\s*$"),
            };
            client = "$cavalry_client";
            let _ = writeln!(
                out,
                "\nmap {header} {client} {{\n    default $binary_remote_addr;\n    {} $cavalry_visitor;\n}}",
                quoted(&format!("~{pattern}"))
            );
        }
        let name = format!("cavalry_limit_{}", index + 1);
        let burst = if *burst > 0 { format!(" burst={burst} nodelay") } else { String::new() };
        let _ = write!(
            out,
            "\n# {path}, {per_minute} requests a minute for each client\n\
             map $uri ${name} {{\n    default \"\";\n    {} {client};\n}}\n\
             limit_req_zone ${name} zone={name}:10m rate={per_minute}r/m;\n\
             limit_req zone={name}{burst};\n",
            quoted(&format!("~^{}$", regex::escape(path))),
        );
    }
}

fn proxies() -> Vec<IpNet> {
    PRIVATE_NETWORKS
        .iter()
        .map(|net| net.parse().expect("valid network"))
        .chain(cdn_networks())
        .collect()
}

fn pick<T>(rules: &[Action], select: impl Fn(&Action) -> Option<T>) -> Vec<T> {
    rules.iter().filter_map(select).collect()
}

/// A quoted nginx string. nginx removes one level of backslashes, so the ones
/// that belong to a pattern are doubled.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::tests::everything;

    #[test]
    fn the_file_has_every_rule() {
        let text = config(&everything(), Site::default(), "for cav-1");
        for part in [
            "# for cav-1\n",
            "    203.0.113.7 1;",
            "    198.51.100.0/24 1;",
            "    2001:db8::7 1;",
            r#""~*sqlmap" 1;"#,
            r#""~*Fuzz Faster U \\(v2\\.1\\+x\\)" 1;"#,
            r#""~^/old\\.admin$" 1;"#,
            r#""~^/backup/" 1;"#,
            r#"map "$cavalry_address$cavalry_agent$cavalry_path$cavalry_payload" $cavalry_block {"#,
            r#""0000" "";"#,
            r#""~^/login$" $binary_remote_addr;"#,
            "limit_req zone=cavalry_limit_1 burst=5 nodelay;",
            "limit_req zone=cavalry_limit_2;",
            "# SQL injection",
        ] {
            assert!(text.contains(part), "{part} is missing in\n{text}");
        }
        assert!(!text.contains("proxy "));
    }

    #[test]
    fn proxies_are_only_trusted_when_there_is_one() {
        let proxy = Site { behind_proxy: true, behind_cloudflare: false };
        let text = config(&everything(), proxy, "x");
        assert!(text.contains("proxy 10.0.0.0/8;") && text.contains("proxy_recursive;"));
        assert!(
            text.contains("$http_x_forwarded_for") && !text.contains("$binary_remote_addr;\n}")
        );
        let cloudflare = Site { behind_proxy: true, behind_cloudflare: true };
        assert!(config(&everything(), cloudflare, "x").contains("$http_cf_connecting_ip"));
    }

    #[test]
    fn an_empty_file_still_defines_the_variable() {
        assert!(config(&[], Site::default(), "x").contains("$cavalry_block"));
        let limit = Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 };
        assert!(config(&[limit], Site::default(), "x").contains("$cavalry_block"));
    }
}
