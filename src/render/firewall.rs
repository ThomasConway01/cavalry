// Written by Thomas Conway
//! Commands for host firewalls. Every command is a list of arguments, and the
//! only thing that varies in it is a parsed network.

use ipnet::IpNet;

use super::{Target, plain};

/// The command that blocks a network, or `None` for targets that take a file.
pub fn block(target: Target, net: &IpNet) -> Option<Vec<String>> {
    let net_text = plain(net);
    Some(match target {
        Target::Ufw => words(&["ufw", "prepend", "deny", "from", &net_text, "comment", "cavalry"]),
        Target::Iptables => iptables("-I", net, &net_text),
        Target::Windows => words(&[
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name=cavalry-{net_text}"),
            "dir=in",
            "action=block",
            &format!("remoteip={net_text}"),
        ]),
        Target::Nginx | Target::Cloudflare | Target::Pf => return None,
    })
}

/// The command that takes [`block`] back.
pub fn unblock(target: Target, net: &IpNet) -> Option<Vec<String>> {
    let net_text = plain(net);
    Some(match target {
        Target::Ufw => words(&["ufw", "delete", "deny", "from", &net_text]),
        Target::Iptables => iptables("-D", net, &net_text),
        Target::Windows => words(&[
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name=cavalry-{net_text}"),
        ]),
        Target::Nginx | Target::Cloudflare | Target::Pf => return None,
    })
}

fn iptables(operation: &str, net: &IpNet, net_text: &str) -> Vec<String> {
    let program = if net.addr().is_ipv4() { "iptables" } else { "ip6tables" };
    words(&[
        program,
        operation,
        "INPUT",
        "-s",
        net_text,
        "-m",
        "comment",
        "--comment",
        "cavalry",
        "-j",
        "DROP",
    ])
}

/// macOS evaluates every anchor below `com.apple`, so no system file changes.
pub const PF_ANCHOR: &str = "com.apple/cavalry";

pub fn pf_anchor(nets: &[IpNet], note: &str) -> String {
    let list: Vec<String> = nets.iter().map(plain).collect();
    format!("# {note}\nblock drop in quick from {{ {} }} to any\n", list.join(", "))
}

fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::shell_line;

    #[test]
    fn commands_block_and_unblock_the_same_rule() {
        let v4: IpNet = "203.0.113.7/32".parse().unwrap();
        let v6: IpNet = "2001:db8::/64".parse().unwrap();
        let line = |command: Option<Vec<String>>| shell_line(&command.unwrap());
        assert_eq!(
            line(block(Target::Ufw, &v4)),
            "ufw prepend deny from 203.0.113.7 comment cavalry"
        );
        assert_eq!(line(unblock(Target::Ufw, &v4)), "ufw delete deny from 203.0.113.7");
        assert_eq!(
            line(block(Target::Iptables, &v6)),
            "ip6tables -I INPUT -s 2001:db8::/64 -m comment --comment cavalry -j DROP"
        );
        assert_eq!(
            line(unblock(Target::Iptables, &v6)),
            line(block(Target::Iptables, &v6)).replace("-I", "-D")
        );
        assert_eq!(
            line(block(Target::Windows, &v4)),
            "netsh advfirewall firewall add rule name=cavalry-203.0.113.7 dir=in action=block remoteip=203.0.113.7"
        );
    }

    #[test]
    fn pf_takes_one_rule_for_all() {
        let nets = ["203.0.113.7/32".parse().unwrap(), "2001:db8::/64".parse().unwrap()];
        let text = pf_anchor(&nets, "x");
        assert!(text.ends_with("block drop in quick from { 203.0.113.7, 2001:db8::/64 } to any\n"));
    }
}
