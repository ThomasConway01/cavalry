// Written by Thomas Conway
//! Guardrails: addresses a rule must never block, whoever proposed it.
//!
//! Blocking your own CDN or the SSH session you are typing in turns an incident
//! into an outage, so these checks run on the attacked node and no vote among
//! peers can override them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::LazyLock;

use ipnet::IpNet;

use crate::action::Action;

/// Cloudflare's published edge ranges, <https://www.cloudflare.com/ips/>. An
/// origin that does not restore visitor addresses logs these as the client.
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Networks a reverse proxy in front of this server can call from.
pub const PRIVATE_NETWORKS: [&str; 7] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
];

static CDN: LazyLock<Vec<IpNet>> =
    LazyLock::new(|| CLOUDFLARE.iter().map(|n| n.parse().expect("valid network")).collect());

/// True for addresses that only mean something inside a private network. These
/// are redacted before anything is shared and are never blocked.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_v4(v4),
            None => is_private_v6(v6),
        },
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b)) // carrier grade NAT and Tailscale
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || first & 0xfe00 == 0xfc00 // unique local
        || first & 0xffc0 == 0xfe80 // link local
}

pub fn cdn_networks() -> impl Iterator<Item = IpNet> {
    CDN.iter().copied()
}

pub fn is_cdn(ip: IpAddr) -> bool {
    CDN.iter().any(|net| net.contains(&ip))
}

/// The set of networks this node refuses to block.
#[derive(Clone, Debug, Default)]
pub struct Guardrails {
    protected: Vec<(IpNet, String)>,
}

impl Guardrails {
    pub fn new(never_block: &[IpNet]) -> Self {
        let mut rails = Guardrails::default();
        for net in never_block {
            rails.protect(*net, "it is on your never_block list");
        }
        rails
    }

    /// Adds what this machine can find out about itself: its own outbound
    /// address and the client address of the current SSH session.
    pub fn with_local_addresses(mut self) -> Self {
        if let Some(ip) = ssh_session() {
            self.protect(ip.into(), "your SSH session comes from it");
        }
        if let Some(ip) = outbound_address() {
            self.protect(ip.into(), "it is this machine");
        }
        self
    }

    pub fn protect(&mut self, net: IpNet, why: &str) {
        self.protected.push((net, why.to_owned()));
    }

    /// Explains why an action is unsafe, or accepts it.
    pub fn check(&self, action: &Action) -> Result<(), String> {
        action.check()?;
        let Action::BlockIp { target } = action else { return Ok(()) };
        let overlaps = |net: &IpNet| net.contains(target) || target.contains(net);

        if is_private(target.addr()) || is_private(target.broadcast()) {
            return Err(format!("{} is a private address", target.addr()));
        }
        if let Some(net) = CDN.iter().find(|net| overlaps(net)) {
            return Err(format!(
                "{} belongs to Cloudflare ({net}), blocking it takes your site offline",
                target.addr()
            ));
        }
        match self.protected.iter().find(|(net, _)| overlaps(net)) {
            Some((_, why)) => Err(format!("{} is protected, {why}", target.addr())),
            None => Ok(()),
        }
    }
}

/// Where the person at this terminal is logged in from.
pub fn ssh_session() -> Option<IpAddr> {
    ssh_client(std::env::var("SSH_CONNECTION").ok().as_deref())
}

fn ssh_client(value: Option<&str>) -> Option<IpAddr> {
    value?.split_whitespace().next()?.parse().ok()
}

/// The address other machines can reach this one at. Connecting a UDP socket
/// sends nothing, it only asks the system which local address it would use.
pub fn outbound_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|ip| !ip.is_unspecified())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(net: &str) -> Action {
        Action::BlockIp { target: net.parse().unwrap() }
    }

    #[test]
    fn private_ranges_are_recognised() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.3",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd7a:115c:a1e0::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["203.0.113.7", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn refuses_to_cut_off_the_node_itself() {
        let mut rails = Guardrails::new(&["198.51.100.0/28".parse().unwrap()]);
        rails.protect("203.0.113.99/32".parse().unwrap(), "your SSH session comes from it");

        assert!(rails.check(&block("203.0.113.7/32")).is_ok());
        assert!(rails.check(&block("198.51.100.5/32")).unwrap_err().contains("never_block"));
        assert!(rails.check(&block("203.0.113.99/32")).unwrap_err().contains("SSH"));
        assert!(rails.check(&block("203.0.113.0/24")).is_err(), "covers a protected address");
        assert!(rails.check(&block("10.0.0.5/32")).unwrap_err().contains("private"));
        assert!(rails.check(&block("162.158.10.1/32")).unwrap_err().contains("Cloudflare"));
        assert!(rails.check(&block("0.0.0.0/0")).is_err());
    }

    #[test]
    fn reads_the_ssh_client_address() {
        assert_eq!(ssh_client(Some("203.0.113.9 52211 10.0.0.2 22")), "203.0.113.9".parse().ok());
        assert_eq!(ssh_client(Some("")), None);
        assert_eq!(ssh_client(None), None);
    }
}
