// Written by Thomas Conway
//! Settings. `config.toml` is written by hand and never changed by the program.
//! What `join` remembers goes into `swarm.json`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

use crate::crypto::Secret;
use crate::home::write_private;
use crate::logs::detect::Thresholds;
use crate::models::Mode;
use crate::protocol::check_name;
use crate::text::clean;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The name other people see. Defaults to the name of the machine.
    pub name: Option<String>,
    pub mode: Mode,
    pub model: Option<String>,
    /// Logs to watch. Defaults to the ones in well known places.
    pub logs: Vec<PathBuf>,
    /// Addresses that no rule may ever block, such as an office or a monitor.
    #[serde(deserialize_with = "networks")]
    pub never_block: Vec<IpNet>,
    pub notifications: bool,
    /// Whether a relay may count the attacks that were stopped here. It learns
    /// nothing about them, and in the public swarm only the kind.
    pub count_defended: bool,
    /// The main nginx configuration, when it is in an unusual place.
    pub nginx_conf: Option<PathBuf>,
    /// Whether `join`, `watch` and `relay` replace themselves with new releases.
    pub auto_update: bool,
    pub thresholds: Thresholds,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: None,
            mode: Mode::default(),
            model: None,
            logs: Vec::new(),
            never_block: Vec::new(),
            notifications: true,
            count_defended: true,
            nginx_conf: None,
            auto_update: true,
            thresholds: Thresholds::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        let config: Config =
            toml::from_str(&text).with_context(|| format!("{} has a mistake", path.display()))?;
        if let Some(name) = &config.name {
            check_name(name).map_err(anyhow::Error::msg)?;
        }
        Ok(config)
    }

    /// The configured name, or the host name without its domain.
    pub fn node_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| {
            let host = sysinfo::System::host_name().unwrap_or_default();
            let short = clean(host.split('.').next().unwrap_or_default(), 32);
            if short.is_empty() { "unnamed".into() } else { short }
        })
    }
}

/// Accepts plain addresses next to networks.
fn networks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|text| {
            let single = || text.parse::<std::net::IpAddr>().map(IpNet::from);
            text.parse().or_else(|_| single()).map_err(|_| {
                serde::de::Error::custom(format!("{text:?} is not an address or a network"))
            })
        })
        .collect()
}

/// Where this node's swarm meets, from the last `join`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Swarm {
    pub relay: Option<String>,
    pub secret: Option<Secret>,
    /// The person agreed to share redacted logs with the public swarm.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shares_logs: bool,
}

impl Swarm {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, serde_json::to_string_pretty(self)?.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(text)
    }

    #[test]
    fn every_setting_is_optional() {
        let empty = parse("").unwrap();
        assert!(empty.notifications && empty.auto_update && empty.mode == Mode::Abliterated);
        assert!(!empty.node_name().is_empty());

        let full = parse(
            r#"
            name = "web-01"
            mode = "defensive"
            model = "qwen3.5:9b"
            logs = ["/var/log/nginx/access.log"]
            never_block = ["198.51.100.4", "203.0.113.0/28"]
            notifications = false
            count_defended = false

            [thresholds]
            auth_failures = 50
            "#,
        )
        .unwrap();
        assert_eq!(full.never_block.len(), 2);
        assert_eq!((full.thresholds.auth_failures, full.thresholds.payloads), (50, 8));
        assert_eq!(full.node_name(), "web-01");
    }

    #[test]
    fn mistakes_are_not_ignored() {
        assert!(parse("nmae = \"x\"").unwrap_err().to_string().contains("nmae"));
        let error = parse("never_block = [\"office\"]").unwrap_err().to_string();
        assert!(error.contains("office"), "{error}");
        assert!(parse("[thresholds]\nauth_failure = 1").is_err());
    }

    #[test]
    fn the_swarm_is_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swarm.json");
        assert_eq!(Swarm::load(&path).unwrap(), Swarm::default());
        let private = Swarm {
            relay: Some("wss://relay.cavalry.run".into()),
            secret: Some(Secret::generate().unwrap()),
            shares_logs: false,
        };
        let public = Swarm { secret: None, shares_logs: true, ..private.clone() };
        for swarm in [private, public] {
            swarm.save(&path).unwrap();
            assert_eq!(Swarm::load(&path).unwrap(), swarm);
        }
    }
}
