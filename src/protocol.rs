// Written by Thomas Conway
//! The messages between nodes and a relay, as JSON text over a WebSocket.
//!
//! 1. The relay sends a [`ToNode::Challenge`] with a fresh nonce.
//! 2. The node answers with a signed [`Hello`] and, if it has a swarm secret,
//!    proof that it belongs to the swarm.
//! 3. The relay answers with a signed [`Welcome`].
//!
//! After that an attacked node sends [`ToRelay::Sos`], and the relay hands out
//! tasks. Incidents, rules and proposals are [`Signed`] envelopes that only
//! members of the swarm can read. A node that has nothing to say sends a
//! [`ToRelay::Ping`] now and then, so both sides notice a lost connection.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::action::check_prose;
use crate::attack::Family;
use crate::bundle::IncidentId;
use crate::crypto::{Membership, NodeId, Signed};
use crate::proposal::{EngineInfo, Role, check_model_name};

pub const VERSION: u32 = 1;
pub const DEFAULT_PORT: u16 = 7474;
/// The largest message either side accepts.
pub const MAX_MESSAGE: usize = 1 << 20;
/// How often a node says that it is still there.
pub const PING_EVERY: Duration = Duration::from_secs(20);
/// How long a connection may be silent before the other side gives up on it.
pub const SILENCE_LIMIT: Duration = Duration::from_secs(65);

/// What a node says about itself. Signed, and bound to one connection by the
/// nonce and the key of the relay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub relay: NodeId,
    pub relay_nonce: String,
    pub node_nonce: String,
    pub name: String,
    pub version: String,
    /// Present when the node wants to help others.
    pub helper: Option<Capability>,
}

/// What a helper can offer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub engine: EngineInfo,
    /// The size class of its GPU. Heavier roles go to larger ones.
    pub tier_gb: u64,
}

/// The relay's answer to a hello, signed with the key of the relay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Welcome {
    pub node_nonce: String,
    pub version: String,
    /// Other helpers in the swarm right now.
    pub helpers: usize,
    /// True when anyone can join this swarm and read what is sent to it.
    pub public: bool,
}

/// A helper as the attacked node sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub id: NodeId,
    pub name: String,
    pub engine: EngineInfo,
    pub tier_gb: u64,
}

/// What a helper is doing right now, for the attacked node's screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The model is loading or reading the evidence.
    Reading,
    /// The model has produced this many tokens so far.
    Writing(u32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Assigned,
    Working(Phase),
    Done,
    /// The task goes to someone else, if there is anyone.
    Failed(String),
    /// The helper got something more urgent. Someone else has this role too.
    Moved,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToNode {
    Challenge {
        protocol: u32,
        relay: NodeId,
        nonce: String,
    },
    Welcome {
        welcome: Signed,
    },
    Denied {
        reason: String,
    },
    Pong,

    // To a helper.
    Assign {
        task_id: String,
        incident_id: IncidentId,
        role: Role,
        incident: Signed,
        /// The rules to judge, for the false positive check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<Signed>,
    },
    Cancel {
        task_id: String,
    },

    // To the attacked node.
    Accepted {
        incident_id: IncidentId,
        helpers: usize,
    },
    Task {
        incident_id: IncidentId,
        task_id: String,
        role: Role,
        peer: Peer,
        state: TaskState,
    },
    Proposal {
        incident_id: IncidentId,
        task_id: String,
        proposal: Signed,
    },
    Refused {
        incident_id: IncidentId,
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToRelay {
    Hello {
        hello: Signed,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        membership: Option<Membership>,
    },
    Ping,

    // From an attacked node.
    Sos {
        incident_id: IncidentId,
        incident: Signed,
    },
    Rules {
        incident_id: IncidentId,
        rules: Signed,
    },
    /// The incident is over, or the node has what it needs.
    Close {
        incident_id: IncidentId,
        /// Set when the swarm agreed on a rule that stops the attack, for the
        /// count of a public relay.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        defended: Option<Family>,
    },

    // From a helper.
    Progress {
        task_id: String,
        phase: Phase,
    },
    Proposal {
        task_id: String,
        proposal: Signed,
    },
    Failed {
        task_id: String,
        reason: String,
    },
}

impl Hello {
    pub fn check(&self) -> Result<(), String> {
        check_name(&self.name)?;
        check_prose(&self.version, 40)?;
        if let Some(Capability { engine: EngineInfo::Ollama { model }, .. }) = &self.helper {
            check_model_name(model)?;
        }
        Ok(())
    }
}

/// Names of nodes are shown to other people, so they are kept plain.
pub fn check_name(name: &str) -> Result<(), String> {
    check_prose(name, 64)?;
    if name.trim().is_empty() || name.contains('\n') {
        return Err("a node needs a name on one line".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_tagged_and_strict() {
        let cancel = ToNode::Cancel { task_id: "t-1".into() };
        let text = serde_json::to_string(&cancel).unwrap();
        assert_eq!(text, r#"{"type":"cancel","task_id":"t-1"}"#);
        assert_eq!(serde_json::from_str::<ToNode>(&text).unwrap(), cancel);
        // A relay may answer these two without understanding anything else.
        assert_eq!(serde_json::to_string(&ToRelay::Ping).unwrap(), r#"{"type":"ping"}"#);
        assert_eq!(serde_json::to_string(&ToNode::Pong).unwrap(), r#"{"type":"pong"}"#);
        for bad in [
            r#"{"type":"exec","command":"id"}"#,
            r#"{"type":"cancel","task_id":"t-1","command":"id"}"#,
            r#"{"type":"cancel"}"#,
        ] {
            assert!(serde_json::from_str::<ToNode>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_are_plain() {
        assert!(check_name("web-01").is_ok());
        assert!(check_name("Thomas's laptop").is_ok());
        for bad in ["", "  ", "a\nb", "a\x1b[31m", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }
}
