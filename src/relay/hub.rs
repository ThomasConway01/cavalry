// Written by Thomas Conway
//! A whole relay without its network. It checks who connects, keeps the limits,
//! and answers every message with [`Step`]s for whoever holds the connections.
//! `cavalry relay` and the relay on Cloudflare are both a thin layer around it.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::core::{ConnectionId, Core, Millis, Node, Origin, Outbox, Room};
use super::stats::Stats;
use crate::crypto::{Keyring, Membership, NodeId, Purpose, Signed, SwarmId, random_hex};
use crate::protocol::{
    self, Capability, Hello, MAX_MESSAGE, SILENCE_LIMIT, ToNode, ToRelay, Welcome,
};
use crate::safety::is_private;

const HANDSHAKE_LIMIT: Millis = 10_000;
const MAX_PER_ADDRESS: usize = 32;
const MAX_CONNECTIONS: usize = 4096;
const MAX_MESSAGES_PER_SECOND: u32 = 40;
/// While an incident is open, something can be late at any time.
const TICK_EVERY: Millis = 5_000;

/// Who may connect.
#[derive(Clone, Debug)]
pub enum Admission {
    /// Members of one swarm, who know its secret.
    Swarm(SwarmId),
    /// Nodes whose Ed25519 key is on a list.
    Keys(HashSet<NodeId>),
    /// Everyone. Nodes with a secret meet their own swarm, which nobody else can
    /// see and whose messages the relay cannot read. Nodes without one form the
    /// public swarm.
    Open,
}

/// What happens on the relay, for the person running it.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// A helper joined. Nodes that only call for help show up with `Sos`.
    Joined {
        name: String,
        helper: Capability,
        helpers: usize,
    },
    Left {
        name: String,
        helpers: usize,
    },
    Sos {
        name: String,
        helpers: usize,
    },
    /// The swarm agreed on rules that stop the attack.
    Defended {
        name: String,
        total: u64,
    },
    Refused {
        address: IpAddr,
        reason: String,
    },
}

/// What has to be done, in this order.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Send(ConnectionId, ToNode),
    /// Hang up after everything before this step is sent.
    Close(ConnectionId),
    Tell(Event),
    /// The count changed and has to be saved.
    Save,
}

/// Everything worth knowing about a connection. A relay that forgets, because
/// Cloudflare puts it to sleep between messages, keeps this with the socket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub connection: ConnectionId,
    address: IpAddr,
    stage: Stage,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    /// Waits for the answer to a challenge.
    Guest {
        nonce: String,
        since: Millis,
    },
    Member(Node),
}

struct Line {
    session: Session,
    heard: Millis,
    /// When the current second began, and how many messages came in it.
    second: (Millis, u32),
}

pub struct Hub {
    keys: Keyring,
    admission: Admission,
    core: Core,
    lines: BTreeMap<ConnectionId, Line>,
    stats: Stats,
    last: ConnectionId,
    latest: Millis,
}

impl Hub {
    pub fn new(keys: Keyring, admission: Admission, stats: Stats) -> Self {
        Hub {
            keys,
            admission,
            core: Core::default(),
            lines: BTreeMap::new(),
            stats,
            last: 0,
            latest: 0,
        }
    }

    pub fn id(&self) -> NodeId {
        self.keys.id()
    }

    /// True while someone in here is under attack.
    pub fn is_busy(&self) -> bool {
        self.core.open_incidents() > 0
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The public count. Only a relay for everyone has one.
    pub fn report(&mut self, now: Millis) -> Option<Value> {
        let now = self.time(now);
        let is_open = matches!(self.admission, Admission::Open);
        is_open.then(|| self.stats.report(self.core.nodes(), now))
    }

    /// Takes a new connection and returns the challenge for it, or `None` when
    /// there are too many.
    pub fn open(&mut self, address: IpAddr, now: Millis) -> Result<Option<(ConnectionId, ToNode)>> {
        let now = self.time(now);
        let network = |ip: IpAddr| Origin::new(ip, self.id());
        let same = self.lines.values().filter(|l| network(l.session.address) == network(address));
        if self.lines.len() >= MAX_CONNECTIONS
            || (!is_private(address) && same.count() >= MAX_PER_ADDRESS)
        {
            return Ok(None);
        }
        let nonce = random_hex::<16>()?;
        let challenge = ToNode::Challenge {
            protocol: protocol::VERSION,
            relay: self.id(),
            nonce: nonce.clone(),
        };
        self.last += 1;
        let connection = self.last;
        let stage = Stage::Guest { nonce, since: now };
        let session = Session { connection, address, stage };
        self.lines.insert(connection, Line { session, heard: now, second: (now, 0) });
        Ok(Some((connection, challenge)))
    }

    pub fn receive(&mut self, connection: ConnectionId, text: &str, now: Millis) -> Vec<Step> {
        let now = self.time(now);
        let Some(line) = self.lines.get_mut(&connection) else { return Vec::new() };
        line.heard = now;
        if now.saturating_sub(line.second.0) >= 1_000 {
            line.second = (now, 0);
        }
        line.second.1 += 1;
        if line.second.1 > MAX_MESSAGES_PER_SECOND || text.len() > MAX_MESSAGE {
            return self.hang_up(connection, now);
        }
        let message = serde_json::from_str(text);
        match (&line.session.stage, message) {
            (Stage::Guest { .. }, message) => {
                let message = message.map_err(|_| {
                    "this relay does not understand the message, both sides need the same version"
                        .to_owned()
                });
                match message.and_then(|message| self.admit(connection, message, now)) {
                    Ok(steps) => steps,
                    Err(reason) => self.refuse(connection, reason),
                }
            }
            (Stage::Member(_), Ok(ToRelay::Ping)) => vec![Step::Send(connection, ToNode::Pong)],
            (Stage::Member(node), Ok(message)) => {
                let node = node.clone();
                self.work(connection, &node, message, now)
            }
            (Stage::Member(_), Err(_)) => self.hang_up(connection, now),
        }
    }

    /// The connection is gone.
    pub fn leave(&mut self, connection: ConnectionId, now: Millis) -> Vec<Step> {
        let now = self.time(now);
        let Some(line) = self.lines.remove(&connection) else { return Vec::new() };
        let out = self.core.leave(connection, now);
        let mut steps = self.send(out);
        if let Stage::Member(node) = line.session.stage
            && node.helper.is_some()
        {
            let helpers = self.core.helpers(node.room, connection);
            steps.push(Step::Tell(Event::Left { name: node.name, helpers }));
        }
        steps
    }

    /// Ends whatever takes too long. Call it at [`Hub::next_tick`], or more often.
    pub fn tick(&mut self, now: Millis) -> Vec<Step> {
        let now = self.time(now);
        let silence = SILENCE_LIMIT.as_millis() as Millis;
        let is_late = |line: &Line| match line.session.stage {
            Stage::Guest { since, .. } => now.saturating_sub(since) > HANDSHAKE_LIMIT,
            Stage::Member(_) => now.saturating_sub(line.heard) > silence,
        };
        let late: Vec<ConnectionId> =
            self.lines.iter().filter(|(_, line)| is_late(line)).map(|(id, _)| *id).collect();
        let mut steps: Vec<Step> =
            late.into_iter().flat_map(|connection| self.hang_up(connection, now)).collect();
        let out = self.core.tick(now);
        steps.extend(self.send(out));
        if self.stats.forget(now) {
            steps.push(Step::Save);
        }
        steps
    }

    /// When something could be late, or `None` while nothing is going on.
    pub fn next_tick(&self) -> Option<Millis> {
        let guests = self.lines.values().filter_map(|line| match line.session.stage {
            Stage::Guest { since, .. } => Some(since + HANDSHAKE_LIMIT + 1),
            Stage::Member(_) => None,
        });
        let work = (self.core.open_incidents() > 0).then_some(self.latest + TICK_EVERY);
        guests.chain(work).chain(self.stats.next_forget()).min()
    }

    pub fn session(&self, connection: ConnectionId) -> Option<&Session> {
        self.lines.get(&connection).map(|line| &line.session)
    }

    /// Notes that a connection was alive at some time, when that did not take a
    /// message to this relay.
    pub fn heard(&mut self, connection: ConnectionId, at: Millis) {
        if let Some(line) = self.lines.get_mut(&connection) {
            line.heard = line.heard.max(at);
        }
    }

    /// Takes a connection back after a sleep. An attacked node had an incident
    /// here that is lost now, so it has to connect again.
    pub fn restore(&mut self, session: Session, now: Millis) -> Vec<Step> {
        let now = self.time(now);
        let connection = session.connection;
        self.last = self.last.max(connection);
        let mut steps = Vec::new();
        if let Stage::Member(node) = &session.stage {
            if node.helper.is_none() {
                return vec![Step::Close(connection)];
            }
            match self.core.join(connection, node.clone(), now) {
                Ok(out) => steps.extend(self.send(out)),
                Err(_) => return vec![Step::Close(connection)],
            }
        }
        self.lines.insert(connection, Line { session, heard: now, second: (now, 0) });
        steps
    }

    /// Clocks can be set back. This one waits instead.
    fn time(&mut self, now: Millis) -> Millis {
        self.latest = self.latest.max(now);
        self.latest
    }

    fn hang_up(&mut self, connection: ConnectionId, now: Millis) -> Vec<Step> {
        let mut steps = self.leave(connection, now);
        steps.push(Step::Close(connection));
        steps
    }

    fn refuse(&mut self, connection: ConnectionId, reason: String) -> Vec<Step> {
        let Some(line) = self.lines.remove(&connection) else { return Vec::new() };
        let address = line.session.address;
        vec![
            Step::Send(connection, ToNode::Denied { reason: reason.clone() }),
            Step::Close(connection),
            Step::Tell(Event::Refused { address, reason }),
        ]
    }

    /// Checks who is calling. The reasons are shown to the person on the other
    /// side, so they say what to do.
    fn admit(
        &mut self,
        connection: ConnectionId,
        message: ToRelay,
        now: Millis,
    ) -> Result<Vec<Step>, String> {
        let line = self.lines.get(&connection).ok_or("the connection was closed")?;
        let Stage::Guest { nonce, .. } = &line.session.stage else {
            return Err("this node is already here".into());
        };
        let ToRelay::Hello { hello: signed, membership } = message else {
            return Err("the first message has to be a hello".into());
        };
        let hello: Hello = signed.read(Purpose::Hello).map_err(|_| "the hello is not valid")?;
        if hello.relay != self.id() || hello.relay_nonce != *nonce {
            return Err("the hello was made for another connection".into());
        }
        hello.check()?;
        let room = self.room(&signed, membership.as_ref())?;
        let node = Node {
            id: signed.signer,
            name: hello.name,
            room,
            address: line.session.address,
            helper: hello.helper,
        };

        let joined = self.core.join(connection, node.clone(), now)?;
        let helpers = self.core.helpers(room, connection);
        let welcome = Welcome {
            node_nonce: hello.node_nonce,
            version: env!("CARGO_PKG_VERSION").into(),
            helpers,
            public: room == Room::Public,
        };
        let welcome = self.keys.sign(Purpose::Welcome, &welcome).map_err(|e| e.to_string())?;
        let mut steps = vec![Step::Send(connection, ToNode::Welcome { welcome })];
        steps.extend(self.send(joined));
        if let Some(helper) = node.helper.clone() {
            let name = node.name.clone();
            steps.push(Step::Tell(Event::Joined { name, helper, helpers: helpers + 1 }));
        }
        if let Some(line) = self.lines.get_mut(&connection) {
            line.session.stage = Stage::Member(node);
        }
        Ok(steps)
    }

    fn room(&self, hello: &Signed, membership: Option<&Membership>) -> Result<Room, String> {
        if membership.is_some_and(|m| !m.verify(hello)) {
            return Err("the proof of membership is not valid".into());
        }
        let swarm = membership.map(|m| m.swarm);
        match &self.admission {
            Admission::Swarm(expected) if swarm == Some(*expected) => Ok(Room::Swarm(*expected)),
            Admission::Swarm(_) => {
                Err("the swarm secret is missing or wrong for this relay".into())
            }
            Admission::Keys(keys) if keys.contains(&hello.signer) => {
                Ok(swarm.map_or(Room::Listed, Room::Swarm))
            }
            Admission::Keys(_) => {
                Err(format!("this node's key is not on the relay's list, it is {}", hello.signer))
            }
            Admission::Open => Ok(swarm.map_or(Room::Public, Room::Swarm)),
        }
    }

    fn work(
        &mut self,
        connection: ConnectionId,
        node: &Node,
        message: ToRelay,
        now: Millis,
    ) -> Vec<Step> {
        // The owner can claim anything, so the relay only counts an attack that
        // it saw two helpers work on.
        let defended = match &message {
            ToRelay::Close { incident_id, defended: Some(family) }
                if self.core.is_judged(connection, incident_id) =>
            {
                self.stats.add(*family, &self.keys.tag(&node.origin().to_string()), now)
            }
            _ => false,
        };
        let out = self.core.receive(connection, message, now);
        let accepted = out.iter().find_map(|(_, message)| match message {
            ToNode::Accepted { helpers, .. } => Some(*helpers),
            _ => None,
        });
        let mut steps = self.send(out);
        let name = || node.name.clone();
        if let Some(helpers) = accepted {
            steps.push(Step::Tell(Event::Sos { name: name(), helpers }));
        }
        if defended {
            steps.push(Step::Save);
            steps.push(Step::Tell(Event::Defended { name: name(), total: self.stats.total() }));
        }
        steps
    }

    /// Being denied ends a connection.
    fn send(&mut self, out: Outbox) -> Vec<Step> {
        let mut steps = Vec::with_capacity(out.len());
        for (connection, message) in out {
            let is_last = matches!(message, ToNode::Denied { .. });
            steps.push(Step::Send(connection, message));
            if is_last {
                self.lines.remove(&connection);
                steps.push(Step::Close(connection));
            }
        }
        steps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack::Family;
    use crate::bundle::IncidentId;
    use crate::crypto::Secret;
    use crate::proposal::EngineInfo;

    const HOME: &str = "192.168.1.5";
    const SECOND: Millis = 1_000;

    /// The other side of a connection.
    struct Client {
        connection: ConnectionId,
        keys: Keyring,
    }

    fn keys(secret: Option<&Secret>) -> Keyring {
        Keyring::generate(secret.cloned()).unwrap()
    }

    fn hub(admission: Admission) -> Hub {
        Hub::new(keys(None), admission, Stats::default())
    }

    fn text(message: &ToRelay) -> String {
        serde_json::to_string(message).unwrap()
    }

    /// Answers a challenge the way a real node does.
    fn hello(keys: &Keyring, challenge: &ToNode, helps: bool) -> String {
        let ToNode::Challenge { relay, nonce, .. } = challenge else { panic!("no challenge") };
        let hello = Hello {
            relay: *relay,
            relay_nonce: nonce.clone(),
            node_nonce: "mine".into(),
            name: "node".into(),
            version: "1.0.0".into(),
            helper: helps.then_some(Capability { engine: EngineInfo::Rules, tier_gb: 8 }),
        };
        let hello = keys.sign(Purpose::Hello, &hello).unwrap();
        let membership = keys.secret().map(|secret| secret.prove_membership(&hello));
        text(&ToRelay::Hello { hello, membership })
    }

    fn connect(
        hub: &mut Hub,
        keys: Keyring,
        address: &str,
        helps: bool,
    ) -> Result<(Client, Vec<Step>), String> {
        let (connection, challenge) = hub.open(address.parse().unwrap(), 0).unwrap().unwrap();
        let steps = hub.receive(connection, &hello(&keys, &challenge, helps), 0);
        match &steps[0] {
            Step::Send(_, ToNode::Welcome { .. }) => Ok((Client { connection, keys }, steps)),
            Step::Send(_, ToNode::Denied { reason }) => {
                assert_eq!(steps[1], Step::Close(connection));
                assert!(hub.session(connection).is_none(), "it is forgotten");
                Err(reason.clone())
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Plays an incident with helpers that answer everything they are asked.
    fn incident(hub: &mut Hub, victim: &Client, helpers: &[&Client], now: Millis) -> Vec<Step> {
        let incident_id = IncidentId::new().unwrap();
        let incident = victim.keys.seal(Purpose::Incident, &"bundle").unwrap();
        let sos = ToRelay::Sos { incident_id: incident_id.clone(), incident };
        let mut steps = hub.receive(victim.connection, &text(&sos), now);
        while let Some((to, task_id)) = steps.iter().find_map(|step| match step {
            Step::Send(to, ToNode::Assign { task_id, .. }) => Some((*to, task_id.clone())),
            _ => None,
        }) {
            steps.retain(|step| !matches!(step, Step::Send(_, ToNode::Assign { task_id: id, .. }) if *id == task_id));
            let helper = helpers.iter().find(|h| h.connection == to).unwrap();
            let proposal = helper.keys.seal(Purpose::Proposal, &"proposal").unwrap();
            steps.extend(hub.receive(to, &text(&ToRelay::Proposal { task_id, proposal }), now));
        }
        let close = ToRelay::Close { incident_id, defended: Some(Family::Injection) };
        hub.receive(victim.connection, &text(&close), now)
    }

    #[test]
    fn a_node_is_let_in_and_welcomed() {
        let secret = Secret::generate().unwrap();
        let mut hub = hub(Admission::Swarm(secret.swarm()));
        let (first, _) = connect(&mut hub, keys(Some(&secret)), HOME, true).unwrap();
        let (_, steps) = connect(&mut hub, keys(Some(&secret)), HOME, true).unwrap();
        let Step::Send(_, ToNode::Welcome { welcome }) = &steps[0] else { panic!() };
        assert_eq!(welcome.signer, hub.id());
        let welcome: Welcome = welcome.read(Purpose::Welcome).unwrap();
        assert_eq!((welcome.helpers, welcome.public), (1, false));
        assert_eq!(welcome.node_nonce, "mine");
        assert!(matches!(&steps[1], Step::Tell(Event::Joined { helpers: 2, .. })));

        let pong = hub.receive(first.connection, &text(&ToRelay::Ping), 0);
        assert_eq!(pong, [Step::Send(first.connection, ToNode::Pong)]);
        let left = hub.leave(first.connection, 0);
        assert!(matches!(&left[..], [Step::Tell(Event::Left { helpers: 1, .. })]));
    }

    #[test]
    fn strangers_need_an_open_relay() {
        let secret = Secret::generate().unwrap();
        let mut private = hub(Admission::Swarm(secret.swarm()));
        let reason = connect(&mut private, keys(None), HOME, true).err().unwrap();
        assert!(reason.contains("secret is missing or wrong"));
        assert!(private.report(0).is_none(), "nobody else sees its count");

        let mut open = hub(Admission::Open);
        let (_, steps) = connect(&mut open, keys(None), HOME, true).unwrap();
        let Step::Send(_, ToNode::Welcome { welcome }) = &steps[0] else { panic!() };
        assert!(welcome.read::<Welcome>(Purpose::Welcome).unwrap().public);
        let (_, steps) = connect(&mut open, keys(Some(&secret)), HOME, true).unwrap();
        let Step::Send(_, ToNode::Welcome { welcome }) = &steps[0] else { panic!() };
        let welcome: Welcome = welcome.read(Purpose::Welcome).unwrap();
        assert_eq!((welcome.helpers, welcome.public), (0, false), "a swarm of its own");
        assert_eq!(open.report(0).unwrap()["nodesOnline"], 2);
    }

    #[test]
    fn a_hello_works_once_and_only_here() {
        let mut hub = hub(Admission::Open);
        let node = keys(None);
        let (first, challenge) = hub.open(HOME.parse().unwrap(), 0).unwrap().unwrap();
        let (second, _) = hub.open(HOME.parse().unwrap(), 0).unwrap().unwrap();
        let hello = hello(&node, &challenge, true);
        let steps = hub.receive(second, &hello, 0);
        assert!(matches!(&steps[..], [
            Step::Send(_, ToNode::Denied { reason }), Step::Close(_), Step::Tell(Event::Refused { .. })
        ] if reason.contains("another connection")));

        assert!(matches!(&hub.receive(first, &hello, 0)[0], Step::Send(_, ToNode::Welcome { .. })));
        assert!(hub.receive(first, &hello, 0).is_empty(), "it is already in");
        for bad in ["", "GET / HTTP/1.1", r#"{"type":"exec"}"#, &text(&ToRelay::Ping)] {
            let (guest, _) = hub.open(HOME.parse().unwrap(), 0).unwrap().unwrap();
            assert!(hub.receive(guest, bad, 0).contains(&Step::Close(guest)), "{bad}");
        }
        assert_eq!(hub.receive(first, "nonsense", 0).last(), Some(&Step::Close(first)));
    }

    #[test]
    fn nobody_can_take_all_the_room() {
        let mut hub = hub(Admission::Open);
        let mut open = |address: &str| hub.open(address.parse().unwrap(), 0).unwrap().is_some();
        for _ in 0..MAX_PER_ADDRESS {
            assert!(open("2001:db8::1") && open(HOME));
        }
        assert!(!open("2001:db8:0:1::7"), "the same customer");
        assert!(open("2001:db9::1") && open(HOME));
    }

    #[test]
    fn floods_and_silence_end_a_connection() {
        let mut hub = hub(Admission::Open);
        let (node, _) = connect(&mut hub, keys(None), HOME, true).unwrap();
        let ping = text(&ToRelay::Ping);
        for i in 1..MAX_MESSAGES_PER_SECOND {
            assert_eq!(hub.receive(node.connection, &ping, 0).len(), 1, "{i}");
        }
        assert_eq!(hub.receive(node.connection, &ping, SECOND).len(), 1, "a new second");
        for _ in 1..MAX_MESSAGES_PER_SECOND {
            hub.receive(node.connection, &ping, SECOND);
        }
        assert!(
            hub.receive(node.connection, &ping, SECOND).contains(&Step::Close(node.connection))
        );

        let (quiet, _) = connect(&mut hub, keys(None), HOME, true).unwrap();
        let (guest, _) = hub.open(HOME.parse().unwrap(), SECOND).unwrap().unwrap();
        let due = hub.next_tick().unwrap();
        assert_eq!(hub.tick(due), [Step::Close(guest)], "a guest has to introduce itself");
        assert_eq!(hub.next_tick(), None, "nothing is going on");
        hub.heard(quiet.connection, 30 * SECOND);
        assert!(hub.tick(90 * SECOND).is_empty());
        assert!(hub.tick(96 * SECOND).contains(&Step::Close(quiet.connection)));
        assert_eq!(hub.report(0).unwrap()["nodesOnline"], 0);
    }

    #[test]
    fn an_attack_counts_when_two_helpers_judged_the_rules() {
        let mut hub = hub(Admission::Open);
        let join = |hub: &mut Hub, address| connect(hub, keys(None), address, true).unwrap().0;
        let victim = connect(&mut hub, keys(None), "198.51.100.1", false).unwrap().0;
        let first = join(&mut hub, "203.0.113.1");
        let steps = incident(&mut hub, &victim, &[&first], 0);
        assert!(!steps.contains(&Step::Save), "one helper is no agreement");

        let second = join(&mut hub, "203.0.113.2");
        let helpers = [&first, &second];
        let steps = incident(&mut hub, &victim, &helpers, SECOND);
        assert!(steps.contains(&Step::Save));
        assert!(steps.contains(&Step::Tell(Event::Defended { name: "node".into(), total: 1 })));
        let steps = incident(&mut hub, &victim, &helpers, 2 * SECOND);
        assert!(!steps.contains(&Step::Save), "the same attack goes on");

        let hour = hub.next_tick().unwrap();
        assert_eq!(hour, 3_601 * SECOND);
        for client in [&victim, &first, &second] {
            hub.heard(client.connection, hour);
        }
        assert_eq!(hub.tick(hour), [Step::Save], "the place is forgotten");
        assert!(incident(&mut hub, &victim, &helpers, hour).contains(&Step::Save));
        let report = hub.report(hour).unwrap();
        assert_eq!((&report["total"], &report["nodesOnline"]), (&2.into(), &3.into()));
        assert_eq!(report["daily"][0]["injection"], 2);
        let saved = serde_json::to_string(hub.stats()).unwrap();
        assert!(!saved.contains("198.51.100"), "{saved}");
    }

    #[test]
    fn it_can_sleep_between_messages() {
        let mut hub = hub(Admission::Open);
        let helper = connect(&mut hub, keys(None), "203.0.113.1", true).unwrap().0;
        let other = connect(&mut hub, keys(None), "203.0.113.2", true).unwrap().0;
        let victim = connect(&mut hub, keys(None), "198.51.100.1", false).unwrap().0;
        let (guest, challenge) = hub.open(HOME.parse().unwrap(), 0).unwrap().unwrap();
        let everyone = [helper.connection, other.connection, victim.connection, guest];
        let saved = everyone.map(|c| serde_json::to_string(hub.session(c).unwrap()).unwrap());

        let Hub { keys: identity, admission, stats, .. } = hub;
        let mut hub = Hub::new(identity, admission, stats);
        let mut restore = |text: &str| hub.restore(serde_json::from_str(text).unwrap(), SECOND);
        assert!(restore(&saved[0]).is_empty() && restore(&saved[1]).is_empty());
        assert_eq!(restore(&saved[2]), [Step::Close(victim.connection)], "its incident is lost");
        assert!(restore(&saved[3]).is_empty());

        let hello = hello(&keys(None), &challenge, true);
        assert!(matches!(
            &hub.receive(guest, &hello, SECOND)[0],
            Step::Send(_, ToNode::Welcome { .. })
        ));
        let victim = connect(&mut hub, keys(None), "198.51.100.1", false).unwrap().0;
        assert!(victim.connection > guest, "numbers are not used twice");
        hub.leave(guest, SECOND);
        assert!(incident(&mut hub, &victim, &[&helper, &other], SECOND).contains(&Step::Save));
    }
}
