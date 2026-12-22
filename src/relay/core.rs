// Written by Thomas Conway
//! Decides who works on what. This part does no I/O: it takes events and
//! returns messages to send, which makes every rule in here easy to test.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::action::check_prose;
use crate::bundle::IncidentId;
use crate::crypto::{NodeId, Purpose, Signed, SwarmId};
use crate::proposal::Role;
use crate::protocol::{Capability, Peer, TaskState, ToNode, ToRelay};
use crate::safety::is_private;

pub type ConnectionId = u64;

/// Milliseconds on any clock that never goes backwards.
pub type Millis = u64;

/// A helper that is there says at once that it starts.
const START_LIMIT: Millis = 15_000;
const TASK_LIMIT: Millis = 300_000;
const INCIDENT_LIMIT: Millis = 30 * 60_000;
/// More copies of a role than this add little.
const MAX_COPIES: usize = 3;
/// The attacked node sends its rules right after the first draft arrives.
const RULES_LIMIT: Millis = 2_000;
const SOS_PER_TEN_MINUTES: usize = 6;
/// How many incidents a stranger can have open. Without this a few addresses
/// could keep the whole public swarm busy with made-up attacks.
const OPEN_PER_STRANGER: usize = 2;
/// How much of all incidents together is kept in memory.
const MAX_HELD: usize = 32 << 20;

/// Who can see each other. Nobody else learns that they exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Room {
    /// Nodes that know the same secret.
    Swarm(SwarmId),
    /// Nodes on the list of this relay that have no secret.
    Listed,
    /// Everyone on a public relay who has no secret.
    Public,
}

impl Room {
    fn max_nodes(self) -> usize {
        if self == Room::Public { 4096 } else { 256 }
    }

    fn max_open(self) -> usize {
        if self == Room::Public { 64 } else { 8 }
    }
}

/// Who a limit is for. New keys are free, so strangers are told apart by where
/// they connect from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Origin {
    Address(IpAddr),
    /// The address is private, so it says little.
    Node(NodeId),
}

impl Origin {
    pub fn new(address: IpAddr, node: NodeId) -> Self {
        match address.to_canonical() {
            ip if is_private(ip) => Origin::Node(node),
            // One customer of a provider has at least this many IPv6 addresses.
            IpAddr::V6(ip) => {
                let network = u128::from(ip) >> (128 - 56) << (128 - 56);
                Origin::Address(Ipv6Addr::from(network).into())
            }
            ip => Origin::Address(ip),
        }
    }
}

/// Roles in the order they are needed. Rules that stop the attack come first.
const URGENCY: [Role; 4] =
    [Role::FpVerifier, Role::MitigationDrafter, Role::AttackAnalyst, Role::IocExtractor];

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Address(address) => address.fmt(f),
            Origin::Node(node) => node.fmt(f),
        }
    }
}

/// A node that passed the handshake.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub name: String,
    pub room: Room,
    pub address: IpAddr,
    pub helper: Option<Capability>,
}

impl Node {
    pub fn origin(&self) -> Origin {
        Origin::new(self.address, self.id)
    }
}

pub type Outbox = Vec<(ConnectionId, ToNode)>;

#[derive(Default)]
pub struct Core {
    nodes: BTreeMap<ConnectionId, Node>,
    /// The last task of each helper that has not come back from it.
    busy: HashMap<ConnectionId, String>,
    /// Oldest first.
    incidents: Vec<Incident>,
    recent_sos: HashMap<Origin, VecDeque<Millis>>,
    next_task: u64,
}

struct Incident {
    id: IncidentId,
    room: Room,
    owner: ConnectionId,
    owner_id: NodeId,
    origin: Origin,
    sealed: Signed,
    rules: Option<Signed>,
    tasks: Vec<Task>,
    opened: Millis,
    /// When the first draft of the rules arrived.
    first_draft: Option<Millis>,
}

struct Task {
    id: String,
    role: Role,
    connection: ConnectionId,
    origin: Origin,
    peer: Peer,
    started: Millis,
    state: Progress,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// Sent to the helper, which has not said anything about it yet.
    Sent,
    Running,
    Done,
    Failed,
}

impl Task {
    fn is_open(&self) -> bool {
        matches!(self.state, Progress::Sent | Progress::Running)
    }
}

impl Core {
    /// Admits a node, or says why not.
    pub fn join(
        &mut self,
        connection: ConnectionId,
        node: Node,
        now: Millis,
    ) -> Result<Outbox, String> {
        if self.nodes.values().filter(|n| n.room == node.room).count() >= node.room.max_nodes() {
            return Err("this swarm is full".into());
        }
        // A node that reconnects may have left a dead connection behind.
        let stale = self.nodes.iter().find(|(_, old)| {
            old.id == node.id
                && old.room == node.room
                && old.helper.is_some()
                && node.helper.is_some()
        });
        let mut out = Vec::new();
        if let Some(stale) = stale.map(|(id, _)| *id) {
            out.extend(self.leave(stale, now));
            let reason = "this node joined again from another window or machine".into();
            out.push((stale, ToNode::Denied { reason }));
        }
        self.nodes.insert(connection, node);
        out.extend(self.schedule(now));
        Ok(out)
    }

    /// Helpers in a room, not counting one connection.
    pub fn helpers(&self, room: Room, except: ConnectionId) -> usize {
        let helps = |(id, n): &(&ConnectionId, &Node)| {
            **id != except && n.room == room && n.helper.is_some()
        };
        self.nodes.iter().filter(helps).count()
    }

    pub fn nodes(&self) -> usize {
        self.nodes.len()
    }

    pub fn open_incidents(&self) -> usize {
        self.incidents.len()
    }

    pub fn leave(&mut self, connection: ConnectionId, now: Millis) -> Outbox {
        let mut out = Vec::new();
        self.nodes.remove(&connection);
        if let Some(task) = self.busy.remove(&connection) {
            self.finish(&task, TaskState::Failed("it disconnected".into()), now, &mut out);
        }
        let owned: Vec<IncidentId> =
            self.incidents.iter().filter(|i| i.owner == connection).map(|i| i.id.clone()).collect();
        for id in owned {
            self.close(connection, &id, &mut out);
        }
        out.extend(self.schedule(now));
        out
    }

    pub fn receive(&mut self, from: ConnectionId, message: ToRelay, now: Millis) -> Outbox {
        let mut out = Vec::new();
        let Some(node) = self.nodes.get(&from).cloned() else { return out };
        match message {
            ToRelay::Hello { .. } | ToRelay::Ping => {}
            ToRelay::Sos { incident_id, incident } => {
                match self.open(from, &node, &incident_id, incident, now) {
                    Ok(helpers) => out.push((from, ToNode::Accepted { incident_id, helpers })),
                    Err(reason) => {
                        out.push((from, ToNode::Refused { incident_id, reason: reason.into() }))
                    }
                }
            }
            ToRelay::Rules { incident_id, rules } => {
                let is_real = is_from(&rules, node.id, Purpose::Rules)
                    && self.held() + rules.payload.len() <= MAX_HELD;
                let incident =
                    self.incidents.iter_mut().find(|i| i.owner == from && i.id == incident_id);
                if let Some(incident) = incident.filter(|_| is_real) {
                    incident.rules = Some(rules);
                }
            }
            ToRelay::Close { incident_id, .. } => self.close(from, &incident_id, &mut out),
            ToRelay::Progress { task_id, phase } => {
                if self.busy.get(&from) == Some(&task_id) {
                    if self.start(&task_id) {
                        let (incident, task) = self.find(&task_id).expect("it just started");
                        out.push(incident.report(task, TaskState::Working(phase)));
                    } else {
                        // It was silent for too long, and someone else has the task.
                        self.busy.remove(&from);
                        out.push((from, ToNode::Cancel { task_id }));
                    }
                }
            }
            ToRelay::Proposal { task_id, proposal } => {
                if self.busy.get(&from) == Some(&task_id) {
                    self.busy.remove(&from);
                    if is_from(&proposal, node.id, Purpose::Proposal) {
                        if let Some((incident, _)) = self.find(&task_id) {
                            let incident_id = incident.id.clone();
                            let task_id = task_id.clone();
                            out.push((
                                incident.owner,
                                ToNode::Proposal { incident_id, task_id, proposal },
                            ));
                        }
                        self.finish(&task_id, TaskState::Done, now, &mut out);
                    } else {
                        let reason = "its answer was not signed by it".into();
                        self.finish(&task_id, TaskState::Failed(reason), now, &mut out);
                    }
                }
            }
            ToRelay::Failed { task_id, reason } => {
                if self.busy.get(&from) == Some(&task_id) {
                    self.busy.remove(&from);
                    let reason = if check_prose(&reason, 200).is_ok() {
                        reason
                    } else {
                        "it gave up".into()
                    };
                    self.finish(&task_id, TaskState::Failed(reason), now, &mut out);
                }
            }
        }
        out.extend(self.schedule(now));
        out
    }

    /// Call this every few seconds. It ends tasks and incidents that take too
    /// long.
    pub fn tick(&mut self, now: Millis) -> Outbox {
        let mut out = Vec::new();
        let tasks = self.incidents.iter().flat_map(|i| &i.tasks);
        let late: Vec<(ConnectionId, String, Progress)> = tasks
            .filter(|t| {
                let limit = match t.state {
                    Progress::Sent => START_LIMIT,
                    _ => TASK_LIMIT,
                };
                t.is_open() && now.saturating_sub(t.started) > limit
            })
            .map(|t| (t.connection, t.id.clone(), t.state))
            .collect();
        for (connection, task_id, state) in late {
            if state == Progress::Sent {
                // Probably gone. It counts as busy until it speaks again.
                self.finish(&task_id, TaskState::Failed("it did not react".into()), now, &mut out);
                continue;
            }
            self.busy.remove(&connection);
            self.finish(&task_id, TaskState::Failed("it took too long".into()), now, &mut out);
            out.push((connection, ToNode::Cancel { task_id }));
        }
        let old: Vec<(ConnectionId, IncidentId)> = self
            .incidents
            .iter()
            .filter(|i| now.saturating_sub(i.opened) > INCIDENT_LIMIT)
            .map(|i| (i.owner, i.id.clone()))
            .collect();
        for (owner, id) in old {
            self.close(owner, &id, &mut out);
        }
        self.recent_sos
            .retain(|_, times| times.back().is_some_and(|t| now.saturating_sub(*t) < 600_000));
        out.extend(self.schedule(now));
        out
    }

    fn open(
        &mut self,
        owner: ConnectionId,
        node: &Node,
        id: &IncidentId,
        sealed: Signed,
        now: Millis,
    ) -> Result<usize, &'static str> {
        if !is_from(&sealed, node.id, Purpose::Incident) {
            return Err("the incident is not signed by this node");
        }
        if self.incidents.iter().any(|i| i.id == *id) {
            return Err("this incident is already open");
        }
        if self.incidents.iter().filter(|i| i.room == node.room).count() >= node.room.max_open() {
            return Err("the swarm is already working on too many incidents");
        }
        if self.held() + sealed.payload.len() > MAX_HELD {
            return Err("the relay is busy with other incidents, try again in a minute");
        }
        // A swarm knows its own nodes. Strangers get one limit for all of theirs.
        let limited = match node.room {
            Room::Public => node.origin(),
            Room::Swarm(_) | Room::Listed => Origin::Node(node.id),
        };
        let is_theirs = |i: &&Incident| i.room == Room::Public && i.origin == limited;
        if self.incidents.iter().filter(is_theirs).count() >= OPEN_PER_STRANGER {
            return Err("the swarm still works on the last calls for help from this address");
        }
        let recent = self.recent_sos.entry(limited).or_default();
        while recent.front().is_some_and(|t| now.saturating_sub(*t) >= 600_000) {
            recent.pop_front();
        }
        if recent.len() >= SOS_PER_TEN_MINUTES {
            return Err("too many calls for help from this node, try again in a few minutes");
        }
        recent.push_back(now);
        self.incidents.push(Incident {
            id: id.clone(),
            room: node.room,
            owner,
            owner_id: node.id,
            origin: limited,
            sealed,
            rules: None,
            tasks: Vec::new(),
            opened: now,
            first_draft: None,
        });
        Ok(self.helpers(node.room, owner))
    }

    fn close(&mut self, owner: ConnectionId, id: &IncidentId, out: &mut Outbox) {
        let Some(index) = self.incidents.iter().position(|i| i.owner == owner && i.id == *id)
        else {
            return;
        };
        for task in self.incidents.remove(index).tasks {
            if self.busy.get(&task.connection) == Some(&task.id) {
                self.busy.remove(&task.connection);
                out.push((task.connection, ToNode::Cancel { task_id: task.id }));
            }
        }
    }

    /// True when enough helpers judged the rules of an incident that its owner
    /// can say they agreed.
    pub fn is_judged(&self, owner: ConnectionId, id: &IncidentId) -> bool {
        self.incidents.iter().any(|i| i.owner == owner && i.id == *id && i.judges() >= 2)
    }

    fn held(&self) -> usize {
        let size = |i: &Incident| {
            i.sealed.payload.len() + i.rules.as_ref().map_or(0, |rules| rules.payload.len())
        };
        self.incidents.iter().map(size).sum()
    }

    fn find(&self, task_id: &str) -> Option<(&Incident, &Task)> {
        self.incidents.iter().find_map(|i| Some((i, i.tasks.iter().find(|t| t.id == task_id)?)))
    }

    /// Marks a task as running. False when it is over already.
    fn start(&mut self, task_id: &str) -> bool {
        let mut tasks = self.incidents.iter_mut().flat_map(|i| &mut i.tasks);
        let task = tasks.find(|t| t.id == task_id && t.is_open());
        task.map(|t| t.state = Progress::Running).is_some()
    }

    /// Ends a task. An answer is welcome even when nobody expected it anymore.
    fn finish(&mut self, task_id: &str, state: TaskState, now: Millis, out: &mut Outbox) {
        for incident in &mut self.incidents {
            let Some(index) = incident.tasks.iter().position(|t| t.id == task_id) else { continue };
            let is_done = state == TaskState::Done;
            if is_done || incident.tasks[index].is_open() {
                incident.tasks[index].state =
                    if is_done { Progress::Done } else { Progress::Failed };
                if is_done && incident.tasks[index].role == Role::MitigationDrafter {
                    incident.first_draft.get_or_insert(now);
                }
                out.push(incident.report(&incident.tasks[index], state.clone()));
            }
        }
    }

    /// Gives every idle helper something useful to do. Whoever has the least help
    /// comes first, so a made-up attack cannot hold up a real one for long.
    fn schedule(&mut self, now: Millis) -> Outbox {
        let mut out = Vec::new();
        let mut order: Vec<usize> = (0..self.incidents.len()).collect();
        order.sort_by_key(|index| {
            self.incidents[*index].tasks.iter().filter(|t| t.state != Progress::Failed).count()
        });
        for index in order {
            self.make_room_for_the_check(index, now, &mut out);
            let mut idle = self.idle_helpers(&self.incidents[index]);
            for (role, connection) in self.plan(&self.incidents[index], &mut idle, now) {
                self.assign(index, role, connection, now, &mut out);
            }
        }
        out
    }

    /// Everyone waits for the false positive check, so when no suitable helper
    /// is idle it may interrupt a second opinion.
    fn make_room_for_the_check(&mut self, index: usize, now: Millis, out: &mut Outbox) {
        let incident = &self.incidents[index];
        if !incident.wants(Role::FpVerifier) || incident.copies(Role::FpVerifier) > 0 {
            return;
        }
        let suits =
            |id: ConnectionId| !incident.drafted(id) && !incident.has_failed(Role::FpVerifier, id);
        if self.idle_helpers(incident).into_iter().any(suits) {
            return;
        }
        let spare = incident.tasks.iter().find(|task| {
            task.is_open() && incident.copies(task.role) > 1 && suits(task.connection)
        });
        if let Some((connection, task_id)) = spare.map(|t| (t.connection, t.id.clone())) {
            self.busy.remove(&connection);
            self.finish(&task_id, TaskState::Moved, now, out);
            out.push((connection, ToNode::Cancel { task_id }));
        }
    }

    /// Idle helpers for an incident, the largest GPU first. The attacked node
    /// never helps itself. Among strangers each origin gets one voice, so nobody
    /// can agree with themselves by joining twice.
    fn idle_helpers(&self, incident: &Incident) -> Vec<ConnectionId> {
        let mut idle: Vec<(u64, ConnectionId, &Node)> = self
            .nodes
            .iter()
            .filter(|(id, _)| !self.busy.contains_key(id))
            .filter(|(_, node)| node.room == incident.room && node.id != incident.owner_id)
            .filter_map(|(id, node)| Some((node.helper.as_ref()?.tier_gb, *id, node)))
            .collect();
        idle.sort_by_key(|(tier, id, _)| (std::cmp::Reverse(*tier), *id));
        if incident.room == Room::Public {
            let mut voices: HashMap<Origin, NodeId> =
                incident.tasks.iter().map(|t| (t.origin, t.peer.id)).collect();
            idle.retain(|(_, _, n)| *voices.entry(n.origin()).or_insert(n.id) == n.id);
        }
        idle.into_iter().map(|(_, id, _)| id).collect()
    }

    /// Matches roles with helpers. Every role that nobody has done yet comes
    /// first. Whoever is left repeats a role, because two independent answers
    /// are what makes a rule trustworthy.
    fn plan(
        &self,
        incident: &Incident,
        idle: &mut Vec<ConnectionId>,
        now: Millis,
    ) -> Vec<(Role, ConnectionId)> {
        let able = |role: Role, id: ConnectionId| !incident.has_failed(role, id);
        let mut plan = Vec::new();
        let mut open: Vec<Role> = URGENCY
            .into_iter()
            .filter(|role| incident.wants(*role) && incident.copies(*role) == 0)
            .filter(|role| idle.iter().any(|id| able(*role, *id)))
            .take(idle.len())
            .collect();
        // Among the most urgent roles, the heaviest goes to the largest GPU.
        open.sort_by_key(|role| std::cmp::Reverse(role.weight()));
        for role in open {
            let mut candidates: Vec<ConnectionId> =
                idle.iter().copied().filter(|id| able(role, *id)).collect();
            if matches!(role, Role::FpVerifier | Role::IocExtractor) {
                // Someone who did not draft the rules brings a fresh opinion.
                candidates.sort_by_key(|id| incident.drafted(*id));
            }
            if let Some(connection) = candidates.first().copied() {
                idle.retain(|id| *id != connection);
                plan.push((role, connection));
            }
        }

        if incident.is_answered() && incident.judges() >= 2 {
            return plan;
        }
        let mut fresh = idle.iter().filter(|id| !incident.drafted(**id)).count();
        for connection in std::mem::take(idle) {
            let planned = |role| plan.iter().filter(|(r, _)| *r == role).count();
            // Rules on their way need someone to check them who has not drafted any.
            let may_draft = fresh > 1 || !incident.expects_rules(now);
            // A check by someone who did not draft the rules is worth the most.
            let is_checked = incident.has_independent_check() || planned(Role::FpVerifier) > 0;
            let useful = Role::ALL
                .into_iter()
                .filter(|role| incident.wants(*role) && !incident.has_tried(*role, connection))
                .filter(|role| *role != Role::FpVerifier || !incident.drafted(connection))
                .filter(|role| *role != Role::MitigationDrafter || may_draft)
                .map(|role| (incident.copies(role) + planned(role), role))
                .filter(|(copies, _)| *copies < MAX_COPIES)
                .min_by_key(|(copies, role)| {
                    let is_missing_check = *role == Role::FpVerifier && !is_checked;
                    (!is_missing_check, *copies, std::cmp::Reverse(role.weight()))
                });
            if let Some((_, role)) = useful {
                fresh -= usize::from(role == Role::MitigationDrafter);
                plan.push((role, connection));
            }
        }
        plan
    }

    fn assign(
        &mut self,
        index: usize,
        role: Role,
        connection: ConnectionId,
        now: Millis,
        out: &mut Outbox,
    ) {
        let Some(node) = self.nodes.get(&connection) else { return };
        let Some(capability) = node.helper.clone() else { return };
        self.next_task += 1;
        let incident = &mut self.incidents[index];
        let task = Task {
            id: format!("task-{}", self.next_task),
            role,
            connection,
            origin: node.origin(),
            peer: Peer {
                id: node.id,
                name: node.name.clone(),
                engine: capability.engine,
                tier_gb: capability.tier_gb,
            },
            started: now,
            state: Progress::Sent,
        };
        self.busy.insert(connection, task.id.clone());
        out.push((
            connection,
            ToNode::Assign {
                task_id: task.id.clone(),
                incident_id: incident.id.clone(),
                role,
                incident: incident.sealed.clone(),
                rules: incident.rules.clone().filter(|_| role == Role::FpVerifier),
            },
        ));
        out.push(incident.report(&task, TaskState::Assigned));
        incident.tasks.push(task);
    }
}

impl Incident {
    /// The false positive check needs rules to look at.
    fn wants(&self, role: Role) -> bool {
        role != Role::FpVerifier || self.rules.is_some()
    }

    /// True between the first draft and the rules that are made from it.
    fn expects_rules(&self, now: Millis) -> bool {
        let is_recent = |draft: Millis| now.saturating_sub(draft) < RULES_LIMIT;
        self.rules.is_none() && self.first_draft.is_some_and(is_recent)
    }

    fn copies(&self, role: Role) -> usize {
        self.tasks.iter().filter(|t| t.role == role && t.state != Progress::Failed).count()
    }

    fn is_answered(&self) -> bool {
        Role::ALL
            .iter()
            .all(|role| self.tasks.iter().any(|t| t.role == *role && t.state == Progress::Done))
    }

    /// Helpers that have had a say in the rules. A rule needs two of them.
    fn judges(&self) -> usize {
        let answers =
            self.tasks.iter().filter(|t| t.state == Progress::Done && t.role.judges_rules());
        answers.map(|t| t.peer.id).collect::<HashSet<_>>().len()
    }

    fn has_independent_check(&self) -> bool {
        self.tasks.iter().any(|t| {
            t.role == Role::FpVerifier && t.state != Progress::Failed && !self.drafted(t.connection)
        })
    }

    fn has_tried(&self, role: Role, connection: ConnectionId) -> bool {
        self.tasks.iter().any(|t| t.role == role && t.connection == connection)
    }

    fn has_failed(&self, role: Role, connection: ConnectionId) -> bool {
        self.tasks
            .iter()
            .any(|t| t.role == role && t.connection == connection && t.state == Progress::Failed)
    }

    fn drafted(&self, connection: ConnectionId) -> bool {
        self.has_tried(Role::MitigationDrafter, connection)
    }

    fn report(&self, task: &Task, state: TaskState) -> (ConnectionId, ToNode) {
        let message = ToNode::Task {
            incident_id: self.id.clone(),
            task_id: task.id.clone(),
            role: task.role,
            peer: task.peer.clone(),
            state,
        };
        (self.owner, message)
    }
}

/// The relay cannot read an envelope, but it can tell who wrote it.
fn is_from(envelope: &Signed, author: NodeId, purpose: Purpose) -> bool {
    envelope.signer == author && envelope.verify(purpose).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Keyring, Secret};
    use crate::proposal::EngineInfo;

    const HOME: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// A relay with nodes whose keys the test holds.
    struct World {
        core: Core,
        keys: HashMap<ConnectionId, Keyring>,
        secret: Secret,
        now: Millis,
    }

    impl World {
        fn new() -> Self {
            World {
                core: Core::default(),
                keys: HashMap::new(),
                secret: Secret::generate().unwrap(),
                now: 0,
            }
        }

        fn add(&mut self, connection: ConnectionId, tier_gb: Option<u64>) -> Outbox {
            let secret = self.secret.clone();
            self.add_to(connection, tier_gb, secret)
        }

        fn add_to(
            &mut self,
            connection: ConnectionId,
            tier_gb: Option<u64>,
            secret: Secret,
        ) -> Outbox {
            let keys = Keyring::generate(Some(secret.clone())).unwrap();
            let node = Node {
                id: keys.id(),
                name: format!("node-{connection}"),
                room: Room::Swarm(secret.swarm()),
                address: HOME,
                helper: tier_gb.map(|tier_gb| Capability { engine: EngineInfo::Rules, tier_gb }),
            };
            self.keys.insert(connection, keys);
            self.core.join(connection, node, self.now).unwrap()
        }

        /// Adds a node without a secret to the public swarm.
        fn add_stranger(&mut self, connection: ConnectionId, address: &str, helps: bool) -> Outbox {
            let keys = Keyring::generate(None).unwrap();
            let helper = Capability { engine: EngineInfo::Rules, tier_gb: 8 };
            let node = Node {
                id: keys.id(),
                name: format!("stranger-{connection}"),
                room: Room::Public,
                address: address.parse().unwrap(),
                helper: helps.then_some(helper),
            };
            self.keys.insert(connection, keys);
            self.core.join(connection, node, self.now).unwrap()
        }

        fn progress(&mut self, connection: ConnectionId) -> Outbox {
            let task_id = self.core.busy[&connection].clone();
            let message = ToRelay::Progress { task_id, phase: crate::protocol::Phase::Reading };
            self.core.receive(connection, message, self.now)
        }

        fn sos(&mut self, connection: ConnectionId) -> (IncidentId, Outbox) {
            self.sos_with(connection, "bundle")
        }

        fn sos_with(&mut self, connection: ConnectionId, bundle: &str) -> (IncidentId, Outbox) {
            let id = IncidentId::new().unwrap();
            let incident = self.keys[&connection].seal(Purpose::Incident, &bundle).unwrap();
            let sos = ToRelay::Sos { incident_id: id.clone(), incident };
            (id, self.core.receive(connection, sos, self.now))
        }

        fn send_rules(&mut self, connection: ConnectionId, incident_id: &IncidentId) -> Outbox {
            let rules = self.keys[&connection].seal(Purpose::Rules, &"rules").unwrap();
            let message = ToRelay::Rules { incident_id: incident_id.clone(), rules };
            self.core.receive(connection, message, self.now)
        }

        fn answer(&mut self, connection: ConnectionId) -> Outbox {
            let task_id = self.core.busy[&connection].clone();
            let proposal = self.keys[&connection].seal(Purpose::Proposal, &"proposal").unwrap();
            self.core.receive(connection, ToRelay::Proposal { task_id, proposal }, self.now)
        }
    }

    fn assigned(out: &Outbox) -> Vec<(ConnectionId, Role)> {
        out.iter()
            .filter_map(|(to, m)| match m {
                ToNode::Assign { role, .. } => Some((*to, *role)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn heavier_roles_go_to_bigger_gpus() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        w.add(3, Some(24));
        w.add(4, Some(12));
        let (_, out) = w.sos(1);
        assert!(matches!(out[0], (1, ToNode::Accepted { helpers: 3, .. })));
        assert_eq!(
            assigned(&out),
            [(3, Role::AttackAnalyst), (4, Role::MitigationDrafter), (2, Role::IocExtractor)]
        );
    }

    #[test]
    fn a_single_helper_does_everything_and_starts_with_the_rules() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        let (id, out) = w.sos(1);
        assert_eq!(assigned(&out), [(2, Role::MitigationDrafter)]);
        assert_eq!(assigned(&w.answer(2)), [(2, Role::AttackAnalyst)]);
        assert!(assigned(&w.send_rules(1, &id)).is_empty(), "it is busy");
        assert_eq!(assigned(&w.answer(2)), [(2, Role::FpVerifier)], "nobody else could check");
        assert_eq!(assigned(&w.answer(2)), [(2, Role::IocExtractor)]);
        assert!(assigned(&w.answer(2)).is_empty(), "every role is done");
    }

    #[test]
    fn rules_are_checked_by_someone_who_did_not_draft_them() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(24));
        w.add(3, Some(8));
        let (id, out) = w.sos(1);
        assert_eq!(assigned(&out), [(2, Role::AttackAnalyst), (3, Role::MitigationDrafter)]);
        assert_eq!(assigned(&w.answer(2)), [(2, Role::IocExtractor)]);
        // The drafter is idle first, but it does not get to judge its own work.
        assert_eq!(assigned(&w.answer(3)), [(3, Role::AttackAnalyst)], "a second opinion instead");
        w.send_rules(1, &id);
        assert_eq!(assigned(&w.answer(2)), [(2, Role::FpVerifier)]);
    }

    #[test]
    fn someone_waits_for_the_rules_instead_of_drafting_too() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(24));
        w.add(3, Some(8));
        let (id, _) = w.sos(1);
        assert_eq!(assigned(&w.answer(3)), [(3, Role::IocExtractor)]);
        assert_eq!(assigned(&w.answer(2)), [(2, Role::IocExtractor)]);
        assert!(assigned(&w.answer(2)).is_empty(), "the rules can arrive any moment");
        assert_eq!(assigned(&w.send_rules(1, &id)), [(2, Role::FpVerifier)]);
    }

    #[test]
    fn nobody_waits_long_for_rules_that_never_come() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(24));
        w.add(3, Some(8));
        w.sos(1);
        w.answer(3);
        w.answer(2);
        assert!(assigned(&w.answer(2)).is_empty());
        w.now = RULES_LIMIT;
        assert_eq!(assigned(&w.core.tick(w.now)), [(2, Role::MitigationDrafter)]);
    }

    #[test]
    fn a_slow_helper_still_gets_to_check_the_rules() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(24));
        w.add(3, Some(8));
        let (id, _) = w.sos(1);
        // The drafter does everything else, even the check, before the other is done.
        assert_eq!(assigned(&w.answer(3)), [(3, Role::IocExtractor)]);
        w.send_rules(1, &id);
        assert_eq!(assigned(&w.answer(3)), [(3, Role::FpVerifier)]);
        assert_eq!(assigned(&w.answer(3)), [(3, Role::AttackAnalyst)]);
        assert_eq!(assigned(&w.answer(2)), [(2, Role::FpVerifier)], "a second voice on the rules");
        assert!(assigned(&w.answer(2)).is_empty(), "two voices are enough");
        assert!(assigned(&w.answer(3)).is_empty());
    }

    #[test]
    fn spare_helpers_give_second_opinions() {
        let mut w = World::new();
        w.add(1, None);
        for connection in 2..=7 {
            w.add(connection, Some(12));
        }
        let (_, out) = w.sos(1);
        let mut roles: Vec<Role> = assigned(&out).into_iter().map(|(_, role)| role).collect();
        roles.sort();
        use Role::*;
        assert_eq!(
            roles,
            [
                AttackAnalyst,
                AttackAnalyst,
                MitigationDrafter,
                MitigationDrafter,
                IocExtractor,
                IocExtractor
            ]
        );
    }

    #[test]
    fn the_check_interrupts_a_second_opinion() {
        let mut w = World::new();
        w.add(1, None);
        for (connection, tier) in [(2, 24), (3, 16), (4, 12), (5, 8)] {
            w.add(connection, Some(tier));
        }
        let (id, out) = w.sos(1);
        assert_eq!(assigned(&out)[3], (5, Role::AttackAnalyst), "a second analysis");
        let interrupted = w.core.busy[&2].clone();
        let out = w.send_rules(1, &id);
        assert!(out.contains(&(2, ToNode::Cancel { task_id: interrupted })));
        assert_eq!(assigned(&out), [(2, Role::FpVerifier)]);
    }

    #[test]
    fn a_lost_helper_is_replaced() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        w.sos(1);
        let out = w.core.leave(2, 0);
        assert!(matches!(&out[0], (1, ToNode::Task { state: TaskState::Failed(_), .. })));
        assert_eq!(
            assigned(&w.add(3, Some(8))),
            [(3, Role::MitigationDrafter)],
            "a late joiner takes over"
        );
    }

    #[test]
    fn a_failed_task_goes_to_someone_else() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        w.sos(1);
        let task_id = w.core.busy[&2].clone();
        let failed = ToRelay::Failed { task_id, reason: "out of memory".into() };
        let out = w.core.receive(2, failed, 0);
        assert_eq!(assigned(&out), [(2, Role::AttackAnalyst)], "it may still do another role");
        assert_eq!(assigned(&w.add(3, Some(8))), [(3, Role::MitigationDrafter)]);
    }

    #[test]
    fn a_stuck_task_times_out() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        w.sos(1);
        w.progress(2);
        let first = w.core.busy[&2].clone();
        assert!(w.core.tick(TASK_LIMIT).is_empty());
        let out = w.core.tick(TASK_LIMIT + 1);
        assert!(out.contains(&(2, ToNode::Cancel { task_id: first })));
    }

    #[test]
    fn a_silent_helper_is_not_waited_for() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(24));
        let (_, out) = w.sos(1);
        assert_eq!(assigned(&out), [(2, Role::MitigationDrafter)]);
        assert!(w.core.tick(START_LIMIT).is_empty());
        let out = w.core.tick(START_LIMIT + 1);
        assert!(matches!(&out[..], [(1, ToNode::Task { state: TaskState::Failed(_), .. })]));
        assert_eq!(assigned(&w.add(3, Some(8))), [(3, Role::MitigationDrafter)]);

        // It was only slow. It gets other work now, and its answer still counts.
        let mut late = World::new();
        late.add(1, None);
        late.add(2, Some(24));
        late.sos(1);
        late.core.tick(START_LIMIT + 1);
        let out = late.progress(2);
        assert!(matches!(out[0], (2, ToNode::Cancel { .. })));
        assert_eq!(assigned(&out), [(2, Role::AttackAnalyst)]);
        late.core.tick(START_LIMIT * 3);
        let out = late.answer(2);
        assert!(out.iter().any(|(to, m)| *to == 1 && matches!(m, ToNode::Proposal { .. })));
        assert!(matches!(&out[1], (1, ToNode::Task { state: TaskState::Done, .. })));
    }

    #[test]
    fn strangers_have_one_voice_per_address() {
        let mut w = World::new();
        w.add_stranger(1, "198.51.100.1", false);
        w.add_stranger(2, "203.0.113.7", true);
        w.add_stranger(3, "203.0.113.7", true);
        let (id, out) = w.sos(1);
        assert_eq!(assigned(&out).len(), 1, "two programs of one person are one voice");
        let first = assigned(&out)[0].0;
        w.answer(first);
        assert!(!w.core.busy.contains_key(&(5 - first)));

        assert_eq!(assigned(&w.add_stranger(4, "2001:db8:1:2::1", true)).len(), 1);
        assert!(assigned(&w.add_stranger(5, "2001:db8:1:3::1", true)).is_empty(), "same /56");
        assert!(!w.core.is_judged(1, &id));
        while !w.core.is_judged(1, &id) {
            let busy = *w.core.busy.keys().min().expect("someone still works");
            w.answer(busy);
        }
    }

    #[test]
    fn strangers_share_a_limit_and_members_do_not() {
        let mut w = World::new();
        for connection in 1..=7 {
            w.add_stranger(connection, "198.51.100.1", false);
            let (id, out) = w.sos(connection);
            let is_refused = matches!(out[0], (_, ToNode::Refused { .. }));
            assert_eq!(is_refused, connection == 7, "{connection}");
            w.core.receive(connection, ToRelay::Close { incident_id: id, defended: None }, 0);
        }
        w.add_stranger(8, "198.51.100.2", false);
        assert!(matches!(w.sos(8).1[0], (8, ToNode::Accepted { .. })));
    }

    #[test]
    fn made_up_attacks_cannot_keep_helpers_from_a_real_one() {
        let mut w = World::new();
        for connection in 1..=3 {
            w.add_stranger(connection, "198.51.100.1", false);
            let (_, out) = w.sos(connection);
            let is_refused = matches!(out[0], (_, ToNode::Refused { .. }));
            assert_eq!(is_refused, connection == 3, "two are open already");
        }
        w.add_stranger(4, "198.51.100.4", true);
        w.add_stranger(5, "198.51.100.5", true);
        w.add_stranger(6, "198.51.100.6", false);
        let (real, _) = w.sos(6);
        let helped = |out: &Outbox| {
            out.iter().any(
                |(_, m)| matches!(m, ToNode::Assign { incident_id, .. } if *incident_id == real),
            )
        };
        assert!(helped(&w.answer(4)), "the first free helper goes to who has none");
    }

    #[test]
    fn the_memory_for_incidents_is_limited() {
        let mut w = World::new();
        let bundle = "x".repeat(9 << 20);
        for connection in 1..=4 {
            w.add_stranger(connection, &format!("198.51.100.{connection}"), false);
            let (_, out) = w.sos_with(connection, &bundle);
            let is_refused = matches!(out[0], (_, ToNode::Refused { .. }));
            assert_eq!(is_refused, connection == 4, "{connection}");
        }
        w.core.leave(1, 0);
        assert!(matches!(w.sos_with(4, &bundle).1[0], (4, ToNode::Accepted { .. })));
    }

    #[test]
    fn the_attacked_node_is_never_its_own_helper() {
        let mut w = World::new();
        w.add(1, Some(24));
        let (_, out) = w.sos(1);
        assert!(assigned(&out).is_empty());
        assert!(matches!(out[0], (1, ToNode::Accepted { helpers: 0, .. })));
    }

    #[test]
    fn a_node_that_reconnects_replaces_its_old_connection() {
        let mut w = World::new();
        w.add(2, Some(8));
        let again = w.core.nodes[&2].clone();
        let out = w.core.join(3, again, 0).unwrap();
        assert!(matches!(out[..], [(2, ToNode::Denied { .. })]));
        assert_eq!(w.core.nodes(), 1);
    }

    #[test]
    fn swarms_are_isolated() {
        let mut w = World::new();
        w.add(1, None);
        w.add_to(2, Some(24), Secret::generate().unwrap());
        let (_, out) = w.sos(1);
        assert!(assigned(&out).is_empty(), "a helper from another swarm must not see it");
        assert!(matches!(out[0], (1, ToNode::Accepted { helpers: 0, .. })));
    }

    #[test]
    fn nobody_can_speak_for_someone_else() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        w.add(3, Some(8));
        let (id, _) = w.sos(1);
        let task_id = w.core.busy[&2].clone();

        let forged = w.keys[&3].seal(Purpose::Proposal, &"forged").unwrap();
        let steal = ToRelay::Proposal { task_id: task_id.clone(), proposal: forged.clone() };
        assert!(w.core.receive(3, steal.clone(), 0).is_empty(), "not its task");
        let out = w.core.receive(2, steal, 0);
        assert!(
            !out.iter().any(|(_, m)| matches!(m, ToNode::Proposal { .. })),
            "not its signature"
        );

        assert!(
            w.core.receive(3, ToRelay::Close { incident_id: id, defended: None }, 0).is_empty()
        );
        assert_eq!(w.core.open_incidents(), 1, "only the owner can close an incident");

        let copied = w.keys[&1].seal(Purpose::Incident, &"bundle").unwrap();
        let replay = ToRelay::Sos { incident_id: IncidentId::new().unwrap(), incident: copied };
        assert!(matches!(w.core.receive(3, replay, 0)[0], (3, ToNode::Refused { .. })));
    }

    #[test]
    fn calls_for_help_are_limited() {
        let mut w = World::new();
        w.add(1, None);
        for _ in 0..SOS_PER_TEN_MINUTES {
            let (id, out) = w.sos(1);
            assert!(matches!(out[0], (1, ToNode::Accepted { .. })));
            w.core.receive(1, ToRelay::Close { incident_id: id, defended: None }, 0);
        }
        assert!(matches!(w.sos(1).1[0], (1, ToNode::Refused { .. })));
        w.now += 600_000;
        assert!(matches!(w.sos(1).1[0], (1, ToNode::Accepted { .. })));
    }

    #[test]
    fn closing_frees_the_helpers() {
        let mut w = World::new();
        w.add(1, None);
        w.add(2, Some(8));
        let (id, _) = w.sos(1);
        let out = w.core.receive(1, ToRelay::Close { incident_id: id, defended: None }, 0);
        assert!(matches!(out[..], [(2, ToNode::Cancel { .. })]));
        assert_eq!((w.core.busy.len(), w.core.open_incidents()), (0, 0));

        w.sos(1);
        w.core.leave(1, 0);
        assert_eq!(w.core.open_incidents(), 0, "an incident ends with its owner");
        assert_eq!(w.core.nodes(), 1);
    }
}
