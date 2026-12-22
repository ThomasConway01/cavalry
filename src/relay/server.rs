// Written by Thomas Conway
//! The network side of the relay.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Role as Side, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use super::core::{ConnectionId, Core, Node, Outbox};
use super::http;
use crate::crypto::{Keyring, Membership, NodeId, Purpose, Signed, SwarmId, random_hex};
use crate::protocol::{self, Capability, Hello, MAX_MESSAGE, ToNode, ToRelay, Welcome};

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(65);
const SEND_LIMIT: Duration = Duration::from_secs(20);
/// Messages waiting for a slow connection before it is dropped.
const QUEUE: usize = 64;
const MAX_PER_ADDRESS: usize = 32;
const MAX_CONNECTIONS: usize = 4096;
const MAX_MESSAGES_PER_SECOND: u32 = 40;

/// Who may connect.
#[derive(Clone, Debug)]
pub enum Admission {
    /// Members of one swarm, who know its secret.
    Swarm(SwarmId),
    /// Nodes whose Ed25519 key is on a list.
    Keys(HashSet<NodeId>),
    /// Any swarm. This is what a public relay uses. Swarms cannot see each
    /// other, and the relay cannot read what they send.
    Open,
}

pub struct Settings {
    pub listen: SocketAddr,
    pub admission: Admission,
    pub keys: Keyring,
    pub tls: Option<Arc<rustls::ServerConfig>>,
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
    Refused {
        address: IpAddr,
        reason: String,
    },
}

pub struct Relay {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    shared: Arc<Shared>,
}

struct Shared {
    keys: Keyring,
    admission: Admission,
    started: Instant,
    state: Mutex<State>,
    events: mpsc::UnboundedSender<Event>,
}

#[derive(Default)]
struct State {
    core: Core,
    queues: HashMap<ConnectionId, mpsc::Sender<ToNode>>,
    connections: usize,
    per_address: HashMap<IpAddr, usize>,
    next: ConnectionId,
}

impl Relay {
    pub async fn bind(settings: Settings, events: mpsc::UnboundedSender<Event>) -> Result<Self> {
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("could not listen on {}", settings.listen))?;
        Ok(Relay {
            listener,
            tls: settings.tls.map(TlsAcceptor::from),
            shared: Arc::new(Shared {
                keys: settings.keys,
                admission: settings.admission,
                started: Instant::now(),
                state: Mutex::default(),
                events,
            }),
        })
    }

    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub fn id(&self) -> NodeId {
        self.shared.keys.id()
    }

    /// Serves until the future is dropped, which also ends every connection.
    pub async fn run(self) {
        let mut tick = interval(Duration::from_secs(1));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let now = self.shared.now();
                    let mut state = self.shared.state();
                    let out = state.core.tick(now);
                    state.dispatch(out);
                }
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, address)) => {
                        // A connection that fails is only that client's problem.
                        let (shared, tls) = (self.shared.clone(), self.tls.clone());
                        connections.spawn(shared.connection(stream, address.ip(), tls));
                    }
                    // Usually out of file handles. Give connections time to end.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Some(_) = connections.join_next() => {}
            }
        }
    }
}

impl State {
    /// Queues messages. A connection that cannot keep up loses its queue, which
    /// ends it after the messages it already has.
    fn dispatch(&mut self, out: Outbox) {
        for (connection, message) in out {
            let last = matches!(message, ToNode::Denied { .. });
            let sent = self.queues.get(&connection).is_some_and(|q| q.try_send(message).is_ok());
            if last || !sent {
                self.queues.remove(&connection);
            }
        }
    }
}

/// Counts a connection for as long as it is open.
struct Slot {
    shared: Arc<Shared>,
    address: Option<IpAddr>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        state.connections -= 1;
        if let Some(address) = self.address
            && let Some(count) = state.per_address.get_mut(&address)
        {
            *count -= 1;
            if *count == 0 {
                state.per_address.remove(&address);
            }
        }
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn reserve(self: &Arc<Self>, address: Option<IpAddr>) -> Option<Slot> {
        let mut state = self.state();
        let used = address.map_or(0, |a| state.per_address.get(&a).copied().unwrap_or(0));
        if state.connections >= MAX_CONNECTIONS || used >= MAX_PER_ADDRESS {
            return None;
        }
        state.connections += 1;
        if let Some(address) = address {
            *state.per_address.entry(address).or_default() += 1;
        }
        Some(Slot { shared: self.clone(), address })
    }

    async fn connection(
        self: Arc<Self>,
        stream: TcpStream,
        address: IpAddr,
        tls: Option<TlsAcceptor>,
    ) -> Result<()> {
        stream.set_nodelay(true)?;
        match tls {
            Some(tls) => {
                let stream = timeout(HANDSHAKE_LIMIT, tls.accept(stream)).await??;
                self.serve(stream, address).await
            }
            None => self.serve(stream, address).await,
        }
    }

    async fn serve<S>(self: Arc<Self>, mut stream: S, address: IpAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (request, rest) = timeout(HANDSHAKE_LIMIT, http::read(&mut stream)).await??;
        let Some(key) = request.websocket_key() else {
            return timeout(SEND_LIMIT, http::answer(&mut stream, &request)).await?;
        };
        let client = request.client(address);
        let Some(_slot) = self.reserve(client) else {
            return timeout(SEND_LIMIT, http::refuse(&mut stream, "429 Too Many Requests")).await?;
        };
        stream.write_all(http::accept(key).as_bytes()).await?;
        let socket =
            WebSocketStream::from_partially_read(stream, rest, Side::Server, Some(config())).await;
        self.session(socket, client.unwrap_or(address)).await
    }

    async fn session<S>(&self, socket: WebSocketStream<S>, address: IpAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut sink, mut source) = socket.split();
        let nonce = random_hex::<16>()?;
        let challenge = ToNode::Challenge {
            protocol: protocol::VERSION,
            relay: self.keys.id(),
            nonce: nonce.clone(),
        };
        send(&mut sink, &challenge).await?;

        let first = timeout(HANDSHAKE_LIMIT, receive(&mut source)).await?;
        let (hello, node) = match first.and_then(|message| self.admit(message, &nonce)) {
            Ok(admitted) => admitted,
            Err(reason) => {
                let _ = self.events.send(Event::Refused { address, reason: reason.clone() });
                send(&mut sink, &ToNode::Denied { reason }).await?;
                return Ok(sink.close().await?);
            }
        };

        let (name, room, is_helper) = (node.name.clone(), node.room, node.helper.is_some());
        let (connection, mut queue) = match self.enter(hello, node) {
            Ok(entered) => entered,
            Err(reason) => {
                send(&mut sink, &ToNode::Denied { reason }).await?;
                return Ok(sink.close().await?);
            }
        };
        let result = self.converse(connection, &name, &mut sink, &mut source, &mut queue).await;

        let helpers = {
            let now = self.now();
            let mut state = self.state();
            state.queues.remove(&connection);
            let out = state.core.leave(connection, now);
            state.dispatch(out);
            state.core.helpers(room, connection)
        };
        if is_helper {
            let _ = self.events.send(Event::Left { name, helpers });
        }
        let _ = timeout(Duration::from_secs(2), sink.close()).await;
        result
    }

    /// Checks who is calling. The reasons are shown to the person on the other
    /// side, so they say what to do.
    fn admit(&self, message: ToRelay, nonce: &str) -> Result<(Hello, Node), String> {
        let ToRelay::Hello { hello: signed, membership } = message else {
            return Err("the first message has to be a hello".into());
        };
        let hello: Hello = signed.read(Purpose::Hello).map_err(|_| "the hello is not valid")?;
        if hello.relay != self.keys.id() || hello.relay_nonce != nonce {
            return Err("the hello was made for another connection".into());
        }
        hello.check()?;
        let room = self.room(&signed, membership.as_ref())?;
        let node = Node {
            id: signed.signer,
            name: hello.name.clone(),
            room,
            helper: hello.helper.clone(),
        };
        Ok((hello, node))
    }

    fn room(
        &self,
        hello: &Signed,
        membership: Option<&Membership>,
    ) -> Result<Option<SwarmId>, String> {
        if membership.is_some_and(|m| !m.verify(hello)) {
            return Err("the proof of membership is not valid".into());
        }
        let swarm = membership.map(|m| m.swarm);
        match &self.admission {
            Admission::Swarm(expected) if swarm == Some(*expected) => Ok(swarm),
            Admission::Swarm(_) => {
                Err("the swarm secret is missing or wrong for this relay".into())
            }
            Admission::Keys(keys) if keys.contains(&hello.signer) => Ok(swarm),
            Admission::Keys(_) => {
                Err(format!("this node's key is not on the relay's list, it is {}", hello.signer))
            }
            Admission::Open if swarm.is_some() => Ok(swarm),
            Admission::Open => Err("this relay is shared, so it needs a swarm secret".into()),
        }
    }

    fn enter(
        &self,
        hello: Hello,
        node: Node,
    ) -> Result<(ConnectionId, mpsc::Receiver<ToNode>), String> {
        let (queue, receiver) = mpsc::channel(QUEUE);
        let mut state = self.state();
        state.next += 1;
        let connection = state.next;
        let welcome = Welcome {
            node_nonce: hello.node_nonce,
            version: env!("CARGO_PKG_VERSION").into(),
            helpers: state.core.helpers(node.room, connection),
        };
        let welcome = self.keys.sign(Purpose::Welcome, &welcome).map_err(|e| e.to_string())?;
        let _ = queue.try_send(ToNode::Welcome { welcome });
        state.queues.insert(connection, queue);
        match state.core.join(connection, node.clone(), self.now()) {
            Ok(out) => {
                state.dispatch(out);
                if let Some(helper) = node.helper {
                    let helpers = state.core.helpers(node.room, connection) + 1;
                    let _ = self.events.send(Event::Joined { name: node.name, helper, helpers });
                }
                Ok((connection, receiver))
            }
            Err(reason) => {
                state.queues.remove(&connection);
                Err(reason)
            }
        }
    }

    async fn converse(
        &self,
        connection: ConnectionId,
        name: &str,
        sink: &mut (impl Sink<Message, Error = WsError> + Unpin),
        source: &mut (impl Stream<Item = Result<Message, WsError>> + Unpin),
        queue: &mut mpsc::Receiver<ToNode>,
    ) -> Result<()> {
        let mut ping = interval(PING_EVERY);
        let mut last_heard = Instant::now();
        let mut second = (Instant::now(), 0);
        loop {
            tokio::select! {
                outgoing = queue.recv() => match outgoing {
                    Some(message) => send(sink, &message).await?,
                    None => return Ok(()),
                },
                _ = ping.tick() => {
                    if last_heard.elapsed() > SILENCE_LIMIT {
                        return Ok(());
                    }
                    timeout(SEND_LIMIT, sink.send(Message::Ping(Vec::new().into()))).await??;
                }
                incoming = source.next() => {
                    let Some(incoming) = incoming else { return Ok(()) };
                    last_heard = Instant::now();
                    if second.0.elapsed() > Duration::from_secs(1) {
                        second = (Instant::now(), 0);
                    }
                    second.1 += 1;
                    if second.1 > MAX_MESSAGES_PER_SECOND {
                        return Ok(());
                    }
                    match incoming? {
                        Message::Text(text) => {
                            let Ok(message) = serde_json::from_str(&text) else { return Ok(()) };
                            self.handle(connection, name, message);
                        }
                        Message::Close(_) => return Ok(()),
                        _ => {}
                    }
                }
            }
        }
    }

    fn handle(&self, connection: ConnectionId, name: &str, message: ToRelay) {
        let now = self.now();
        let mut state = self.state();
        let out = state.core.receive(connection, message, now);
        let accepted = out.iter().find_map(|(_, m)| match m {
            ToNode::Accepted { helpers, .. } => Some(*helpers),
            _ => None,
        });
        state.dispatch(out);
        if let Some(helpers) = accepted {
            let _ = self.events.send(Event::Sos { name: name.to_owned(), helpers });
        }
    }
}

pub fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .read_buffer_size(16 << 10)
}

async fn send(
    sink: &mut (impl Sink<Message, Error = WsError> + Unpin),
    message: &ToNode,
) -> Result<()> {
    let text = serde_json::to_string(message)?;
    Ok(timeout(SEND_LIMIT, sink.send(Message::text(text))).await??)
}

async fn receive(
    source: &mut (impl Stream<Item = Result<Message, WsError>> + Unpin),
) -> Result<ToRelay, String> {
    while let Some(Ok(message)) = source.next().await {
        if let Message::Text(text) = message {
            return serde_json::from_str(&text).map_err(|_| {
                "this relay does not understand the message, both sides need the same version"
                    .into()
            });
        }
    }
    Err("the connection was closed".into())
}
