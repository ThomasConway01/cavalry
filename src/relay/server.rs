// Written by Thomas Conway
//! The network side of `cavalry relay`. Everything it decides comes from [`Hub`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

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

use super::core::{ConnectionId, Millis};
use super::http;
use super::hub::{Admission, Event, Hub, Step};
use super::pages::Page;
use super::stats::Stats;
use crate::clock;
use crate::crypto::{Keyring, NodeId};
use crate::home::write_private;
use crate::protocol::{MAX_MESSAGE, ToNode};

const REQUEST_LIMIT: Duration = Duration::from_secs(10);
const SEND_LIMIT: Duration = Duration::from_secs(20);
/// Messages waiting for a slow connection before it is dropped.
const QUEUE: usize = 64;

pub struct Settings {
    pub listen: SocketAddr,
    pub admission: Admission,
    pub keys: Keyring,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Keeps the count of defended attacks, so a restart does not reset it.
    pub stats: Option<PathBuf>,
}

pub struct Relay {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    shared: Arc<Shared>,
}

struct Shared {
    state: Mutex<State>,
    events: mpsc::UnboundedSender<Event>,
    stats: Option<PathBuf>,
}

struct State {
    hub: Hub,
    queues: HashMap<ConnectionId, mpsc::Sender<ToNode>>,
}

impl Relay {
    pub async fn bind(settings: Settings, events: mpsc::UnboundedSender<Event>) -> Result<Self> {
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("could not listen on {}", settings.listen))?;
        let stats = match settings.stats.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => {
                serde_json::from_slice(&bytes).context("the saved count is damaged")?
            }
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).context("could not read the saved count");
            }
            _ => Stats::default(),
        };
        let hub = Hub::new(settings.keys, settings.admission, stats);
        Ok(Relay {
            listener,
            tls: settings.tls.map(TlsAcceptor::from),
            shared: Arc::new(Shared {
                state: Mutex::new(State { hub, queues: HashMap::new() }),
                events,
                stats: settings.stats,
            }),
        })
    }

    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub fn id(&self) -> NodeId {
        self.shared.state().hub.id()
    }

    /// Tells whether nobody is under attack, also while the relay runs.
    pub fn quiet(&self) -> impl Fn() -> bool + use<> {
        let shared = self.shared.clone();
        move || !shared.state().hub.is_busy()
    }

    /// Serves until the future is dropped, which also ends every connection.
    pub async fn run(self) {
        let mut tick = interval(Duration::from_secs(1));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = tick.tick() => self.shared.ask(Hub::tick),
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

/// Tells the hub when a connection is gone, however it ended.
struct Line {
    shared: Arc<Shared>,
    connection: ConnectionId,
}

impl Drop for Line {
    fn drop(&mut self) {
        self.shared.state().queues.remove(&self.connection);
        self.shared.ask(|hub, now| hub.leave(self.connection, now));
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Asks the hub what to do, and does it. A connection that cannot keep up
    /// loses its queue, which ends it after the messages it already has.
    fn ask(&self, question: impl FnOnce(&mut Hub, Millis) -> Vec<Step>) {
        let mut state = self.state();
        for step in question(&mut state.hub, clock::now_millis()) {
            match step {
                Step::Send(connection, message) => {
                    let queue = state.queues.get(&connection);
                    if queue.is_some_and(|queue| queue.try_send(message).is_err()) {
                        state.queues.remove(&connection);
                    }
                }
                Step::Close(connection) => {
                    state.queues.remove(&connection);
                }
                Step::Tell(event) => {
                    let _ = self.events.send(event);
                }
                Step::Save => self.save(state.hub.stats()),
            }
        }
    }

    /// The count is worth keeping, but not worth stopping the relay for.
    fn save(&self, stats: &Stats) {
        if let (Some(path), Ok(text)) = (&self.stats, serde_json::to_string(stats)) {
            let _ = write_private(path, text.as_bytes());
        }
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
                let stream = timeout(REQUEST_LIMIT, tls.accept(stream)).await??;
                self.serve(stream, address).await
            }
            None => self.serve(stream, address).await,
        }
    }

    async fn serve<S>(self: Arc<Self>, mut stream: S, address: IpAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (request, rest) = timeout(REQUEST_LIMIT, http::read(&mut stream)).await??;
        let Some(key) = request.websocket_key() else {
            let count = || self.state().hub.report(clock::now_millis());
            let page = Page::find(&request.method, &request.path, count);
            return timeout(SEND_LIMIT, http::answer(&mut stream, &request, &page)).await?;
        };
        let Some((line, mut queue)) = self.open(request.client(address))? else {
            let page = Page::error((429, "Too Many Requests"));
            return timeout(SEND_LIMIT, http::answer(&mut stream, &request, &page)).await?;
        };
        stream.write_all(http::accept(key).as_bytes()).await?;
        let socket =
            WebSocketStream::from_partially_read(stream, rest, Side::Server, Some(config())).await;
        let (mut sink, mut source) = socket.split();
        let result = line.converse(&mut sink, &mut source, &mut queue).await;
        drop(line);
        let _ = timeout(Duration::from_secs(2), sink.close()).await;
        result
    }

    fn open(self: &Arc<Self>, address: IpAddr) -> Result<Option<(Line, mpsc::Receiver<ToNode>)>> {
        let mut state = self.state();
        let opened = state.hub.open(address, clock::now_millis())?;
        Ok(opened.map(|(connection, challenge)| {
            let (queue, receiver) = mpsc::channel(QUEUE);
            let _ = queue.try_send(challenge);
            state.queues.insert(connection, queue);
            (Line { shared: self.clone(), connection }, receiver)
        }))
    }
}

impl Line {
    /// Moves messages until either side hangs up.
    async fn converse(
        &self,
        sink: &mut (impl Sink<Message, Error = WsError> + Unpin),
        source: &mut (impl Stream<Item = Result<Message, WsError>> + Unpin),
        queue: &mut mpsc::Receiver<ToNode>,
    ) -> Result<()> {
        loop {
            tokio::select! {
                outgoing = queue.recv() => match outgoing {
                    Some(message) => {
                        let text = serde_json::to_string(&message)?;
                        timeout(SEND_LIMIT, sink.send(Message::text(text))).await??;
                    }
                    None => return Ok(()),
                },
                incoming = source.next() => match incoming.transpose()? {
                    Some(Message::Text(text)) => {
                        self.shared.ask(|hub, now| hub.receive(self.connection, &text, now));
                    }
                    // The library answers these by itself.
                    Some(Message::Ping(_) | Message::Pong(_)) => {}
                    _ => return Ok(()),
                }
            }
        }
    }
}

pub fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .read_buffer_size(16 << 10)
}
