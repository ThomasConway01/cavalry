// Written by Thomas Conway
//! A node's connection to a relay.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{interval, timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

use crate::crypto::{Keyring, NodeId, Purpose, random_hex};
use crate::fail::{Exit, fail};
use crate::home::write_private;
use crate::protocol::{
    self, Capability, DEFAULT_PORT, Hello, PING_EVERY, SILENCE_LIMIT, ToNode, ToRelay, Welcome,
};
use crate::relay::config;
use crate::safety::is_private;
use crate::text::{clean, prose};

const CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// Where everyone can meet who has no relay of their own.
const PUBLIC_RELAY: &str = "relay.cavalry.run";

/// Where a relay is. People type `cavalry.run`, `192.168.1.10` or a full URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    path: String,
}

impl FromStr for Address {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        let (scheme, rest) = match text.split_once("://") {
            Some(("ws" | "http", rest)) => (Some(false), rest),
            Some(("wss" | "https", rest)) => (Some(true), rest),
            Some((other, _)) => bail!("{other}:// is not a relay address, use wss:// or ws://"),
            None => (None, text),
        };
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, "/".into()),
        };
        let (mut host, port) = split_port(authority)?;
        if host == "cavalry.run" {
            host = PUBLIC_RELAY.into(); // the website is somewhere else
        }
        let valid = |c: char| c.is_ascii_alphanumeric() || ".-_:".contains(c);
        if host.is_empty()
            || !host.chars().all(valid)
            || !path.chars().all(|c| c.is_ascii_graphic())
        {
            bail!("{:?} is not a relay address", clean(text, 80));
        }
        // A name on the internet gets TLS. Everything else is a machine that
        // runs `cavalry relay` itself, on its own port.
        let tls = scheme.unwrap_or(match port {
            Some(port) => port == 443,
            None => is_public_name(&host),
        });
        let port = port.unwrap_or(match (scheme, tls) {
            (_, true) => 443,
            (Some(false), false) => 80,
            (_, false) => DEFAULT_PORT,
        });
        Ok(Address { tls, host, port, path })
    }
}

fn split_port(authority: &str) -> Result<(String, Option<u16>)> {
    let parse = |port: &str| port.parse().context("the relay address has a malformed port");
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').context("the relay address has an open bracket")?;
        let port = rest.strip_prefix(':').map(parse).transpose()?;
        return Ok((host.into(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.into(), Some(parse(port)?))),
        _ => Ok((authority.into(), None)),
    }
}

/// `cavalry.run` is public. Addresses, `localhost`, `web-01`, `nas.local` and
/// Tailscale names are machines on a private network.
fn is_public_name(host: &str) -> bool {
    let host = host.to_lowercase();
    let private = [".local", ".lan", ".internal", ".home.arpa", ".ts.net", ".localhost"];
    host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && !private.iter().any(|p| host.ends_with(p))
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "wss" } else { "ws" };
        let host =
            if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        write!(f, "{scheme}://{host}")?;
        if self.port != if self.tls { 443 } else { 80 } {
            write!(f, ":{}", self.port)?;
        }
        if self.path != "/" { f.write_str(&self.path) } else { Ok(()) }
    }
}

impl Address {
    pub fn new(tls: bool, host: String, port: u16) -> Self {
        Address { tls, host, port, path: "/".into() }
    }

    pub fn public() -> Self {
        Address::new(true, PUBLIC_RELAY.into(), 443)
    }

    /// True for a name on the internet, where strangers can meet.
    pub fn is_public(&self) -> bool {
        is_public_name(&self.host)
    }

    /// The least a person has to type for it.
    pub fn short(&self) -> String {
        let full = self.to_string();
        let host = &self.host;
        let host_and_port =
            full.split_once("://").map_or(full.as_str(), |(_, rest)| rest).to_owned();
        [host.clone(), host_and_port]
            .into_iter()
            .find(|text| text.parse::<Address>().is_ok_and(|address| address == *self))
            .unwrap_or(full)
    }

    /// True when someone between here and the relay could read the traffic.
    pub fn is_exposed(&self) -> bool {
        let private = self.host.parse::<IpAddr>().map_or(!is_public_name(&self.host), is_private);
        !self.tls && !private
    }
}

/// Remembers the key of every relay, like SSH does for hosts, so nobody can
/// quietly take its place.
#[derive(Clone, Debug)]
pub struct KnownRelays(pub PathBuf);

impl KnownRelays {
    fn check(&self, address: &Address, relay: NodeId) -> Result<()> {
        let mut known = Self::read(&self.0)?;
        let name = address.to_string();
        match known.get(&name) {
            Some(expected) if *expected == relay => Ok(()),
            Some(_) => {
                Err(fail(format!("The relay at {address} has a different key than last time"))
                    .fix("If you set it up again, remove its line and retry")
                    .fix(format!("The lines are in {}", self.0.display()))
                    .exit(Exit::Relay)
                    .into())
            }
            None => {
                known.insert(name, relay);
                write_private(&self.0, serde_json::to_string_pretty(&known)?.as_bytes())
            }
        }
    }

    fn read(path: &Path) -> Result<BTreeMap<String, NodeId>> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
        }
    }
}

/// What this node tells the relay about itself.
#[derive(Clone, Debug)]
pub struct Card {
    pub name: String,
    pub helper: Option<Capability>,
}

/// A node as a member of its swarm: who it is, and where the swarm meets.
#[derive(Clone)]
pub struct Member {
    pub address: Address,
    pub keys: Arc<Keyring>,
    pub name: String,
    pub known: Option<KnownRelays>,
    /// A person agreed that strangers in a public swarm may read redacted logs.
    pub may_share: bool,
    /// Whether the relay may learn that the swarm stopped an attack.
    pub may_count: bool,
}

impl Member {
    /// True in the public swarm of a relay on the internet.
    pub fn is_among_strangers(&self) -> bool {
        self.keys.secret().is_none() && self.address.is_public()
    }

    /// Connects to call for help, or to help when `helper` says with what.
    pub async fn connect(&self, helper: Option<Capability>) -> Result<Link, OpenError> {
        let card = Card { name: self.name.clone(), helper };
        Link::open(&self.address, &self.keys, &card, self.known.as_ref()).await
    }
}

/// Why a connection could not be made.
#[derive(Debug)]
pub enum OpenError {
    /// The relay said no. Trying again will not change that.
    Denied(anyhow::Error),
    /// The network or the relay is down. Worth another try.
    Unreachable(anyhow::Error),
}

impl From<OpenError> for anyhow::Error {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Denied(e) | OpenError::Unreachable(e) => e,
        }
    }
}

pub struct Link {
    pub welcome: Welcome,
    sender: mpsc::Sender<ToRelay>,
    receiver: mpsc::Receiver<ToNode>,
    pump: JoinHandle<()>,
}

impl Link {
    /// Connects, checks the relay, and proves who this node is.
    pub async fn open(
        address: &Address,
        keys: &Keyring,
        card: &Card,
        known: Option<&KnownRelays>,
    ) -> Result<Link, OpenError> {
        let unreachable = |error: anyhow::Error| {
            let detail = clean(&error.root_cause().to_string(), 160);
            let failure = fail(format!("Could not reach the relay at {address}, {detail}"));
            let failure = match *address == Address::public() {
                true => failure.fix("Check that this machine can reach the internet"),
                false => failure.fix("Check the address, and that the relay is running"),
            };
            let failure = failure.fix("Or start your own with `cavalry relay`");
            OpenError::Unreachable(failure.exit(Exit::Relay).into())
        };
        let connect = async {
            let stream = TcpStream::connect((address.host.as_str(), address.port)).await?;
            stream.set_nodelay(true)?;
            let stream: Box<dyn Stream> = match address.tls {
                true => {
                    let name = ServerName::try_from(address.host.clone())?;
                    Box::new(TlsConnector::from(tls_config()?).connect(name, stream).await?)
                }
                false => Box::new(stream),
            };
            let (socket, _) =
                client_async_with_config(address.to_string(), stream, Some(config())).await?;
            anyhow::Ok(socket)
        };
        let socket = timeout(CONNECT_LIMIT, connect)
            .await
            .map_err(|_| unreachable(anyhow!("it did not answer in time")))?
            .map_err(unreachable)?;
        timeout(CONNECT_LIMIT, Self::handshake(socket, address, keys, card, known))
            .await
            .map_err(|_| unreachable(anyhow!("it did not answer in time")))?
    }

    async fn handshake(
        mut socket: WebSocketStream<Box<dyn Stream>>,
        address: &Address,
        keys: &Keyring,
        card: &Card,
        known: Option<&KnownRelays>,
    ) -> Result<Link, OpenError> {
        let lost = |e: anyhow::Error| OpenError::Unreachable(e.context("the relay hung up"));
        let fatal = |what: String| OpenError::Denied(fail(what).exit(Exit::Relay).into());

        let ToNode::Challenge { protocol, relay, nonce } = read(&mut socket).await.map_err(lost)?
        else {
            return Err(fatal(format!("{address} is not a Cavalry relay")));
        };
        if protocol != protocol::VERSION {
            return Err(fatal(
                "The relay speaks another version, update Cavalry on both sides".into(),
            ));
        }
        // With TLS, the certificate already says that this is the right relay.
        if let Some(known) = known.filter(|_| !address.tls) {
            known.check(address, relay).map_err(OpenError::Denied)?;
        }
        let node_nonce = random_hex::<16>().map_err(OpenError::Denied)?;
        let hello = Hello {
            relay,
            relay_nonce: nonce,
            node_nonce: node_nonce.clone(),
            name: card.name.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            helper: card.helper.clone(),
        };
        let hello = keys.sign(Purpose::Hello, &hello).map_err(OpenError::Denied)?;
        let membership = keys.secret().map(|secret| secret.prove_membership(&hello));
        write(&mut socket, &ToRelay::Hello { hello, membership }).await.map_err(lost)?;

        let welcome = match read(&mut socket).await.map_err(lost)? {
            ToNode::Welcome { welcome } if welcome.signer == relay => welcome,
            ToNode::Denied { reason } => return Err(denied(&reason)),
            _ => return Err(fatal(format!("{address} did not prove that it is the relay"))),
        };
        let welcome: Welcome = welcome
            .read(Purpose::Welcome)
            .ok()
            .filter(|w: &Welcome| w.node_nonce == node_nonce)
            .ok_or_else(|| fatal(format!("{address} did not prove that it is the relay")))?;

        let (sender, outgoing) = mpsc::channel(64);
        let (incoming, receiver) = mpsc::channel(64);
        let pump = tokio::spawn(pump(socket, outgoing, incoming));
        Ok(Link { welcome, sender, receiver, pump })
    }

    /// Fails only when the connection is gone, which [`Link::next`] reports too.
    pub async fn send(&self, message: ToRelay) -> Result<()> {
        self.sender.send(message).await.map_err(|_| anyhow!("the connection to the relay is gone"))
    }

    /// Sends a last message and waits until it is on its way.
    pub async fn finish(self, message: ToRelay) {
        let _ = self.sender.send(message).await;
        drop((self.sender, self.receiver));
        let _ = timeout(Duration::from_secs(2), self.pump).await;
    }

    pub fn sender(&self) -> mpsc::Sender<ToRelay> {
        self.sender.clone()
    }

    /// The next message, or `None` once the connection is gone.
    pub async fn next(&mut self) -> Option<ToNode> {
        self.receiver.recv().await
    }
}

/// The relay's reason, as an error with a next step.
pub fn denied(reason: &str) -> OpenError {
    OpenError::Denied(
        fail(format!("The relay said no, {}", prose(reason, 200)))
            .fix("Run `cavalry invite` on a machine that is already in the swarm")
            .exit(Exit::Relay)
            .into(),
    )
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// Moves messages until either side goes away.
async fn pump(
    mut socket: WebSocketStream<Box<dyn Stream>>,
    mut outgoing: mpsc::Receiver<ToRelay>,
    incoming: mpsc::Sender<ToNode>,
) {
    let mut ping = interval(PING_EVERY);
    let mut last_heard = Instant::now();
    loop {
        tokio::select! {
            message = outgoing.recv() => {
                let Some(message) = message else { break };
                if write(&mut socket, &message).await.is_err() {
                    return;
                }
            }
            _ = ping.tick() => {
                let silent = last_heard.elapsed() > SILENCE_LIMIT;
                if silent || write(&mut socket, &ToRelay::Ping).await.is_err() {
                    return;
                }
            }
            frame = socket.next() => {
                last_heard = Instant::now();
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        // Skipping what it does not understand keeps an older
                        // node working with a newer relay.
                        if let Ok(message) = serde_json::from_str(&text)
                            && message != ToNode::Pong
                            && incoming.send(message).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
    let _ = timeout(Duration::from_secs(2), socket.close(None)).await;
}

async fn read(socket: &mut WebSocketStream<Box<dyn Stream>>) -> Result<ToNode> {
    while let Some(frame) = socket.next().await {
        if let Message::Text(text) = frame? {
            return serde_json::from_str(&text).context("unexpected message");
        }
    }
    bail!("the connection was closed")
}

async fn write(socket: &mut WebSocketStream<Box<dyn Stream>>, message: &ToRelay) -> Result<()> {
    let text = serde_json::to_string(message)?;
    if text.len() > protocol::MAX_MESSAGE {
        bail!("the message is too large");
    }
    Ok(timeout(PING_EVERY, socket.send(Message::text(text))).await??)
}

/// The cryptography behind TLS, for nodes and for a relay with a certificate.
///
/// It is deprecated for its lack of post-quantum key exchange. TLS only hides
/// names and timing here. Incidents are encrypted with a key that both sides
/// derive from the swarm secret, which no recorded handshake can give away.
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// Trusts nobody. For programs on this machine, which speak without TLS.
pub fn no_tls() -> Result<ClientConfig> {
    Ok(ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth())
}

/// Trusts the certificates the operating system trusts.
pub fn tls_config() -> Result<Arc<ClientConfig>> {
    let config = ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Secret;

    #[test]
    fn addresses_are_completed_sensibly() {
        for (typed, url) in [
            ("cavalry.run", "wss://relay.cavalry.run"),
            ("https://cavalry.run/", "wss://relay.cavalry.run"),
            ("relay.cavalry.run", "wss://relay.cavalry.run"),
            ("wss://relay.example.com/team", "wss://relay.example.com/team"),
            ("relay.example.com:7474", "ws://relay.example.com:7474"),
            ("relay.example.com:443", "wss://relay.example.com"),
            ("192.168.1.10", "ws://192.168.1.10:7474"),
            ("100.101.102.103", "ws://100.101.102.103:7474"),
            ("web-01", "ws://web-01:7474"),
            ("web-01.tail1234.ts.net", "ws://web-01.tail1234.ts.net:7474"),
            ("localhost:9000", "ws://localhost:9000"),
            ("ws://10.0.0.5", "ws://10.0.0.5"),
            ("[fd7a::1]:7474", "ws://[fd7a::1]:7474"),
        ] {
            let address: Address = typed.parse().unwrap();
            assert_eq!(address.to_string(), url, "{typed}");
            assert_eq!(url.parse::<Address>().unwrap(), address, "{typed}");
            assert_eq!(address.short().parse::<Address>().unwrap(), address, "{typed}");
        }
        for (long, short) in [
            ("ws://192.168.1.10:7474", "192.168.1.10"),
            ("ws://192.168.1.10:9000", "192.168.1.10:9000"),
            ("wss://relay.cavalry.run", "relay.cavalry.run"),
            ("wss://relay.example.com/team", "relay.example.com/team"),
            ("ws://[fd7a::1]:7474", "fd7a::1"),
            ("wss://192.168.1.10", "wss://192.168.1.10"),
        ] {
            assert_eq!(long.parse::<Address>().unwrap().short(), short);
        }
        for bad in ["", "ftp://x", "a b", "host:port", "x/\r\nHost: y", "ws://"] {
            assert!(bad.parse::<Address>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn strangers_are_recognised() {
        let member = |address: &str, secret: Option<Secret>| Member {
            address: address.parse().unwrap(),
            keys: Arc::new(Keyring::generate(secret).unwrap()),
            name: "web-01".into(),
            known: None,
            may_share: false,
            may_count: true,
        };
        assert_eq!("cavalry.run".parse::<Address>().unwrap(), Address::public());
        assert!(member("cavalry.run", None).is_among_strangers());
        assert!(member("relay.example.com", None).is_among_strangers());
        assert!(!member("192.168.1.10", None).is_among_strangers());
        assert!(!member("cavalry.run", Some(Secret::generate().unwrap())).is_among_strangers());
    }

    #[test]
    fn exposed_connections_are_recognised() {
        let exposed = |text: &str| text.parse::<Address>().unwrap().is_exposed();
        assert!(exposed("203.0.113.5"));
        assert!(exposed("relay.example.com:7474"));
        assert!(!exposed("cavalry.run"));
        assert!(!exposed("192.168.1.10"));
        assert!(!exposed("web-01.tail1234.ts.net"));
        assert!(!exposed("localhost"));
    }

    #[test]
    fn a_relay_cannot_be_swapped_silently() {
        let dir = tempfile::tempdir().unwrap();
        let known = KnownRelays(dir.path().join("known_relays.json"));
        let address: Address = "192.168.1.10".parse().unwrap();
        let (first, second) =
            (Keyring::generate(None).unwrap().id(), Keyring::generate(None).unwrap().id());
        assert!(known.check(&address, first).is_ok());
        assert!(known.check(&address, first).is_ok());
        assert!(known.check(&address, second).unwrap_err().to_string().contains("different key"));
        assert!(known.check(&"192.168.1.11".parse().unwrap(), second).is_ok());
    }
}
