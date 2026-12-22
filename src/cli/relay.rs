// Written by Thomas Conway
//! `cavalry relay`

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;

use super::App;
use super::swarm::join_command;
use super::update::Updates;
use crate::background;
use crate::crypto::{Keyring, NodeId, Secret};
use crate::fail::{Exit, fail};
use crate::link::Address;
use crate::protocol::DEFAULT_PORT;
use crate::relay::{Admission, Event, Relay, Settings};
use crate::safety::outbound_address;
use crate::text::count;
use crate::ui::{Mark, command};

#[derive(clap::Args)]
#[command(after_help = "Examples:
  cavalry relay                           for your own machines, at home or on Tailscale
  cavalry relay --open                    for everyone, like relay.cavalry.run
  cavalry relay --background              keep running after you log out

The relay hands out work and nothing else. It cannot read what machines with a
secret tell each other.")]
pub struct Args {
    /// Where to listen [default: 0.0.0.0:7474, or the port in $PORT]
    #[arg(long, value_name = "ADDRESS")]
    listen: Option<SocketAddr>,
    /// Use this secret instead of the saved or a new one
    #[arg(long, env = "CAVALRY_SECRET", value_name = "SECRET", hide_env_values = true)]
    secret: Option<Secret>,
    /// Let everyone in. Swarms with a secret stay apart from each other and the rest
    #[arg(long, conflicts_with_all = ["secret", "authorized_keys"])]
    open: bool,
    /// Admit only nodes whose key is in this file, one per line
    #[arg(long, value_name = "FILE")]
    authorized_keys: Option<PathBuf>,
    /// A certificate chain in PEM format, to serve TLS without a proxy
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// The private key for the certificate
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Keep running in the background
    #[arg(long)]
    background: bool,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    let listen = match args.listen {
        Some(address) => address,
        None => SocketAddr::from((Ipv4Addr::UNSPECIFIED, port_from_environment()?)),
    };
    let secret = match (&args.secret, args.open, &args.authorized_keys) {
        (Some(secret), ..) => Some(secret.clone()),
        (None, false, None) => Some(app.saved_swarm()?.secret.map_or_else(Secret::generate, Ok)?),
        _ => None,
    };
    let admission = match (&args.authorized_keys, &secret) {
        (Some(file), _) => Admission::Keys(read_keys(file)?),
        (None, Some(secret)) => Admission::Swarm(secret.swarm()),
        (None, None) => Admission::Open,
    };
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tls_config(cert, key)?),
        _ => None,
    };

    let public = Address::new(tls.is_some(), reachable_host(listen.ip()), listen.port());
    if args.background && !background::is_detached() {
        remember(app, listen, tls.is_some(), secret.as_ref())?;
        let record = background::launch(&app.home, "relay", secret.as_ref())?;
        super::background::announce(app, &record)?;
        show_invitation(app, &public, &admission, secret.as_ref());
        return Ok(());
    }

    let who = match &admission {
        Admission::Swarm(_) => "machines that know the swarm secret".to_owned(),
        Admission::Keys(keys) => count(keys.len(), "listed key", "listed keys"),
        Admission::Open => "everyone, and swarms with a secret stay private".to_owned(),
    };
    let (events, mut inbox) = unbounded_channel();
    let keys = Keyring::load_or_create(&app.home.relay_identity(), None)?;
    let settings = Settings {
        listen,
        admission: admission.clone(),
        keys,
        tls: tls.clone(),
        stats: Some(app.home.relay_stats()),
    };
    let relay = Relay::bind(settings, events).await.map_err(|error| {
        fail(format!("{error:#}"))
            .fix(format!(
                "Another program may use port {}, choose one with `--listen 0.0.0.0:7475`",
                listen.port()
            ))
            .exit(Exit::Relay)
    })?;
    let listen = relay.address()?;
    let public = Address::new(tls.is_some(), reachable_host(listen.ip()), listen.port());
    remember(app, listen, tls.is_some(), secret.as_ref())?;

    ui.title("Cavalry relay", "the meeting point of a swarm");
    ui.row("Listening", listen);
    ui.row("Admits", who);
    if !background::is_detached() {
        show_invitation(app, &public, &admission, secret.as_ref());
    }
    let _running = background::ready(&app.home, &format!("listens on {listen}"))?;
    let mut details = json!({ "address": listen, "relay_id": relay.id() });
    if !background::is_detached() {
        details["join"] = join_command(&public, secret.as_ref()).into();
    }
    ui.event("listening", details, Mark::Done, &super::until_stopped("Ready", "stop"));

    let is_quiet = relay.quiet();
    let mut updates = Updates::new(app);
    let mut serving = std::pin::pin!(relay.run());
    loop {
        tokio::select! {
            () = &mut serving => return Ok(()),
            Some(event) = inbox.recv() => show(app, event),
            () = updates.wait() => updates.restart(is_quiet(), secret.as_ref()).await,
            () = super::shutdown() => {
                ui.blank();
                return Ok(());
            }
        }
    }
}

/// Hosting platforms say in `PORT` where they expect a server.
fn port_from_environment() -> Result<u16> {
    match std::env::var("PORT") {
        Ok(port) => port.parse().with_context(|| format!("PORT is {port:?}, which is not a port")),
        Err(_) => Ok(DEFAULT_PORT),
    }
}

/// The host that other machines should use.
fn reachable_host(listen: IpAddr) -> String {
    let own = if listen.is_unspecified() { outbound_address() } else { None };
    own.unwrap_or(listen).to_string()
}

/// Lets `cavalry sos` on this machine find the relay without any arguments. A
/// relay somewhere else that was saved by `join` stays.
fn remember(app: &App, listen: SocketAddr, tls: bool, secret: Option<&Secret>) -> Result<()> {
    let mut swarm = app.saved_swarm()?;
    let is_here = |text: &String| text.contains("://127.0.0.1") || text.contains("://localhost");
    if secret.is_none() || tls || !swarm.relay.as_ref().is_none_or(is_here) {
        return Ok(());
    }
    let host = if listen.ip().is_unspecified() { Ipv4Addr::LOCALHOST.into() } else { listen.ip() };
    swarm.relay = Some(Address::new(false, host.to_string(), listen.port()).to_string());
    swarm.secret = secret.cloned();
    swarm.save(&app.home.swarm())
}

fn show_invitation(app: &App, public: &Address, admission: &Admission, secret: Option<&Secret>) {
    let ui = &app.ui;
    ui.blank();
    match admission {
        Admission::Swarm(_) => ui.text("On your other machines, run"),
        Admission::Keys(_) => ui.text("On the machines with a listed key, run"),
        Admission::Open => ui.text("Anyone who can reach it can start a swarm with"),
    }
    ui.blank();
    ui.line(&format!("  {}", command(join_command(public, secret))));
    ui.blank();
}

fn show(app: &App, event: Event) {
    let ui = &app.ui;
    match event {
        Event::Joined { name, helper, helpers } => {
            let details = json!({ "name": name, "helper": helper, "helpers": helpers });
            let gpu = match helper.tier_gb {
                0 => String::new(),
                gb => format!(" on {gb} GB"),
            };
            let size = count(helpers, "helper", "helpers");
            let text = format!("{name} joined with {}{gpu}, {size} now", helper.engine);
            ui.event("joined", details, Mark::Done, &text);
        }
        Event::Left { name, helpers } => {
            let details = json!({ "name": name, "helpers": helpers });
            let text = format!("{name} left, {} now", count(helpers, "helper", "helpers"));
            ui.event("left", details, Mark::Waiting, &text);
        }
        Event::Sos { name, helpers } => {
            let details = json!({ "name": name, "helpers": helpers });
            let text = match helpers {
                0 => format!("{name} is under attack, and nobody is here to help"),
                n => format!(
                    "{name} is under attack, {} on it",
                    count(n, "helper is", "helpers are")
                ),
            };
            ui.event("sos", details, Mark::Attack, &text);
        }
        Event::Defended { name, total } => {
            let details = json!({ "name": name, "defended": total });
            let text = format!("{name} has rules that stop the attack, number {total} so far");
            ui.event("defended", details, Mark::Done, &text);
        }
        Event::Refused { address, reason } => {
            let details = json!({ "address": address, "reason": reason });
            ui.event("refused", details, Mark::Bad, &format!("Turned away {address}, {reason}"));
        }
    }
}

/// One key per line. Anything after the key is a comment, such as its owner.
fn read_keys(path: &Path) -> Result<HashSet<NodeId>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let lines =
        text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'));
    let key = |line: &str| line.split_whitespace().next().unwrap_or_default().parse();
    let keys: HashSet<NodeId> = lines
        .map(|line| {
            key(line).with_context(|| format!("{} has a bad line: {line:?}", path.display()))
        })
        .collect::<Result<_>>()?;
    if keys.is_empty() {
        return Err(fail(format!("{} has no keys in it", path.display()))
            .fix("`cavalry doctor` on another machine shows its key")
            .into());
    }
    Ok(keys)
}

fn tls_config(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let chain: Vec<CertificateDer> = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect)
        .with_context(|| format!("could not read the certificate {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("could not read the key {}", key.display()))?;
    let config = rustls::ServerConfig::builder_with_provider(crate::link::tls_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("the certificate and the key do not belong together")?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_have_comments_and_owners() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys");
        let id = Keyring::generate(None).unwrap().id();
        std::fs::write(&path, format!("# team\n\n{id}  gaming-pc\n")).unwrap();
        assert_eq!(read_keys(&path).unwrap(), HashSet::from([id]));

        std::fs::write(&path, "# nobody\n").unwrap();
        assert!(read_keys(&path).unwrap_err().to_string().contains("no keys"));
        std::fs::write(&path, "abc gaming-pc\n").unwrap();
        assert!(read_keys(&path).unwrap_err().to_string().contains("abc gaming-pc"));
    }
}
