// Written by Thomas Conway
//! Finds out where the swarm meets and with which secret.

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;

use super::App;
use crate::config::Swarm;
use crate::crypto::{Keyring, Secret};
use crate::fail::fail;
use crate::link::{Address, KnownRelays, Member};
use crate::protocol::check_name;
use crate::ui::Mark;

#[derive(clap::Args)]
pub struct SwarmArgs {
    /// Where the swarm meets [default: the relay of the last join]
    #[arg(long, env = "CAVALRY_RELAY", value_name = "ADDRESS")]
    pub relay: Option<Address>,
    /// The secret of the swarm [default: the one of the last join]
    #[arg(long, env = "CAVALRY_SECRET", value_name = "SECRET", hide_env_values = true)]
    pub secret: Option<Secret>,
    /// The name other people see [default: the name of this machine, or a neutral one in public]
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Use the public swarm. Strangers can read your redacted logs
    #[arg(long)]
    pub public: bool,
}

impl App {
    /// The name that was given or configured, or else the one of this machine.
    pub fn node_name(&self, given: Option<&str>) -> String {
        given.map_or_else(|| self.config.node_name(), str::to_owned)
    }

    pub fn saved_swarm(&self) -> Result<Swarm> {
        Swarm::load(&self.home.swarm())
    }

    /// This node in its swarm, or `None` when it has never joined one.
    pub fn member(&self, args: &SwarmArgs) -> Result<Option<Member>> {
        let saved = self.saved_swarm()?;
        let address = match (&args.relay, &saved.relay) {
            (Some(address), _) => address.clone(),
            // The public swarm meets somewhere else than a private one.
            (None, Some(text)) if saved.secret.is_none() || !args.public => text.parse()?,
            (None, _) if args.public => Address::public(),
            (None, _) => return Ok(None),
        };
        let is_saved = saved.relay == Some(address.to_string());
        let secret = args.secret.clone().or(saved.secret).filter(|_| !args.public);
        let mut member = self.member_at(address, secret, args.name.as_deref())?;
        member.may_share = args.public || (is_saved && saved.shares_logs);
        Ok(Some(member))
    }

    pub fn member_at(
        &self,
        address: Address,
        secret: Option<Secret>,
        name: Option<&str>,
    ) -> Result<Member> {
        let keys = Keyring::load_or_create(&self.home.identity(), secret)?;
        let mut member = Member {
            address,
            name: self.node_name(name),
            known: Some(KnownRelays(self.home.known_relays())),
            keys: Arc::new(keys),
            may_share: false,
            may_count: self.config.count_defended,
        };
        // The name of a machine can say whose it is, which is nobody's business.
        if member.is_among_strangers() && name.is_none() && self.config.name.is_none() {
            member.name = format!("node-{}", &member.keys.id().short()[..4]);
        }
        check_name(&member.name).map_err(anyhow::Error::msg)?;
        Ok(member)
    }

    /// The swarm to join: a private one with a secret, or else the public one.
    pub fn member_to_be(&self, args: &SwarmArgs, is_new: bool) -> Result<Member> {
        let member = match self.member(args)? {
            Some(member) => member,
            None => self.member_at(Address::public(), None, args.name.as_deref())?,
        };
        let has_secret = member.keys.secret().is_some();
        let secret = match (is_new, &args.relay) {
            (true, _) => Some(Secret::generate()?),
            // Someone's own relay has a secret, unless it has a list of keys.
            (false, Some(relay)) if !has_secret && !args.public && !relay.is_public() => {
                match self.ui.ask("Paste the swarm secret:") {
                    answer if answer.is_empty() => return Ok(member),
                    answer => Some(answer.parse()?),
                }
            }
            _ => return Ok(member),
        };
        self.member_at(member.address, secret, args.name.as_deref())
    }

    /// Nothing goes to strangers without a clear yes. Returns the swarm to call,
    /// or `None` when this machine has to work alone.
    pub fn ask_before_sharing(
        &self,
        member: Option<Member>,
        args: &SwarmArgs,
        question: &str,
    ) -> Result<Option<Member>> {
        let ui = &self.ui;
        let mut member = match member {
            Some(member) if member.may_share || !member.is_among_strangers() => {
                return Ok(Some(member));
            }
            Some(member) => member,
            None if ui.is_interactive() => {
                self.member_at(Address::public(), None, args.name.as_deref())?
            }
            None => return Ok(None),
        };
        member.may_share = ui.confirm(question);
        if ui.is_interactive() {
            ui.blank();
        } else {
            let text = "Strangers can read what goes to the public swarm, so nothing is sent \
                        without `--public`";
            ui.mark(Mark::Open, text);
        }
        Ok(Some(member).filter(|member| member.may_share))
    }

    /// Remembers a swarm once it is known to work. One without a secret never
    /// takes the place of a private one, because that secret would be lost.
    pub fn remember(&self, member: &Member) -> Result<()> {
        let saved = self.saved_swarm().unwrap_or_default();
        let swarm = Swarm {
            relay: Some(member.address.to_string()),
            secret: member.keys.secret().cloned(),
            shares_logs: member.may_share && member.is_among_strangers(),
        };
        if saved == swarm || (saved.secret.is_some() && swarm.secret.is_none()) {
            return Ok(());
        }
        swarm.save(&self.home.swarm())
    }

    /// Warns when a stranger could read or change what is sent.
    pub fn check_privacy(&self, member: &Member) {
        let text = if member.is_among_strangers() {
            "This is the public swarm. Anyone can join it and read the redacted logs sent to it"
        } else if member.keys.secret().is_none() {
            "There is no swarm secret, so the relay can read what this machine sends"
        } else if member.address.is_exposed() {
            "This connection has no TLS. Incidents stay encrypted with the swarm secret, but \
             others can see the names of your machines"
        } else {
            return;
        };
        self.ui.mark(Mark::Caution, text);
    }
}

/// The command that brings another machine into the swarm.
pub fn join_command(address: &Address, secret: Option<&Secret>) -> String {
    let mut command = "cavalry join".to_owned();
    if *address != Address::public() {
        command += &format!(" {}", address.short());
    }
    if let Some(secret) = secret {
        command += &format!(" --secret {}", secret.reveal());
    }
    command
}

pub fn invite(app: &App) -> Result<()> {
    let ui = &app.ui;
    let swarm = app.saved_swarm()?;
    let (Some(relay), secret) = (swarm.relay, swarm.secret) else {
        return Err(fail("This machine is not in a swarm yet")
            .fix("Start your own with `cavalry join --private`, or with `cavalry relay` at home")
            .fix("Or join the public one with `cavalry join`")
            .into());
    };
    let address: Address = relay.parse()?;
    // Other machines cannot use the name this machine has for itself.
    let is_here = ["localhost", "127.0.0.1", "::1"].contains(&address.host.as_str());
    let address = match crate::safety::outbound_address() {
        Some(ip) if is_here => Address::new(address.tls, ip.to_string(), address.port),
        _ => address,
    };
    let command = join_command(&address, secret.as_ref());
    let (about, note) = match &secret {
        Some(_) => (
            "for the other machines you trust",
            "Whoever has the secret can read incidents of this swarm and vote on rules.",
        ),
        None => (
            "for anyone who wants to help",
            "There is no secret. `cavalry join --private` starts a swarm for your own machines.",
        ),
    };
    ui.title("Cavalry invite", about);
    ui.line(&crate::ui::command(&command));
    ui.blank();
    ui.text(note);
    ui.blank();
    ui.json(&json!({ "command": command, "relay": address.to_string(), "secret": secret }));
    Ok(())
}
