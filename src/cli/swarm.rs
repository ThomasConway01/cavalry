// Written by Thomas Conway
//! Finds out where the swarm meets and with which secret.

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;

use super::App;
use crate::config::Swarm;
use crate::crypto::{Keyring, Secret};
use crate::fail::{Exit, fail};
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
    /// The name other people see [default: the name of this machine]
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
}

impl App {
    pub fn node_name(&self, given: Option<&str>) -> Result<String> {
        let name = given.map_or_else(|| self.config.node_name(), str::to_owned);
        check_name(&name).map_err(anyhow::Error::msg)?;
        Ok(name)
    }

    pub fn saved_swarm(&self) -> Result<Swarm> {
        Swarm::load(&self.home.swarm())
    }

    /// This node in its swarm, or `None` when it has never joined one.
    pub fn member(&self, args: &SwarmArgs) -> Result<Option<Member>> {
        let saved = self.saved_swarm()?;
        let relay = match &args.relay {
            Some(address) => Some(address.clone()),
            None => saved.relay.map(|text| text.parse()).transpose()?,
        };
        let secret = args.secret.clone().or(saved.secret);
        relay.map(|address| self.member_at(address, secret, args.name.as_deref())).transpose()
    }

    pub fn member_at(
        &self,
        address: Address,
        secret: Option<Secret>,
        name: Option<&str>,
    ) -> Result<Member> {
        Ok(Member {
            address,
            keys: Arc::new(Keyring::load_or_create(&self.home.identity(), secret)?),
            name: self.node_name(name)?,
            known: Some(KnownRelays(self.home.known_relays())),
        })
    }

    /// The swarm to join. Asks for a missing secret when a person is there.
    pub fn member_to_be(&self, args: &SwarmArgs) -> Result<Member> {
        if let Some(member) = self.member(args)?
            && member.keys.secret().is_some()
        {
            return Ok(member);
        }
        let saved = self.saved_swarm()?;
        let address = match (&args.relay, &saved.relay) {
            (Some(address), _) => address.clone(),
            (None, Some(text)) => text.parse()?,
            (None, None) => {
                return Err(fail("Join which swarm? Give the address of its relay")
                    .fix(
                        "On one machine, run `cavalry relay`. It prints the command for the others",
                    )
                    .fix("Or meet on a public relay, `cavalry join cavalry.run`")
                    .exit(Exit::Usage)
                    .into());
            }
        };
        // A relay on the internet serves many swarms, so a new one can start
        // there. Any other relay has its own secret, or a list of keys.
        let question = match address.tls {
            true => "Paste the swarm secret, or press Enter to start a new swarm:",
            false => "Paste the swarm secret:",
        };
        let secret = match self.ui.ask(question) {
            answer if !answer.is_empty() => Some(answer.parse()?),
            _ if address.tls && self.ui.is_interactive() => Some(Secret::generate()?),
            _ => None,
        };
        self.member_at(address, secret, args.name.as_deref())
    }

    /// Remembers a swarm once it is known to work.
    pub fn remember(&self, member: &Member) -> Result<()> {
        let swarm = Swarm {
            relay: Some(member.address.to_string()),
            secret: member.keys.secret().cloned(),
        };
        if self.saved_swarm().ok().as_ref() == Some(&swarm) {
            return Ok(());
        }
        swarm.save(&self.home.swarm())
    }

    /// Warns when a stranger could read or change what is sent.
    pub fn check_privacy(&self, member: &Member) {
        if member.keys.secret().is_none() {
            let text = "There is no swarm secret, so the relay can read what this machine sends";
            self.ui.mark(Mark::Caution, text);
        } else if member.address.is_exposed() {
            let text = "This connection has no TLS. Incidents stay encrypted with the swarm \
                        secret, but others can see the names of your machines";
            self.ui.mark(Mark::Caution, text);
        }
    }
}

/// The command that brings another machine into the swarm.
pub fn join_command(address: &str, secret: Option<&Secret>) -> String {
    let address = address.strip_prefix("wss://").unwrap_or(address);
    match secret {
        Some(secret) => format!("cavalry join {address} --secret {}", secret.reveal()),
        None => format!("cavalry join {address}"),
    }
}

pub fn invite(app: &App) -> Result<()> {
    let ui = &app.ui;
    let swarm = app.saved_swarm()?;
    let (Some(relay), secret) = (swarm.relay, swarm.secret) else {
        return Err(fail("This machine is not in a swarm yet")
            .fix("Start one with `cavalry relay`")
            .fix("Or join one with `cavalry join <address>`")
            .into());
    };
    let address: Address = relay.parse()?;
    // Other machines cannot use the name this machine has for itself.
    let is_here = ["localhost", "127.0.0.1", "::1"].contains(&address.host.as_str());
    let relay = match crate::safety::outbound_address() {
        Some(ip) if is_here => Address::new(address.tls, ip.to_string(), address.port).to_string(),
        _ => relay,
    };
    let command = join_command(&relay, secret.as_ref());
    ui.title("Cavalry invite", "for the other machines you trust");
    ui.line(&crate::ui::command(&command));
    ui.blank();
    ui.text("Whoever has the secret can read incidents of this swarm and vote on rules.");
    ui.blank();
    ui.json(&json!({ "command": command, "relay": relay, "secret": secret }));
    Ok(())
}
