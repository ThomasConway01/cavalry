// Written by Thomas Conway
//! `cavalry doctor`

use std::path::PathBuf;

use anyhow::Result;
use serde::Serialize;

use super::App;
use super::engine::{EngineArgs, choose, gb};
use super::swarm::SwarmArgs;
use crate::apply::Machine;
use crate::crypto::Keyring;
use crate::fail::Failure;
use crate::hardware::{Budget, Hardware};
use crate::logs::discover;
use crate::models::Choice;
use crate::ollama::Ollama;
use crate::text::{clean, count, list};
use crate::ui::{Mark, capitalized};

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    engine: EngineArgs,
    #[command(flatten)]
    swarm: SwarmArgs,
}

#[derive(Serialize)]
struct Checkup {
    hardware: Hardware,
    budget: Budget,
    model: String,
    choice: Option<Choice>,
    ollama: OllamaState,
    node: Node,
    logs: Vec<PathBuf>,
    /// Where rules can be applied on this machine.
    applies_to: Vec<String>,
}

#[derive(Serialize)]
struct OllamaState {
    url: String,
    version: Option<String>,
    has_model: bool,
}

#[derive(Serialize)]
struct Node {
    name: String,
    key: String,
    relay: Option<String>,
    has_secret: bool,
    /// Helpers in the swarm, or `null` when the relay cannot be reached.
    helpers: Option<usize>,
}

pub async fn run(app: &App, args: Args) -> Result<()> {
    let ui = &app.ui;
    let ollama = Ollama::from_env()?;
    let member = app.member(&args.swarm)?;
    let swarm = async {
        match &member {
            Some(member) => Some(member.connect(None).await.map_err(anyhow::Error::from)),
            None => None,
        }
    };
    let (hardware, version, machine, link) = tokio::join!(
        Hardware::detect(),
        ollama.version(),
        Machine::detect(app.config.nginx_conf.as_deref()),
        swarm
    );
    let budget = hardware.budget();
    let (model, choice) = choose(app, &args.engine, budget, &ollama).await?;
    let has_model = version.is_ok() && ollama.find(&model).await?.is_some();

    ui.title("Cavalry doctor", "what this machine can do");
    ui.row(
        "System",
        format!(
            "{} {}, {}, {} cores, {} GB RAM",
            hardware.os,
            hardware.arch,
            hardware.cpu,
            hardware.cores,
            hardware.ram_gb()
        ),
    );
    ui.row("GPU", hardware.accelerator());
    ui.row("Model", &model);
    match &choice {
        Some(choice) => ui.row(
            "Memory",
            format!(
                "about {} with room for {} tokens, this machine has {} for it",
                gb(choice.memory_mib),
                crate::text::thousands(choice.context.into()),
                gb(budget.usable_mib)
            ),
        ),
        None => ui.row("Memory", "unknown until it is downloaded"),
    }
    let download = choice.as_ref().map(|c| format!("{:.1} GB", c.model.size_gb));
    let mut todo = Vec::new();
    match &version {
        Ok(version) => {
            let state = match (has_model, download) {
                (true, _) => "the model is ready".to_owned(),
                (false, Some(size)) => format!("`cavalry join` downloads the model, {size}"),
                (false, None) => "`cavalry join` downloads the model".to_owned(),
            };
            ui.row("Ollama", format!("{version} at {}, {state}", ollama.url()));
        }
        Err(_) if ollama.is_on_demand() => {
            ui.row(
                "Ollama",
                "not running. Cavalry starts it when there is work, and stops it after",
            );
        }
        Err(error) => {
            ui.row("Ollama", format!("not running at {}", ollama.url()));
            if let Some(failure) = error.downcast_ref::<Failure>() {
                todo.extend(failure.fixes.iter().take(2).cloned());
            }
        }
    }

    ui.blank();
    let keys = Keyring::load_or_create(&app.home.identity(), None)?;
    let name = match &member {
        Some(member) => member.name.clone(),
        None => app.node_name(args.swarm.name.as_deref()),
    };
    ui.row("Name", &name);
    ui.row("Key", keys.id());
    let helpers = match (&member, &link) {
        (Some(member), Some(Ok(link))) => {
            let helpers = count(link.welcome.helpers, "helper is there", "helpers are there");
            ui.row("Swarm", format!("{}, {helpers}", member.address));
            app.check_privacy(member);
            Some(link.welcome.helpers)
        }
        (Some(member), Some(Err(error))) => {
            ui.row("Swarm", format!("{}, not reachable", member.address));
            todo.push(clean(&error.to_string(), 200));
            None
        }
        _ => {
            ui.row("Swarm", "none yet. `cavalry join` joins the public one");
            None
        }
    };

    ui.blank();
    let logs = discover::logs();
    let hidden = discover::unreadable_logs();
    for found in &logs {
        ui.row("Log", found.path.display());
    }
    for found in &hidden {
        ui.row("Log", format!("{}, needs more rights to read", found.path.display()));
    }
    if logs.is_empty() && hidden.is_empty() {
        ui.row("Log", "none in the usual places, name one with `--log`");
    }
    let applies_to: Vec<String> = machine
        .nginx
        .iter()
        .map(|nginx| format!("nginx, in {}", nginx.file.display()))
        .chain(machine.firewall.map(|firewall| firewall.to_string()))
        .collect();
    let nothing = "nothing here, rules are only shown to copy".to_owned();
    ui.row("Rules for", if applies_to.is_empty() { nothing } else { list(&applies_to) });
    if let Some(problem) = machine.nginx_problem {
        todo.push(format!("Rules for nginx can only be copied. {}", capitalized(&problem)));
    }

    ui.blank();
    match todo.is_empty() {
        true => ui.mark(Mark::Done, "Ready. Help others with `cavalry join`"),
        false => todo.iter().for_each(|step| ui.mark(Mark::Caution, step)),
    }
    ui.blank();
    ui.json(&Checkup {
        budget,
        model,
        choice,
        ollama: OllamaState { url: ollama.url().into(), version: version.ok(), has_model },
        node: Node {
            name,
            key: keys.id().to_string(),
            relay: member.as_ref().map(|m| m.address.to_string()),
            has_secret: member.as_ref().is_some_and(|m| m.keys.secret().is_some()),
            helpers,
        },
        logs: logs.into_iter().map(|found| found.path).collect(),
        applies_to,
        hardware,
    });
    Ok(())
}
