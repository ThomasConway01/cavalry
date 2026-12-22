// Written by Thomas Conway
//! Gets a model ready: picks it for the hardware, shows what it needs, and
//! downloads it.

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use clap::ValueEnum;
use serde_json::json;

use super::App;
use crate::clock;
use crate::engine::{Engine, Llm};
use crate::fail::{Exit, fail};
use crate::hardware::{Budget, Hardware};
use crate::models::{Choice, Mode, Model, Registry};
use crate::ollama::{Ollama, Progress};
use crate::proposal::check_model_name;
use crate::ui::{Mark, bar};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    /// A local model through Ollama
    Ollama,
    /// The built-in rules, without a model
    Rules,
}

#[derive(clap::Args)]
pub struct EngineArgs {
    /// What does the thinking
    #[arg(long, value_enum)]
    pub engine: Option<Kind>,
    /// Which models to choose from [default: abliterated]
    #[arg(long, value_enum)]
    pub mode: Option<Mode>,
    /// Use this model instead of the one that suits the hardware
    #[arg(long, value_name = "NAME")]
    pub model: Option<String>,
}

pub struct Prepared {
    pub engine: Engine,
    /// The size class of the GPU, zero without one.
    pub tier_gb: u64,
}

impl Prepared {
    pub fn rules() -> Self {
        Prepared { engine: Engine::Rules, tier_gb: 0 }
    }
}

pub fn gb(mib: u64) -> String {
    format!("{:.1} GB", mib as f64 / 1024.0)
}

/// Picks the model without touching Ollama. `None` means that the size of the
/// model is unknown, because it is neither in the registry nor installed.
pub async fn choose(
    app: &App,
    args: &EngineArgs,
    budget: Budget,
    ollama: &Ollama,
) -> Result<(String, Option<Choice>)> {
    let registry = Registry::load(&app.home.models())?;
    let mode = args.mode.unwrap_or(app.config.mode);
    let Some(name) = args.model.as_ref().or(app.config.model.as_ref()) else {
        let choice = registry.pick(mode, budget);
        return Ok((choice.model.name.clone(), Some(choice)));
    };
    check_model_name(name).map_err(|why| fail(why).exit(Exit::Usage))?;
    if let Some(model) = registry.find(name) {
        return Ok((name.clone(), Some(Choice::new(model.clone(), budget))));
    }
    let installed = ollama.find(name).await.ok().flatten();
    Ok((name.clone(), installed.map(|m| Choice::new(Model::unknown(name, m.size), budget))))
}

/// Everything up to a model that is ready to work.
pub async fn prepare(app: &App, args: &EngineArgs) -> Result<Prepared> {
    let ui = &app.ui;
    if args.engine == Some(Kind::Rules) {
        ui.row("Engine", "built-in rules, without a model");
        return Ok(Prepared::rules());
    }
    let ollama = Ollama::from_env()?;
    let hardware = Hardware::detect().await;
    let budget = hardware.budget();
    let on_gpu = !hardware.gpus.is_empty();
    ui.row("GPU", hardware.accelerator());

    let (name, choice) = choose(app, args, budget, &ollama).await?;
    ui.row("Model", &name);
    let mut choice = choice.inspect(|choice| show_memory(app, choice, budget));
    let runs = ollama.version().await.is_ok();
    let _in_use = ollama.wake().await?;
    if !runs {
        ui.row("Ollama", "starts when there is work, and stops after it");
    }

    if ollama.find(&name).await?.is_none() {
        if let Some(choice) = &choice {
            ui.row("Download", format!("{:.1} GB, once", choice.model.size_gb));
            confirm_size(app, choice, budget)?;
        }
        let pulled = pull(app, &ollama, &name, |bytes| {
            if choice.is_none() {
                let learned = Choice::new(Model::unknown(&name, bytes), budget);
                show_memory(app, &learned, budget);
                confirm_size(app, &learned, budget)?;
                choice = Some(learned);
            }
            Ok(())
        });
        pulled.await?;
    }
    let choice = match choice {
        Some(choice) => choice,
        None => {
            let model = ollama.find(&name).await?;
            let bytes = model.ok_or_else(|| anyhow!("{name} is missing after its download"))?.size;
            Choice::new(Model::unknown(&name, bytes), budget)
        }
    };
    let engine = Engine::Llm(Llm::new(ollama, &choice, on_gpu).await?);
    Ok(Prepared { engine, tier_gb: if on_gpu { budget.tier_gb } else { 0 } })
}

fn show_memory(app: &App, choice: &Choice, budget: Budget) {
    app.ui.row(
        "Memory",
        format!(
            "about {} with room for {} tokens, this machine has {} for it",
            gb(choice.memory_mib),
            crate::text::thousands(choice.context.into()),
            gb(budget.usable_mib)
        ),
    );
}

/// A model that is too large still runs, only slowly. That is a person's call.
fn confirm_size(app: &App, choice: &Choice, budget: Budget) -> Result<()> {
    if choice.fits {
        return Ok(());
    }
    let more = gb(choice.memory_mib.saturating_sub(budget.usable_mib));
    let warning = format!("The model needs {more} more than there is, so it will run slowly");
    app.ui.mark(Mark::Caution, &warning);
    if app.ui.is_interactive() && !app.ui.confirm("Download it anyway?") {
        bail!("nothing was downloaded");
    }
    Ok(())
}

async fn pull(
    app: &App,
    ollama: &Ollama,
    name: &str,
    mut on_size: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    let mut live = app.ui.live();
    let mut start: Option<(Instant, u64)> = None;
    let mut announced = 0;
    let result = ollama.pull(name, |progress| {
        if start.is_none() {
            on_size(progress.total)?;
        }
        // A download that continues starts with what is already there.
        let (began, before) = *start.get_or_insert((Instant::now(), progress.done));
        let percent = progress.done * 100 / progress.total.max(1);
        if live.is_live() {
            live.draw(&[progress_line(progress, began.elapsed(), before)]);
        } else if percent >= announced {
            announced = percent - percent % 10 + 10;
            let details = json!({ "model": name, "percent": percent });
            app.ui.event("download", details, Mark::Waiting, &format!("Downloaded {percent}%"));
        }
        Ok(())
    });
    let result = result.await;
    live.clear();
    result
}

fn progress_line(progress: Progress, elapsed: Duration, before: u64) -> String {
    let gigabytes = |bytes: u64| bytes as f64 / 1e9;
    let speed = progress.done.saturating_sub(before) as f64 / elapsed.as_secs_f64().max(0.1);
    let left = progress.total.saturating_sub(progress.done) as f64 / speed.max(1.0);
    let left = match elapsed > Duration::from_secs(3) && left < 86_400.0 {
        true => format!("  {} left", clock::human(Duration::from_secs(left as u64 + 1))),
        false => String::new(),
    };
    format!(
        "Downloading {}  {:.1} of {:.1} GB  {:.0} MB/s{left}",
        bar(progress.done as f64 / progress.total.max(1) as f64, 28),
        gigabytes(progress.done),
        gigabytes(progress.total),
        speed / 1e6,
    )
}
