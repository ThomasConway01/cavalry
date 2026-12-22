// Written by Thomas Conway
//! Picks the model for a machine from the registry in `models.json`.

use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::hardware::Budget;
use crate::proposal::check_model_name;

/// The registry that ships with the program. A copy at `~/.cavalry/models.json`
/// replaces it.
const BUILT_IN: &str = include_str!("../models.json");
const SCHEMA: &str = "cavalry/models/v1";

/// Enough for the instructions, about 120 log lines and the answer.
pub const FULL_CONTEXT: u32 = 16_384;
/// Below this an incident no longer fits in one prompt.
pub const SMALLEST_CONTEXT: u32 = 8_192;
const CONTEXTS: [u32; 3] = [FULL_CONTEXT, 12_288, SMALLEST_CONTEXT];

/// Buffers that the runtime needs besides weights and context.
const OVERHEAD_MIB: u64 = 600;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Models without refusals, which do not balk at reading attack traffic.
    #[default]
    Abliterated,
    /// The stock models as their makers released them.
    Defensive,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    schema: String,
    tiers: Vec<Tier>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tier {
    /// The smallest GPU this tier is for. It ends where the next one starts.
    min_gb: u64,
    /// Both lists are ordered by preference.
    abliterated: Vec<Model>,
    defensive: Vec<Model>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// The name `ollama pull` understands.
    pub name: String,
    /// Download size in decimal gigabytes, which is also the size of the weights.
    pub size_gb: f64,
    /// Memory for each 1024 tokens of context.
    pub kv_mib_per_1k: u64,
    /// Context memory that does not depend on the length.
    #[serde(default)]
    pub fixed_mib: u64,
}

impl Model {
    /// A model that is not in the registry. The context cost is a cautious
    /// guess that covers common architectures up to 14B.
    pub fn unknown(name: &str, bytes: u64) -> Self {
        Model { name: name.into(), size_gb: bytes as f64 / 1e9, kv_mib_per_1k: 160, fixed_mib: 0 }
    }

    pub fn memory_mib(&self, context: u32) -> u64 {
        let weights = (self.size_gb * 1e9 / f64::from(1 << 20)) as u64;
        weights + self.fixed_mib + self.kv_mib_per_1k * u64::from(context) / 1024 + OVERHEAD_MIB
    }
}

/// A model together with the context size it will run with.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Choice {
    pub model: Model,
    pub context: u32,
    pub memory_mib: u64,
    /// False when the model is larger than this machine can comfortably run.
    pub fits: bool,
}

impl Choice {
    /// Uses the longest context that fits next to the model.
    pub fn new(model: Model, budget: Budget) -> Self {
        let fitting = CONTEXTS.into_iter().find(|c| model.memory_mib(*c) <= budget.usable_mib);
        let context = fitting.unwrap_or(SMALLEST_CONTEXT);
        Choice { memory_mib: model.memory_mib(context), context, fits: fitting.is_some(), model }
    }
}

impl Registry {
    /// Loads the user's registry when there is one.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text)
                .with_context(|| format!("{} is not a valid model registry", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::built_in()),
            Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
        }
    }

    pub fn built_in() -> Self {
        Self::parse(BUILT_IN).expect("the built-in registry is valid")
    }

    fn parse(text: &str) -> Result<Self> {
        let registry: Registry = serde_json::from_str(text)?;
        if registry.schema != SCHEMA {
            bail!("expected schema {SCHEMA:?}, found {:?}", registry.schema);
        }
        if registry.tiers.first().is_none_or(|tier| tier.min_gb != 0) {
            bail!("the first tier has to start at 0 GB");
        }
        if !registry.tiers.is_sorted_by(|a, b| a.min_gb < b.min_gb) {
            bail!("tiers have to be in ascending order");
        }
        for tier in &registry.tiers {
            for list in [&tier.abliterated, &tier.defensive] {
                if list.is_empty() {
                    bail!("the {} GB tier needs a model for each mode", tier.min_gb);
                }
                for model in list {
                    check_model_name(&model.name).map_err(anyhow::Error::msg)?;
                    if !(0.05..2000.0).contains(&model.size_gb) {
                        bail!("{} has an implausible size", model.name);
                    }
                }
            }
        }
        Ok(registry)
    }

    /// The best model that fits. Within a tier the first model that fits with
    /// the full context wins, then the first that fits with a shorter one. If
    /// nothing fits, the search continues in the tier below.
    pub fn pick(&self, mode: Mode, budget: Budget) -> Choice {
        let suitable = self.tiers.iter().filter(|tier| tier.min_gb <= budget.tier_gb);
        for tier in suitable.rev() {
            for context in CONTEXTS {
                let fits = |model: &&Model| model.memory_mib(context) <= budget.usable_mib;
                if let Some(model) = tier.models(mode).iter().find(fits) {
                    let memory_mib = model.memory_mib(context);
                    return Choice { model: model.clone(), context, memory_mib, fits: true };
                }
            }
        }
        let smallest = self.tiers[0]
            .models(mode)
            .iter()
            .min_by(|a, b| a.size_gb.total_cmp(&b.size_gb))
            .expect("every tier has models");
        Choice::new(smallest.clone(), budget)
    }

    pub fn find(&self, name: &str) -> Option<&Model> {
        let models = self.tiers.iter().flat_map(|t| t.abliterated.iter().chain(&t.defensive));
        models.into_iter().find(|model| model.name.eq_ignore_ascii_case(name))
    }

    /// `12 to 15 GB`, for display.
    pub fn tier_label(&self, tier_gb: u64) -> String {
        let index = self.tiers.iter().rposition(|t| t.min_gb <= tier_gb).unwrap_or(0);
        match (self.tiers[index].min_gb, self.tiers.get(index + 1)) {
            (min, None) => format!("{min} GB and up"),
            (0, Some(next)) => format!("under {} GB", next.min_gb),
            (min, Some(next)) => format!("{min} to {} GB", next.min_gb - 1),
        }
    }
}

impl Tier {
    fn models(&self, mode: Mode) -> &[Model] {
        match mode {
            Mode::Abliterated => &self.abliterated,
            Mode::Defensive => &self.defensive,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::Vendor::{self, Apple, Nvidia};
    use crate::hardware::tests::machine;

    fn pick(ram_gb: u64, gpus: &[(Vendor, u64)], mode: Mode) -> Choice {
        Registry::built_in().pick(mode, machine(ram_gb, gpus).budget())
    }

    fn name(ram_gb: u64, gpus: &[(Vendor, u64)]) -> String {
        pick(ram_gb, gpus, Mode::Abliterated).model.name
    }

    #[test]
    fn each_tier_gets_its_model() {
        assert_eq!(name(16, &[(Nvidia, 6144)]), "huihui_ai/qwen3.5-abliterated:4B");
        assert_eq!(name(32, &[(Nvidia, 8188)]), "huihui_ai/foundation-sec-abliterated:8b");
        assert_eq!(name(32, &[(Nvidia, 10240)]), "huihui_ai/foundation-sec-abliterated:8b");
        // RTX 4070 Super
        assert_eq!(
            name(32, &[(Nvidia, 12282)]),
            "hf.co/culturerevolt/gemma-4-12b-heretic-abliterated-GGUF:Q4_K_M"
        );
        assert_eq!(name(32, &[(Nvidia, 16380)]), "huihui_ai/gpt-oss-abliterated:20b");
        assert_eq!(name(64, &[(Nvidia, 24564)]), "huihui_ai/gemma-4-abliterated:26b");
        assert_eq!(name(64, &[(Nvidia, 81559)]), "huihui_ai/gemma-4-abliterated:26b");
    }

    #[test]
    fn defensive_mode_uses_stock_models() {
        let stock = |gpus| pick(32, gpus, Mode::Defensive).model.name;
        assert_eq!(stock(&[(Nvidia, 12282)]), "gemma4:12b");
        assert_eq!(stock(&[(Nvidia, 16380)]), "gpt-oss:20b");
        assert_eq!(stock(&[(Nvidia, 24564)]), "gemma4:26b");
        for tier in &Registry::built_in().tiers {
            for model in &tier.defensive {
                assert!(!model.name.to_lowercase().contains("abliterat"), "{}", model.name);
            }
        }
    }

    #[test]
    fn unified_memory_and_cpu_machines() {
        assert_eq!(name(16, &[(Apple, 10922)]), "huihui_ai/foundation-sec-abliterated:8b");
        assert_eq!(name(24, &[(Apple, 16384)]), "huihui_ai/gpt-oss-abliterated:20b");
        assert_eq!(name(64, &[(Apple, 49152)]), "huihui_ai/gemma-4-abliterated:26b");
        assert_eq!(name(32, &[]), "huihui_ai/gemma-4-abliterated:E4b-qat");
        assert_eq!(name(8, &[]), "huihui_ai/qwen3.5-abliterated:2B");
    }

    #[test]
    fn every_choice_fits_and_leaves_room_for_an_incident() {
        for mode in [Mode::Abliterated, Mode::Defensive] {
            for memory_gb in 4..=96 {
                let choice = pick(64, &[(Nvidia, memory_gb << 10)], mode);
                assert!(choice.fits, "{memory_gb} GB picked {}", choice.model.name);
                assert!(choice.context >= SMALLEST_CONTEXT);
                assert!(choice.memory_mib + 1536 <= memory_gb << 10);
            }
        }
        let tiny = pick(2, &[], Mode::Abliterated);
        assert!(!tiny.fits, "a warning is due on a machine this small");
        assert_eq!(tiny.model.name, "huihui_ai/qwen3.5-abliterated:0.8B");
    }

    #[test]
    fn a_chosen_model_gets_the_longest_context_that_fits() {
        let budget = machine(32, &[(Nvidia, 12282)]).budget();
        let model = Registry::built_in().find("GPT-OSS:20b").unwrap().clone();
        assert!(!Choice::new(model, budget).fits);
        let choice = Choice::new(Model::unknown("someone/some-model:8b", 5_000_000_000), budget);
        assert!(choice.fits && choice.context == FULL_CONTEXT);
    }

    #[test]
    fn a_custom_registry_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models.json");
        assert!(Registry::load(&path).is_ok(), "falls back to the built-in one");

        let custom = |name: &str, min_gb: u64| {
            format!(
                r#"{{"schema":"{SCHEMA}","tiers":[{{"min_gb":{min_gb},"abliterated":[{{"name":"{name}","size_gb":1,"kv_mib_per_1k":16}}],"defensive":[{{"name":"{name}","size_gb":1,"kv_mib_per_1k":16}}]}}]}}"#
            )
        };
        std::fs::write(&path, custom("mine:latest", 0)).unwrap();
        let mine = Registry::load(&path).unwrap();
        let budget = machine(32, &[(Nvidia, 24564)]).budget();
        assert_eq!(mine.pick(Mode::Abliterated, budget).model.name, "mine:latest");

        for bad in ["{}".into(), custom("bad name; rm", 0), custom("mine", 8), "not json".into()] {
            std::fs::write(&path, &bad).unwrap();
            assert!(Registry::load(&path).is_err(), "{bad}");
        }
    }

    #[test]
    fn tiers_have_readable_names() {
        let registry = Registry::built_in();
        assert_eq!(registry.tier_label(6), "under 8 GB");
        assert_eq!(registry.tier_label(12), "12 to 15 GB");
        assert_eq!(registry.tier_label(48), "24 GB and up");
    }
}
