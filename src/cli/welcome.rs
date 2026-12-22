// Written by Thomas Conway
//! What `cavalry` says on its own.

use anyhow::Result;
use serde_json::json;

use super::App;
use crate::background;
use crate::ui::{Mark, bold, command, dim, pad};

pub fn run(app: &App) -> Result<()> {
    let ui = &app.ui;
    ui.blank();
    ui.line(&format!("{} {}", bold("Cavalry"), dim(env!("CARGO_PKG_VERSION"))));
    ui.text("When one machine is under attack, a swarm of local security models helps defend it.");
    for (what, commands) in [
        (
            "Try it",
            &[
                ("cavalry simulate", "a whole attack, on this machine only"),
                ("cavalry doctor", "what this machine can do"),
            ][..],
        ),
        (
            "Build a swarm",
            &[
                ("cavalry relay", "where the swarm meets"),
                ("cavalry join", "help others with this machine"),
            ],
        ),
        (
            "Under attack",
            &[
                ("cavalry sos", "ask for help now"),
                ("cavalry watch", "ask for help as soon as an attack starts"),
                ("cavalry auto --on", "help and defend without asking, day and night"),
                ("cavalry review", "look at the plan again, and apply it"),
                ("cavalry undo", "take applied rules back"),
            ],
        ),
    ] {
        ui.heading(what);
        for (name, about) in commands {
            if name.contains("auto") && !crate::service::IS_SUPPORTED {
                continue;
            }
            ui.line(&format!("{}{}", pad(&command(name), 20), about));
        }
    }
    let running = background::list(&app.home);
    if !running.is_empty() {
        ui.blank();
    }
    for record in &running {
        ui.mark(
            Mark::Done,
            &format!("{} runs in the background, it {}", record.name, record.about),
        );
    }
    ui.blank();
    ui.text(&format!("Add {} to any command for its options.", command("--help")));
    ui.blank();
    ui.json(&json!({ "version": env!("CARGO_PKG_VERSION"), "background": running }));
    Ok(())
}
