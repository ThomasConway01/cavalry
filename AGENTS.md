# Working on Cavalry

Notes for AI agents, and for people in a hurry. To use Cavalry instead of changing it, read [llms.txt](llms.txt).

Cavalry is one Rust binary. A machine under attack redacts its log and sends it to a relay, helpers answer with typed proposals, and the attacked machine judges them and writes the rules. [docs/how-it-works.md](docs/how-it-works.md) tells the whole story.

## Commands

```bash
cargo run -- simulate
cargo test
cargo fmt
cargo clippy --all-targets
```

The first one plays the whole flow on one machine, in under a second. The tests need no setup. The last two have to be clean.

The relay also builds without an operating system, for Cloudflare. After changing one of the modules it shares, run this too:

```bash
cargo clippy --lib --no-default-features --target wasm32-unknown-unknown
```

Tests that need something special are ignored by default. The comment on each one says how to run it: the real firewall (`tests/firewall.rs`), a real model (`tests/live_model.rs`), a desktop (`tests/notification.rs`), and a relay that sleeps (in `tests/swarm.rs`).

## Where things are

| Path | What it does |
| --- | --- |
| `src/logs/` | reads logs, finds the attack, raises the alarm |
| `src/redact.rs`, `src/bundle.rs` | takes out secrets, builds the incident |
| `src/protocol.rs`, `src/crypto.rs`, `src/link.rs` | messages, signatures and encryption, the connection |
| `src/relay/` | `core.rs` hands out work, `hub.rs` is a relay without a network, `server.rs` and [`cloudflare/`](cloudflare) are thin layers around it |
| `src/helper.rs`, `src/engine/`, `src/prompt.rs`, `src/ollama.rs`, `src/on_demand.rs` | the helping side: a model or the built-in rules |
| `src/rescue.rs`, `src/consensus.rs`, `src/safety.rs` | the attacked side: collects answers, judges them, keeps the last word |
| `src/action.rs`, `src/render/`, `src/apply.rs` | what a rule can be, its text for each firewall, putting it in place and back |
| `src/hardware.rs`, `src/models.rs`, `models.json` | what this machine can run |
| `src/auto.rs`, `src/service.rs`, `src/telegram.rs` | auto mode: rules without a question, starting with the machine, messages |
| `src/update.rs`, `examples/sign.rs` | installs new releases, and signs them |
| `src/cli/`, `src/ui.rs` | one file for each command, and everything a person sees |
| `schemas/` | what goes over the wire, as JSON Schema |

## Rules that hold everywhere

1. **Helpers never send anything that runs.** No field for a command, a pattern or a config snippet, in any message, ever. A new kind of rule is a new `Action` with a template in `src/render/`.
2. **Nothing leaves without `src/redact.rs`**, and nothing goes to the public swarm without a yes.
3. **Nothing changes on a machine without a yes.** `watch` only saves plans. There are two exceptions. `src/update.rs` installs releases that carry the right signature. And `cavalry auto --on` is a yes in advance, so `src/auto.rs` only blocks addresses by itself, leaves the rest to two helpers, and ends every rule after a day.
4. **Text from logs and peers is hostile.** Check it on arrival, clean it with `src/text.rs` before it is shown, and never put it into a shell. `src/process.rs` takes arguments as a list.
5. **The attacked machine has the last word.** No vote gets past the guardrails or the replay.
6. **No `unsafe`.** The compiler refuses it.

## Releasing

1. Raise the version in `Cargo.toml`, run `cargo check` there and in `cloudflare/`, and commit.
2. Push a tag such as `v1.2.3`. The workflow builds every platform and leaves a draft.
3. Download the bare programs of the draft into a folder and sign them: `cargo run --example sign -- KEY_FILE FOLDER`. The key stays off GitHub, that is the point of it.
4. Upload `update.json` to the draft and publish it. Machines pick it up within six hours.

Without `update.json` nobody gets the update. A build only updates itself if `CAVALRY_OFFICIAL_BUILD` was set for it.

## Style

- Every file starts with a comment that names the author: `Written by Thomas Conway`. JSON files are the exception.
- Commands in the docs have no comments. The shell of macOS takes a pasted `#` for a command.
- Plain words and short sentences, in comments, messages and docs. No em dashes. Comments say why, not what.
- Errors say what went wrong and what to do next, through `src/fail.rs`.
- Names of tests are sentences: `a_helper_cannot_block_a_visitor`. Parts that decide something do no I/O, so tests need no network and no clock.
- Addresses in tests and examples come from the ranges reserved for documentation, such as `203.0.113.0/24`.

## Common changes

- **An attack class:** add it to `src/attack.rs` with its signature, CWE and technique, let `src/logs/analyze.rs` find it, and add it to both schemas.
- **A firewall:** add a file to `src/render/`, a `Target` in `src/render/mod.rs`, and the steps to `src/apply.rs`.
- **A log format:** add it to `src/logs/parse.rs`, and its usual place to `src/logs/discover.rs`.
- **A model:** add it to `models.json`. The numbers come from the model's page on Ollama and from its config.
- **A message:** add it to `src/protocol.rs`. Older versions refuse what they do not know, so raise `VERSION` if they cannot work without it.
