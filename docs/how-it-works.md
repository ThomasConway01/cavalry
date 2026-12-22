# How it works

## The path of an incident

```mermaid
%% Written by Thomas Conway
sequenceDiagram
    participant W as Attacked machine
    participant R as Relay
    participant A as Helper A
    participant B as Helper B
    Note over W: notices the attack,<br/>takes secrets out of the log
    W->>R: sos, signed
    R->>A: assign mitigation-drafter
    R->>B: assign attack-analyst
    A-->>W: proposal
    B-->>W: proposal
    Note over W: checks every value
    W->>R: rules to judge
    R->>B: assign fp-verifier
    R->>A: assign ioc-extractor
    B-->>W: verdicts
    A-->>W: proposal
    Note over W: counts votes, replays every<br/>rule against its own log
    W->>R: close
    Note over W: shows the plan and waits for a yes
```

Helpers and the attacked machine only ever talk through the relay. Nobody opens a connection to anybody else.

## Noticing an attack

`cavalry watch` follows log files as they grow, through rotation and restarts. It reads logs of nginx, Apache, Caddy, Traefik, IIS and sshd, other JSON logs, and the rest as well as it can.

It counts what arrives within a window. An alarm needs a count above its limit that is also four times what this machine normally sees, so a busy site with a steady trickle of 404s stays quiet. The limits are in [running.md](running.md#settings).

## Taking secrets out

Every line goes through [`src/redact.rs`](../src/redact.rs) before it can leave. Lines are percent decoded first, so an encoded secret looks like a plain one. Then come known shapes such as API keys and tokens, names that announce a secret, personal data, and last anything that simply looks random.

Values that matter for the analysis become numbered placeholders. A helper still sees that `[EMAIL_1]` was tried four hundred times. The addresses of attackers stay, because the rules need them. The addresses of normal visitors do not.

## Handing out work

The relay knows the size of each helper's GPU and what is still missing. It hands out the four roles in the order that stops the attack soonest, gives heavy thinking to big GPUs, and never lets a helper check its own rules if someone else can. Idle helpers get second opinions, up to three for each role. A helper that says nothing for 15 seconds or disconnects is replaced.

Without any helper, the attacked machine still gets a plan from the built-in rules, marked as its own opinion.

## Judging the rules

Two rules are the same when they do the same thing. If helpers pick different numbers for a rate limit, the most generous one wins. Then the attacked machine looks at each one, in this order:

| Standing | When |
| --- | --- |
| refused | it blocks a private address, Cloudflare, an address from `never_block`, this machine or your SSH session, or nothing hostile in the log speaks for it |
| risky | it would have stopped more than 1 in 200 of the normal requests in the log, or as many helpers are against it as for it |
| agreed | at least two different helpers are for it |
| single | only one helper is for it |

`cavalry review --apply` offers the agreed ones. Any other rule has to be named with `--only`, and refused ones never work.

## Writing the actual rules

A helper sends an intent, one of these:

| Action | Fields |
| --- | --- |
| `block_ip` | an address, or a network no wider than /24 or /48 |
| `rate_limit` | a path, requests a minute, and a burst |
| `block_signature` | the name of an attack class, never a pattern |
| `block_user_agent` | a piece of text |
| `block_path` | a path, or everything below it |
| `code_fix` | a CWE and advice for a person |

The attacked machine turns them into text for nginx, Cloudflare, ufw, iptables, pf or the Windows firewall with its own templates in [`src/render`](../src/render). It tests an nginx file with `nginx -t` before it reloads, and takes back what it did when a step fails.

## Models and built-in rules

A helper answers with a model through Ollama, or with `--engine rules`. Both send the same kind of proposal. The model fills in a small form. Every value in it is parsed and compared with the evidence, and a value that does not occur there is dropped, so an invented address never reaches anyone.

Prompts put untrusted text between fence lines with a random code, number every line of it, and replace the markers that models use to separate messages. The task is repeated after the data. None of this is trusted on its own, which is why the answers are checked.

## The protocol

JSON text messages over one WebSocket. The types are in [`src/protocol.rs`](../src/protocol.rs).

1. The relay sends `challenge` with its key and a fresh nonce.
2. The node answers `hello`, signed with its Ed25519 key and bound to that nonce. If it has a swarm secret, it also proves that it belongs to the swarm.
3. The relay answers `welcome`, signed with its own key.

After that, the attacked machine sends `sos`, `rules` and `close`. Helpers get `assign` and send `progress`, `proposal` or `failed`. Everyone sends a `ping` every 20 seconds, and is gone after 65 seconds of silence.

Incidents, rules and proposals are signed envelopes. In a swarm with a secret they are also encrypted with ChaCha20-Poly1305, with a new key for every message that is derived from the secret. The relay only knows a public key derived from it, which is enough to keep swarms apart.

What is inside is described by [`incident-bundle.schema.json`](../schemas/incident-bundle.schema.json) and [`mitigation-proposal.schema.json`](../schemas/mitigation-proposal.schema.json). Unknown fields are refused.

## The number on the website

The public relay counts an attack as defended when at least two helpers judged it and the attacked machine reports that they agreed on rules that stop at least half of the attack. The same place counts once an hour at most. Simulations and private relays are not part of it. The number is public at `https://relay.cavalry.run/stats`.
