<!-- Written by Thomas Conway -->
<a href="https://cavalry.run"><img src="docs/art/hero.gif" alt="Pixel art hills at night. A machine on the tallest peak is attacked, beacons light up on the other hills, riders come to help, and a shield stops the attack. The headline says: Nobody gets attacked alone." width="100%"></a>

# Cavalry

**When one machine is under attack, a swarm of local AI models helps defend it.**

Cavalry is a source-available command line tool for incident response. It notices an attack in your server logs, takes out every secret it finds, and calls other people's machines for help. Each of them studies the attack with a security model on its own GPU. You get back rules for nginx, Cloudflare or your firewall that at least two of them agree on, tested against your own traffic. Nothing changes until you say yes.

One file, written in Rust. No account, and no AI service that reads your logs.

<p>
<a href="https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-linux-x86_64.tar.gz"><img src="docs/art/get-linux.png" alt="Download for Linux" height="48"></a>&nbsp;
<a href="https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-macos-arm64.tar.gz"><img src="docs/art/get-macos.png" alt="Download for macOS" height="48"></a>&nbsp;
<a href="https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-windows-x86_64.zip"><img src="docs/art/get-windows.png" alt="Download for Windows" height="48"></a>
</p>

[Website](https://cavalry.run) · [Try it](#try-it) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Trust](#the-trust-boundary) · [Models](#models) · [All downloads](https://github.com/ThomasConway01/cavalry/releases/latest)

## Try it

On Linux and macOS:

```bash
curl -fsSL https://cavalry.run/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://cavalry.run/install.ps1 | iex
```

Both put one file into your user folder and add that folder to your PATH. Open a new terminal afterwards.

Or build it yourself with Rust:

```bash
cargo install --locked --git https://github.com/ThomasConway01/cavalry
```

Then play a whole attack on this one machine:

```bash
cavalry simulate
```

A shop is hit by credential stuffing, SQL injection and path traversal, and three helpers answer over a real relay. It takes less than a second, needs no model, and changes nothing.

<details>
<summary><b>See what it prints</b></summary>
<br>

![A simulated attack: three helpers agree on twelve rules that stop all 1,360 hostile requests and none of the 671 normal ones](docs/simulate.png)

</details>

<details>
<summary><b>Every download</b></summary>
<br>

| System | File |
| --- | --- |
| Linux, Intel and AMD | [cavalry-linux-x86_64.tar.gz](https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-linux-x86_64.tar.gz) |
| Linux, ARM | [cavalry-linux-arm64.tar.gz](https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-linux-arm64.tar.gz) |
| macOS, Apple silicon | [cavalry-macos-arm64.tar.gz](https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-macos-arm64.tar.gz) |
| macOS, Intel | [cavalry-macos-x86_64.tar.gz](https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-macos-x86_64.tar.gz) |
| Windows | [cavalry-windows-x86_64.zip](https://github.com/ThomasConway01/cavalry/releases/latest/download/cavalry-windows-x86_64.zip) |

[SHA256SUMS](https://github.com/ThomasConway01/cavalry/releases/latest/download/SHA256SUMS) has the checksums. The install scripts compare them for you.

</details>

## Quickstart

**Help others.** This picks the best model for your GPU, downloads it with [Ollama](https://ollama.com), which [only runs while there is work](docs/running.md#ollama-only-when-it-is-needed), and joins the public swarm. You get a notification when your machine helps someone. With `--background` it keeps running after you close the terminal.

```bash
cavalry join
```

**Call for help** when your own server is hit. It shows what it took out of the log, and asks before strangers get to read the rest. `--preview` prints every line that would be shared.

```bash
cavalry sos --log /var/log/nginx/access.log
```

**Or let it notice by itself.** This helps others, follows the logs of this machine, and calls for help the moment an attack starts.

```bash
cavalry join --watch --background
```

Then `cavalry review --apply` shows every change, asks, and puts the agreed rules in place. `cavalry undo` takes them back.

**Or hand it all over.** With auto mode this machine helps others day and night, blocks whoever attacks it, and calls the swarm, all without asking. It starts with the machine, and can message you through a Telegram bot. Every rule ends after 24 hours, and `cavalry auto --off` takes everything back. For Linux and macOS, [not for Windows yet](docs/running.md#auto-mode). [What it may do](docs/running.md#auto-mode).

```bash
cavalry auto --on
```

**Keep it among your own machines.** `--private` starts a swarm with a secret and prints the command for the other machines. Not even the relay can read what they tell each other.

```bash
cavalry join --private
```

**Run the meeting point yourself**, at home, on Tailscale or on a server. It prints the command to join, too.

```bash
cavalry relay
```

**Stay up to date** without doing anything. Commands that keep running install new signed releases by themselves, and never during an attack. `cavalry update` does it by hand, and `auto_update = false` [turns it off](docs/running.md#updates).

## How it works

<img src="docs/art/jobs.png" alt="A timeline of one incident with four jobs. The ioc-extractor and the attack-analyst start when the SOS is sent, the mitigation-drafter follows, the fp-verifier checks the rules last, and then you decide." width="100%">

The relay cuts an incident into four jobs and hands them to whoever is free.

| Role | What it does | Goes to |
| --- | --- | --- |
| `attack-analyst` | names the attack, with MITRE ATT&CK and CWE, and explains it | the biggest GPU |
| `mitigation-drafter` | proposes blocks, rate limits and fixes for the code | big GPUs |
| `fp-verifier` | looks for normal visitors that a rule would hit | someone who did not draft the rules |
| `ioc-extractor` | lists addresses, user agents, paths and signatures | any helper |

The relay also gives idle helpers second opinions, and replaces helpers that leave. The attacked machine then counts who agrees and replays every rule against its own log. A rule that would stop your visitors, your CDN or your own SSH session does not pass, whoever voted for it.

## The trust boundary

<img src="docs/art/redaction.gif" alt="The same five log lines, first as they are on your machine, then as the swarm sees them. An email, an API key, a cookie, a private address and a token are covered up." width="100%">

- **Helpers cannot run anything.** They can only answer with a [typed proposal](schemas/mitigation-proposal.schema.json), such as `block_ip 203.0.113.7`. It has no field for a command, a config snippet or a pattern. Your machine writes the actual rules from its own templates.
- **Secrets are removed first.** API keys, tokens, cookies, emails, card numbers, private addresses, names of your site and users, and the addresses of normal visitors are taken out, and you see a summary.
- **You choose who reads the rest.** With a secret, only your own machines can. Anyone can join the public swarm, so nothing goes there without a clear yes.
- **Log lines are data, never instructions.** Attackers write to your logs, so every prompt fences them off, and every answer is checked against the evidence.
- **Nothing is applied without your yes**, unless you turn [auto mode](docs/security.md#auto-mode) on. And with only one voice behind it, a rule does not count as agreed.
- **Updates are signed** with a key that is not on GitHub. They are the only thing Cavalry installs by itself, and you can turn them off.

What this does not cover is in [docs/security.md](docs/security.md).

## Models

<img src="docs/art/models.png" alt="Five towers, one for each amount of memory. Under 8 GB runs gemma 4 e4b, 8 to 11 GB runs foundation-sec 8b, 12 to 15 GB runs gemma 4 12b, 16 to 23 GB runs gpt-oss 20b, and 24 GB and up runs gemma 4 26b." width="100%">

Cavalry reads the GPU with `nvidia-smi`, the unified memory of Apple Silicon, or the RAM, and takes the best model that fits. `cavalry doctor` shows the choice, its size and its context before anything is downloaded.

| Memory | Default, without refusals | `--mode defensive`, stock |
| --- | --- | --- |
| under 8 GB | `huihui_ai/gemma-4-abliterated:E4b-qat` | `gemma4:e4b` |
| 8 to 11 GB | `huihui_ai/foundation-sec-abliterated:8b` | `Foundation-Sec-8B-Instruct` |
| 12 to 15 GB | `gemma-4-12b-heretic-abliterated` | `gemma4:12b` |
| 16 to 23 GB | `huihui_ai/gpt-oss-abliterated:20b` | `gpt-oss:20b` |
| 24 GB and up | `huihui_ai/gemma-4-abliterated:26b` | `gemma4:26b` |

Models without refusals are the default because stock models sometimes refuse to read attack traffic. `--model` takes any other one, `~/.cavalry/models.json` replaces the [whole list](models.json), and `--engine rules` works without a model.

## For scripts and agents

Every command takes `--json`. Long running commands print one JSON object per line. Exit codes: `0` done, `1` error, `2` wrong usage, `3` Ollama is missing, `4` no relay, `5` nobody answered and this machine worked alone.

An agent can start with [llms.txt](llms.txt) to use Cavalry and [AGENTS.md](AGENTS.md) to change it.

## More

- [How it works](docs/how-it-works.md): the path of an incident, how rules are judged, and the protocol
- [Running it](docs/running.md): relays with TLS, Docker or Cloudflare, starting at boot, all settings
- [Security](docs/security.md): who has to trust whom, and what is not covered
- [Reporting a vulnerability](SECURITY.md)

## License

[Cavalry License](LICENSE). People and businesses can run it for free, including at work. Changing, repackaging, redistributing or selling it needs written permission from Thomas Conway. Versions up to 1.3.0 were released under the MIT license.

<a href="https://cavalry.run"><img src="docs/art/dawn.png" alt="Dawn over the same hills. Every beacon is lit, and three riders go home." width="100%"></a>
