# Security

Cavalry connects machines that do not have to trust each other. This page says what each of them can do, and what is not covered. To report a problem, see [SECURITY.md](../SECURITY.md).

## Who can do what

| | can | cannot |
| --- | --- | --- |
| **A helper** | read redacted incidents of its swarm, propose typed actions, vote on rules | run anything on another machine, send a command, a pattern or a config snippet, see your secret, talk to you directly |
| **The relay** | see names, keys, addresses and GPU sizes of the machines, who asks for help and when, drop or delay messages. In the public swarm, also read incidents and make up helpers | read or change what machines with a secret tell each other, or vote among them |
| **A stranger in the public swarm** | read redacted incidents sent there, and vote | see who is in a private swarm, or what happens there |
| **The attacker** | write lines into your log | give a model instructions that end up in a rule, since every answer is checked |

There is no message that makes a machine run something. The [schema of a proposal](../schemas/mitigation-proposal.schema.json) is the whole list of what a helper can say.

## Public or private

**A swarm with a secret** is for machines you trust with your redacted logs. `cavalry join --private` or `cavalry relay` makes one. Incidents and proposals are encrypted between its members. Whoever has the secret can read incidents and vote, so hand it out like a password. To lock someone out, start a new swarm.

**The public swarm** is for everyone else. Anyone can join it under any name and read what is sent to it, and so can the relay. That is why Cavalry asks first, and sends nothing if nobody is there to answer, unless you pass `--public`. Your machine appears under a neutral name such as `node-4f1a`, not under its own. If your logs are confidential, use a private swarm.

## Rules from strangers

Two votes are needed for an agreed rule. In the public swarm, one internet address has one voice for each incident, however many keys it makes up. Someone with several addresses can still get two votes. What stops them is your own machine, which has the last word:

- A rule must match something that hostile clients really did in your log.
- A rule that would have stopped a noticeable share of normal requests does not pass.
- Private addresses, Cloudflare, this machine, your SSH session and everything in `never_block` are never blocked, and no network wider than /24 or /48.
- You see every change before it happens, and `cavalry undo` takes it back.

So the worst that liars can do is agree on a rule against someone your own log shows attacking you, or leave you with the plan of the built-in rules.

## Auto mode

`cavalry auto --on` is your yes to every rule that follows, so these rules get less room:

- Before the swarm has answered, only addresses are blocked, and only those that attacked according to your own log. Everything wider needs two helpers.
- All the limits above hold. The address you were logged in from when you turned it on is never blocked either. If you connect from changing addresses, put their network into `never_block`.
- Every rule ends after 24 hours, so a mistake does too.
- The service runs as root. Its program and its folder belong to root, so a program that runs as you cannot change what it does.
- In a private swarm, the machines trust each other a little more: one of them can make the others block a public address for a day.

Someone who can make requests from an address you need, such as a shared office line, can get it blocked. `never_block` is for that.

If you set up a Telegram bot, Telegram can read its messages. They name your machine, the kind of attack and the number of rules, and never quote a log. The token is stored where only root can read it.

## Taking out secrets

The sanitizer knows common shapes of keys, tokens, cookies, passwords, emails, card numbers and private addresses. It also takes out the names of your site, your machine and its users, and strings that look random. It is careful, not perfect. A secret that looks like an ordinary word in a place where nobody expects one can get through. `cavalry sos --preview` prints every line that would leave.

Addresses of attackers are shared, because the rules need them. An attacker may be a person with an infected computer, so do not publish incidents.

## Models

Models read text that an attacker wrote. The [prompts](../src/prompt.rs) keep it apart from the instructions, but no prompt is safe on its own. A fooled model can only fill in the same small form, and values that do not occur in the evidence are dropped. Models without refusals are the default. They run on the helper's machine, see nothing but the incident, and cannot use tools.

## Keys

Every machine has an Ed25519 key in `~/.cavalry/node.key`, made on the first start. Relays without TLS are remembered by their key, like SSH does it, and a changed key is refused.

There is no forward secrecy. Whoever kept the encrypted messages, such as a relay, and learns the secret later, can read old incidents.

## Updates

Long running commands install new releases by themselves. Apart from [auto mode](#auto-mode), that is the one thing that changes a machine without a question, so it has rules of its own:

- A release has a list of its files, signed with an Ed25519 key that is not on GitHub. Taking over the GitHub account is not enough to publish an update.
- The version is signed too, and only a higher one gets installed. Nobody can send you back to an old release.
- The new program has to start on your machine before it takes the place of the old one.
- Neither a relay nor a helper has any part in this.

You trust whoever holds that key, as you did when you installed Cavalry. If you would rather look at each release first, set `auto_update = false`.

## What the count knows

When a public relay counts a defended attack, it learns the kind: credential stuffing, injection, path traversal, or something else. A swarm with a secret only says "something else". The relay keeps totals for each day, and for one hour a keyed hash of the place the call came from, so that one attack is not counted twice. `count_defended = false` in `config.toml` turns it off.

`relay.cavalry.run` runs on Cloudflare, which sees the address of every machine that connects. The relay itself writes no logs.

## What is not covered

- **A crowd of made-up attacks.** Anyone can call the public swarm, and nobody can prove from a log that an attack is real. So one address can have two calls open and make six in ten minutes, and a free helper goes to whoever has the least help. Someone with many addresses can still keep the public swarm busy. Your own defence does not depend on it: the rules that come with Cavalry work without any helper, auto mode blocks attackers before it calls anyone, and nobody without the secret can call a private swarm. A made-up call never changes a rule on the machines in the public swarm that answer it.
- **Floods that fill your line.** Rules on your server help when the server can still answer. Against gigabits of traffic you need a provider in front of it.
- **An attacker who is already inside.** Cavalry reads logs. It does not look for malware, and someone with root can change the logs it reads.
- **Attacks that leave no trace in a log**, or that look exactly like normal visitors.
- **The fix.** Rules buy time. The plan names the weakness, and a person has to repair it.
