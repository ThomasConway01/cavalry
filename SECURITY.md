# Reporting a vulnerability

Please report it in private, with [GitHub's form](https://github.com/ThomasConway01/cavalry/security/advisories/new), and not in a public issue.

Say what an attacker needs, what they get, and how to reproduce it. Please do not include real logs or secrets. You will hear back as soon as possible, and you will be credited in the fix if you want to be.

These count as serious, among others:

- a helper, a relay or a log line that makes a machine run something or apply a rule without a yes
- a rule that gets past the guardrails in [`src/safety.rs`](src/safety.rs) or [`src/consensus.rs`](src/consensus.rs)
- a relay or a stranger that reads incidents of a swarm with a secret
- something that leaves the machine without going through the sanitizer

A secret of a common shape that the sanitizer misses is a bug, too. It can be a normal issue, with a made-up example.

What Cavalry does and does not protect against is in [docs/security.md](docs/security.md). Only the newest release gets fixes.
