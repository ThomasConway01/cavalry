# Running it

## A relay of your own

A relay passes messages on and hands out work. It needs no GPU, and the smallest server is enough.

```bash
# Written by Thomas Conway
cavalry relay
```

It listens on port 7474, makes a swarm secret, and prints the command for the other machines. Everyone on your network or your Tailscale can reach it. Inside a private network, incidents stay encrypted with the secret even without TLS.

Two other ways to decide who gets in:

- `--open` lets everyone in. Machines with a secret form their own swarm, and the rest form a public one. This is how `relay.cavalry.run` works.
- `--authorized-keys FILE` admits the keys in a file, one per line. `cavalry doctor` shows the key of a machine. Without a secret there is no encryption between machines, so such a relay can read along.

### On the internet

Give it a certificate:

```bash
# Written by Thomas Conway
cavalry relay --listen 0.0.0.0:443 --tls-cert fullchain.pem --tls-key privkey.pem
```

Or put it behind a web server that has one. This is all Caddy needs:

```caddyfile
# Written by Thomas Conway
relay.example.com {
    reverse_proxy 127.0.0.1:7474
}
```

A proxy on a private address may name the real address of a visitor in `X-Forwarded-For`. Nobody else can.

### In a container

```bash
# Written by Thomas Conway
docker build -t cavalry .
docker run -d --restart always -p 7474:7474 -v cavalry:/data cavalry relay --open
```

The key of the relay lives in `/data`. Machines remember it, so keep the volume. Hosts that choose the port through `$PORT` work without a flag.

### On Cloudflare

The folder [`cloudflare`](../cloudflare) has the relay behind `relay.cavalry.run`, as a Worker with one Durable Object. It sleeps while nothing happens and keeps every connection open, so it fits into the free plan. To run your own, change the host in `wrangler.toml`:

```bash
# Written by Thomas Conway
cargo install --locked worker-build
cd cloudflare
npx wrangler deploy
```

## Starting at boot

`--background` survives closing the terminal, not a restart. Join once by hand, so the swarm is remembered. Then let the system start it.

On Linux, as `/etc/systemd/system/cavalry.service`, followed by `sudo systemctl enable --now cavalry`:

```ini
# Written by Thomas Conway
[Unit]
Description=Cavalry
Wants=network-online.target
After=network-online.target

[Service]
# Whoever joined by hand, and may read the logs.
User=root
ExecStart=/usr/local/bin/cavalry join --watch
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
```

On macOS, this writes a LaunchAgent and starts it:

```bash
# Written by Thomas Conway
cat > ~/Library/LaunchAgents/run.cavalry.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>run.cavalry</string>
  <key>ProgramArguments</key>
  <array><string>$(command -v cavalry)</string><string>join</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/run.cavalry.plist
```

On Windows, press Win and R, open `shell:startup`, and put a shortcut to `cavalry join --background` there.

## Settings

`~/.cavalry/config.toml` is optional, and so is every line in it. These are all of them. The thresholds show the defaults.

```toml
# Written by Thomas Conway

# What other people see. The default is the name of the machine, or a neutral
# name like node-4f1a in the public swarm.
name = "web-01"

# Which models to choose from: "abliterated" or "defensive".
mode = "abliterated"
# One model for every occasion.
model = "qwen3.5:9b"

# Logs to follow. The default is to look in the usual places.
logs = ["/var/log/nginx/access.log", "/var/log/auth.log"]
# Never block these, whatever anyone says.
never_block = ["198.51.100.4", "203.0.113.0/28"]
# The main nginx configuration, if it is in an unusual place.
nginx_conf = "/opt/nginx/nginx.conf"

notifications = true
# Tell the relay that an attack was stopped, for the number on cavalry.run.
count_defended = true
# Install new releases and restart, when nobody is under attack.
auto_update = true

# When to raise the alarm.
[thresholds]
window_secs = 60
auth_failures = 20
payloads = 8
client_errors = 100
server_errors = 40
per_client = 600
cooldown_secs = 300
```

A mistake in this file stops the program with a message instead of being ignored.

## Updates

`cavalry join`, `watch` and `relay` look for a new release when they start and every six hours. They install it, wait until nobody is under attack, and go on as the new version. `cavalry update` does the same by hand, and `cavalry update --check` only looks. `auto_update = false` in `config.toml` turns it off.

- The user that runs Cavalry has to be able to write to its folder. The install scripts choose one where that works. Otherwise run `sudo cavalry update`.
- On Windows, a Cavalry in a terminal installs the new version and uses it from the next start. In the background it switches by itself.
- A copy that you built from source, and the container, never replace themselves.

What stops somebody else from sending you an update is in [security.md](security.md#updates).

## Files

Everything lives in `~/.cavalry`, readable only by you.

| File | What it is |
| --- | --- |
| `config.toml`, `models.json` | your settings, written by hand |
| `node.key`, `relay.key` | the keys of this machine and of its relay |
| `swarm.json` | the relay and the secret of the last join |
| `known_relays.json` | keys of relays without TLS, to notice an impostor |
| `incidents/` | every plan, for `cavalry review` |
| `applied.json` | active rules, for `cavalry undo` |
| `logs/`, `run/` | output and process ids of what runs in the background |
| `relay-stats.json` | how many attacks were defended through this relay |

## Environment

| Variable | What it does |
| --- | --- |
| `CAVALRY_HOME` | another folder instead of `~/.cavalry` |
| `CAVALRY_RELAY`, `CAVALRY_SECRET` | the relay and the secret, for containers and scripts |
| `OLLAMA_HOST` | where Ollama runs, if not on `127.0.0.1:11434` |
| `PORT` | the port of a relay |
| `CAVALRY_UPDATES` | another place to get releases from, such as a mirror. They still need the right signature |

## Behind a proxy or a CDN

If your log shows the addresses of a proxy, blocking them would block everyone, so Cavalry refuses to. Let your web server log the real address first, with [`real_ip`](https://nginx.org/en/docs/http/ngx_http_realip_module.html) in nginx. A firewall on the server cannot stop visitors who come through a CDN. Use the Cloudflare rules from `cavalry review --target cloudflare` there.
