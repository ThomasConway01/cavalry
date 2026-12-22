// Written by Thomas Conway
//! Puts rules in place on this machine, and takes them back.
//!
//! Everything here starts from typed actions that already passed the consensus
//! and the guardrails. A person sees every step before it runs. A step that
//! fails undoes the ones before it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use crate::action::Action;
use crate::bundle::IncidentId;
use crate::fail::fail;
use crate::home::write_private;
use crate::process;
use crate::render::{Site, Target, firewall, networks, nginx, shell_line};
use crate::text::clean;

const STEP_LIMIT: Duration = Duration::from_secs(60);

/// What is active on this machine because of Cavalry.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ledger {
    pub entries: Vec<Entry>,
    /// Lets `undo` switch the macOS firewall off again if Cavalry turned it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pf_token: Option<String>,
    #[serde(skip)]
    path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub incident_id: IncidentId,
    pub target: Target,
    pub applied_at: String,
    /// When auto mode takes the rules back. A person decides that alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    pub site: Site,
    pub rules: Vec<Action>,
}

impl Ledger {
    pub fn load(path: &Path) -> Result<Self> {
        let mut ledger: Ledger = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ledger::default(),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        ledger.path = path.to_owned();
        Ok(ledger)
    }

    fn save(&self) -> Result<()> {
        write_private(&self.path, serde_json::to_string_pretty(self)?.as_bytes())
    }

    /// All rules on a target. When two incidents have the same rule, the newer
    /// version counts.
    pub fn rules(&self, target: Target) -> Vec<Action> {
        let mut rules: Vec<Action> = Vec::new();
        for rule in self.entries.iter().filter(|e| e.target == target).flat_map(|e| &e.rules) {
            match rules.iter_mut().find(|r| r.key() == rule.key()) {
                Some(older) => *older = rule.clone(),
                None => rules.push(rule.clone()),
            }
        }
        rules
    }

    fn site(&self, target: Target) -> Site {
        let sites = self.entries.iter().filter(|e| e.target == target).map(|e| e.site);
        sites.fold(Site::default(), |a, b| Site {
            behind_proxy: a.behind_proxy || b.behind_proxy,
            behind_cloudflare: a.behind_cloudflare || b.behind_cloudflare,
        })
    }

    fn note(&self, target: Target) -> String {
        let mut ids: Vec<&str> = self
            .entries
            .iter()
            .filter(|e| e.target == target)
            .map(|e| e.incident_id.as_str())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        note(&ids.join(", "))
    }
}

/// The first line of every file and rule set.
pub fn note(incidents: &str) -> String {
    match incidents {
        "" => "Kept by Cavalry, https://cavalry.run".into(),
        ids => format!("Written by Cavalry for {ids}. Remove with: cavalry undo"),
    }
}

/// One thing that happens on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Replaces a file, or removes it.
    Write { path: PathBuf, content: Option<String>, sudo: bool },
    Run {
        command: Vec<String>,
        input: Option<String>,
        /// True when it does not matter if the command fails, because what it
        /// removes may be gone already.
        optional: bool,
    },
}

impl Step {
    fn run(command: Vec<String>) -> Self {
        Step::Run { command, input: None, optional: false }
    }

    /// What a person reads before saying yes.
    pub fn title(&self) -> String {
        match self {
            Step::Write { path, content: Some(_), .. } => format!("Write {}", path.display()),
            Step::Write { path, content: None, .. } => format!("Remove {}", path.display()),
            Step::Run { command, .. } => format!("Run {}", shell_line(command)),
        }
    }

    /// The command alone, when that is all there is to see.
    pub fn plain_command(&self) -> Option<String> {
        match self {
            Step::Run { command, input: None, .. } => Some(shell_line(command)),
            _ => None,
        }
    }

    /// The text that goes into the file or the command.
    pub fn body(&self) -> Option<&str> {
        match self {
            Step::Write { content, .. } => content.as_deref(),
            Step::Run { input, .. } => input.as_deref(),
        }
    }
}

/// The nginx installation that the rules go into.
#[derive(Clone, Debug)]
pub struct Nginx {
    program: String,
    /// Passed on when the configuration is not in the default place.
    conf: Option<PathBuf>,
    /// The file Cavalry writes. It never touches any other.
    pub file: PathBuf,
    sudo: bool,
    /// Server blocks already use `$cavalry_block`, so blocking is complete.
    pub is_wired: bool,
}

#[derive(Clone, Debug)]
pub struct Machine {
    pub nginx: Option<Nginx>,
    /// Why the nginx on this machine cannot be used.
    pub nginx_problem: Option<String>,
    pub firewall: Option<Target>,
    /// Without IPv6 no such address can reach this machine, and firewall tools
    /// refuse rules for it.
    has_ipv6: bool,
    /// It passes traffic on, to containers or to a network behind it.
    forwards: bool,
    is_root: bool,
}

impl Machine {
    pub async fn detect(nginx_conf: Option<&Path>) -> Self {
        let is_root = is_root().await;
        let (nginx, firewall) = tokio::join!(Nginx::detect(nginx_conf, is_root), host_firewall());
        let (nginx, nginx_problem) = match nginx {
            Some(Ok(nginx)) => (Some(nginx), None),
            Some(Err(problem)) => (None, Some(format!("{problem:#}"))),
            None => (None, None),
        };
        Machine {
            nginx,
            nginx_problem,
            firewall,
            has_ipv6: has_ipv6(firewall),
            forwards: forwards(),
            is_root,
        }
    }

    /// Where the rules of an incident belong. The web server knows most about a
    /// request. A host firewall only helps when it sees the attacker directly.
    pub fn targets(&self, stack: &[String], site: Site) -> Vec<Target> {
        let has = |name: &str| stack.iter().any(|s| s == name);
        let mut targets = Vec::new();
        if self.nginx.is_some() && has("nginx") {
            targets.push(Target::Nginx);
        }
        if targets.is_empty() || has("ssh") {
            targets.extend(self.firewall.filter(|_| !site.behind_proxy));
        }
        targets
    }

    /// Every place that can stop an attacker. Auto mode uses all of them.
    pub fn every_target(&self, stack: &[String], site: Site) -> Vec<Target> {
        let has_nginx = self.nginx.is_some() && stack.iter().any(|s| s == "nginx");
        let nginx = has_nginx.then_some(Target::Nginx);
        nginx.into_iter().chain(self.firewall.filter(|_| !site.behind_proxy)).collect()
    }

    /// True when Cavalry can apply rules for this target here.
    pub fn supports(&self, target: Target) -> bool {
        match target {
            Target::Nginx => self.nginx.is_some(),
            other => self.firewall == Some(other),
        }
    }

    fn elevate(&self, mut command: Vec<String>) -> Vec<String> {
        if !self.is_root && !cfg!(windows) {
            command.insert(0, "sudo".into());
        }
        command
    }

    /// The steps that take a target from one set of rules to another. The same
    /// function serves to apply, to undo, and to roll back.
    fn steps(
        &self,
        target: Target,
        from: &[Action],
        to: &[Action],
        site: Site,
        note: &str,
    ) -> Result<Vec<Step>> {
        let to: Vec<Action> = to.iter().filter(|a| target.can_express(a)).cloned().collect();
        match target {
            Target::Nginx => {
                let nginx = self.nginx.as_ref().context("nginx was not found on this machine")?;
                let keep = !to.is_empty() || nginx.is_wired;
                let content = keep.then(|| nginx::config(&to, site, note));
                Ok(vec![
                    Step::Write { path: nginx.file.clone(), content, sudo: nginx.sudo },
                    Step::run(nginx.command(&["-t"])),
                    Step::run(nginx.command(&["-s", "reload"])),
                ])
            }
            Target::Pf => {
                let pfctl = |args: &[&str]| {
                    let command =
                        ["pfctl", "-q"].iter().chain(args).map(|s| s.to_string()).collect();
                    self.elevate(command)
                };
                if to.is_empty() {
                    let command = pfctl(&["-a", firewall::PF_ANCHOR, "-F", "all"]);
                    return Ok(vec![Step::Run { command, input: None, optional: true }]);
                }
                let input = Some(firewall::pf_anchor(&networks(&to), note));
                let command = pfctl(&["-a", firewall::PF_ANCHOR, "-f", "-"]);
                let mut steps = vec![Step::Run { command, input, optional: false }];
                if from.is_empty() {
                    let enable = ["pfctl", "-E"].map(String::from).to_vec();
                    steps.push(Step::run(self.elevate(enable)));
                }
                Ok(steps)
            }
            Target::Ufw | Target::Iptables | Target::Windows => {
                let usable = |rules: &[Action]| {
                    let mut nets = networks(rules);
                    nets.retain(|net| net.addr().is_ipv4() || self.has_ipv6);
                    nets
                };
                let (from, to) = (usable(from), usable(&to));
                let gone = from.iter().filter(|net| !to.contains(net));
                let gone = gone.flat_map(|net| firewall::unblock(target, net, self.forwards));
                let gone = gone.map(|command| Step::Run {
                    command: self.elevate(command),
                    input: None,
                    optional: true,
                });
                let new = to.iter().filter(|net| !from.contains(net));
                let new = new.flat_map(|net| firewall::block(target, net, self.forwards));
                let new = new.map(|command| Step::run(self.elevate(command)));
                Ok(gone.chain(new).collect())
            }
            Target::Cloudflare => bail!("Cloudflare rules have to be entered in its dashboard"),
        }
    }
}

/// A change that is ready to run, and how to take it back.
#[derive(Clone, Debug)]
pub struct Change {
    pub target: Target,
    pub steps: Vec<Step>,
    rollback: Vec<Step>,
    ledger: Ledger,
}

impl Change {
    /// Adds the rules of an incident to a target.
    pub fn apply(
        machine: &Machine,
        ledger: &Ledger,
        target: Target,
        incident_id: &IncidentId,
        rules: &[Action],
        site: Site,
    ) -> Result<Self> {
        let mut after = ledger.clone();
        after.entries.retain(|e| !(e.target == target && e.incident_id == *incident_id));
        after.entries.push(Entry {
            incident_id: incident_id.clone(),
            target,
            applied_at: crate::clock::now_rfc3339(),
            until: None,
            site,
            rules: rules.iter().filter(|r| target.can_express(r)).cloned().collect(),
        });
        Self::between(machine, target, ledger, after)
    }

    /// Lets the rules that were just added end by themselves.
    pub fn until(mut self, time: String) -> Self {
        if let Some(entry) = self.ledger.entries.last_mut() {
            entry.until = Some(time);
        }
        self
    }

    /// Puts all rules of a target back, after a firewall that forgets them.
    pub fn restore(machine: &Machine, ledger: &Ledger, target: Target) -> Result<Self> {
        let mut after = ledger.clone();
        for entry in after.entries.iter_mut().filter(|entry| entry.target == target) {
            entry.applied_at = crate::clock::now_rfc3339();
        }
        let (rules, site, note) = (ledger.rules(target), ledger.site(target), ledger.note(target));
        let steps = machine.steps(target, &[], &rules, site, &note)?;
        let rollback = machine.steps(target, &rules, &[], site, &note)?;
        Ok(Change { target, steps, rollback, ledger: after })
    }

    /// Takes the rules of an incident off a target.
    pub fn undo(machine: &Machine, ledger: &Ledger, entry: &Entry) -> Result<Self> {
        let mut after = ledger.clone();
        after.entries.retain(|e| !(e.target == entry.target && e.incident_id == entry.incident_id));
        Self::between(machine, entry.target, ledger, after)
    }

    fn between(machine: &Machine, target: Target, before: &Ledger, after: Ledger) -> Result<Self> {
        let (old, new) = (before.rules(target), after.rules(target));
        let mut steps =
            machine.steps(target, &old, &new, after.site(target), &after.note(target))?;
        let rollback =
            machine.steps(target, &new, &old, before.site(target), &before.note(target))?;
        if let Some(token) = &after.pf_token
            && target == Target::Pf
            && new.is_empty()
        {
            let command = ["pfctl", "-X", token].map(String::from).to_vec();
            steps.push(Step::Run {
                command: machine.elevate(command),
                input: None,
                optional: true,
            });
        }
        Ok(Change { target, steps, rollback, ledger: after })
    }

    /// Runs every step. After a failure everything is as it was before.
    pub async fn run(mut self, mut on_step: impl FnMut(&Step)) -> Result<Ledger> {
        for step in &self.steps {
            on_step(step);
            match execute(step).await {
                Ok(output) => {
                    if let Some(token) = pf_token(step, &output) {
                        self.ledger.pf_token = Some(token);
                    }
                }
                Err(error) => {
                    let mut restored = true;
                    for step in &self.rollback {
                        restored &= execute(step).await.is_ok();
                    }
                    let what = format!("{} did not work, {error:#}", step.title());
                    return Err(match restored {
                        true => fail(what).fix("Nothing changed. The previous rules are back in place"),
                        false => fail(what)
                            .fix("The previous rules could not be restored either, check the setup by hand"),
                    }
                    .into());
                }
            }
        }
        if self.ledger.rules(Target::Pf).is_empty() {
            self.ledger.pf_token = None;
        }
        self.ledger.save()?;
        Ok(self.ledger)
    }

    /// Asks for the password once, before anything runs.
    pub async fn authorise(&self) -> Result<()> {
        if cfg!(windows) {
            if !is_root().await {
                return Err(fail("Changing the Windows firewall needs administrator rights")
                    .fix("Open the terminal with \"Run as administrator\" and repeat the command")
                    .into());
            }
            return Ok(());
        }
        let needs_sudo = |step: &Step| match step {
            Step::Write { sudo, .. } => *sudo,
            Step::Run { command, .. } => command.first().is_some_and(|c| c == "sudo"),
        };
        if !self.steps.iter().any(needs_sudo) {
            return Ok(());
        }
        let status = tokio::process::Command::new("sudo").arg("-v").status().await;
        match status {
            Ok(status) if status.success() => Ok(()),
            _ => Err(fail("This needs root rights, and sudo did not grant them")
                .fix("Run the command again as root")
                .into()),
        }
    }
}

fn pf_token(step: &Step, output: &str) -> Option<String> {
    let Step::Run { command, .. } = step else { return None };
    if !command.iter().any(|word| word == "-E") {
        return None;
    }
    let token = output.lines().find_map(|line| line.split_once("Token :"))?.1.trim();
    token.bytes().all(|b| b.is_ascii_digit()).then(|| token.to_owned())
}

async fn execute(step: &Step) -> Result<String> {
    match step {
        Step::Write { path, content: Some(content), sudo: false } => {
            write_public(path, content)?;
            Ok(String::new())
        }
        Step::Write { path, content: None, sudo: false } => match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(String::new()),
        },
        Step::Write { path, content, sudo: true } => {
            let path = path.to_string_lossy().into_owned();
            match content {
                Some(content) => {
                    // `tee` takes the text from standard input, so there is no
                    // temporary file that something else could swap.
                    let command = ["sudo", "tee", &path].map(String::from);
                    run(&command, Some(content)).await?;
                    run(&["sudo", "chmod", "644", &path].map(String::from), None).await
                }
                None => run(&["sudo", "rm", "-f", &path].map(String::from), None).await,
            }
        }
        Step::Run { command, input, optional } => match run(command, input.as_deref()).await {
            Err(_) if *optional => Ok(String::new()),
            result => result,
        },
    }
}

async fn run(command: &[String], input: Option<&str>) -> Result<String> {
    let (program, args) = command.split_first().context("empty command")?;
    let mut process = process::command(program);
    process.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        process.stdin(Stdio::piped());
    }
    let work = async {
        let mut child = process.spawn().with_context(|| format!("could not start {program}"))?;
        if let Some((mut stdin, input)) = child.stdin.take().zip(input) {
            stdin.write_all(input.as_bytes()).await?;
        }
        anyhow::Ok(child.wait_with_output().await?)
    };
    let output = timeout(STEP_LIMIT, work).await.context("it did not finish")??;
    let text = String::from_utf8_lossy(&output.stderr) + String::from_utf8_lossy(&output.stdout);
    if output.status.success() {
        return Ok(text.into_owned());
    }
    // nginx puts the reason first and a summary last.
    let reason = text.lines().map(|line| clean(line, 300)).find(|line| !line.is_empty());
    bail!("{}", reason.unwrap_or_else(|| output.status.to_string()))
}

/// Web servers read their configuration as another user, so it is not private.
fn write_public(path: &Path, content: &str) -> Result<()> {
    let temp = path.with_extension("cavalry-tmp");
    let written = fs::write(&temp, content).and_then(|()| fs::rename(&temp, path));
    written
        .inspect_err(|_| _ = fs::remove_file(&temp))
        .with_context(|| format!("could not write {}", path.display()))
}

impl Nginx {
    async fn detect(conf: Option<&Path>, is_root: bool) -> Option<Result<Self>> {
        const PROGRAMS: [&str; 7] = [
            "nginx",
            "/usr/sbin/nginx",
            "/usr/local/sbin/nginx",
            "/usr/local/nginx/sbin/nginx",
            "/opt/homebrew/bin/nginx",
            "/usr/local/bin/nginx",
            r"C:\nginx\nginx.exe",
        ];
        for program in PROGRAMS {
            let Ok(output) = process::output(program, &["-V"], Duration::from_secs(5)).await else {
                continue;
            };
            let build = String::from_utf8_lossy(&output.stderr).into_owned();
            let file = conf.map(Path::to_owned).or_else(|| conf_path(&build))?;
            return Some(Self::at(program, &file, conf.is_some(), is_root));
        }
        None
    }

    /// Finds the folder that `file` includes into its `http` block.
    pub fn at(program: &str, conf: &Path, is_custom: bool, is_root: bool) -> Result<Self> {
        let shown = conf.display();
        let text = fs::read_to_string(conf).with_context(|| format!("could not read {shown}"))?;
        let base = conf.parent().unwrap_or(Path::new("."));
        let folder = included_folder(&text, base).with_context(|| {
            format!("{shown} has no folder for extra files, add `include conf.d/*.conf;` to its http block")
        })?;
        let file = folder.join("cavalry.conf");
        let folders = [base.to_owned(), base.join("sites-enabled"), folder.clone()];
        let is_wired = folders.iter().any(|dir| mentions_block(dir, &file));
        Ok(Nginx {
            program: program.into(),
            conf: is_custom.then(|| conf.to_owned()),
            sudo: !is_root && !is_writable(&folder),
            file,
            is_wired,
        })
    }

    fn command(&self, args: &[&str]) -> Vec<String> {
        let sudo = self.sudo.then(|| "sudo".to_owned());
        let conf = self.conf.iter().flat_map(|c| ["-c".into(), c.to_string_lossy().into_owned()]);
        sudo.into_iter()
            .chain([self.program.clone()])
            .chain(conf)
            .chain(args.iter().map(|a| a.to_string()))
            .collect()
    }
}

/// Reads `--conf-path=` from the output of `nginx -V`.
fn conf_path(build: &str) -> Option<PathBuf> {
    let argument = |name: &str| {
        build.split_whitespace().find_map(|word| word.strip_prefix(name)).map(PathBuf::from)
    };
    argument("--conf-path=").or_else(|| Some(argument("--prefix=")?.join("conf/nginx.conf")))
}

fn included_folder(conf: &str, base: &Path) -> Option<PathBuf> {
    const KNOWN: [&str; 5] = ["conf.d", "http.d", "servers", "vhosts.d", "sites-enabled"];
    let without_comments: Vec<&str> = conf.lines().filter_map(|l| l.split('#').next()).collect();
    let folders: Vec<PathBuf> = without_comments
        .join("\n")
        .split([';', '{', '}'])
        .filter_map(|directive| directive.trim().strip_prefix("include"))
        .filter_map(|pattern| pattern.trim().trim_matches(['"', '\'']).rsplit_once('/'))
        .filter(|(_, files)| ["*.conf", "*"].contains(files))
        .map(|(folder, _)| base.join(folder))
        .collect();
    let by_name = |name: &str| folders.iter().find(|f| f.ends_with(name) && f.is_dir());
    KNOWN.into_iter().find_map(by_name).cloned()
}

fn mentions_block(folder: &Path, except: &Path) -> bool {
    let Ok(entries) = fs::read_dir(folder) else { return false };
    entries.flatten().map(|e| e.path()).filter(|p| p != except && p.is_file()).any(|path| {
        fs::read_to_string(path).is_ok_and(|text| {
            text.lines()
                .any(|line| !line.trim_start().starts_with('#') && line.contains("$cavalry_block"))
        })
    })
}

#[cfg(unix)]
fn is_writable(folder: &Path) -> bool {
    rustix::fs::access(folder, rustix::fs::Access::WRITE_OK).is_ok()
}

#[cfg(not(unix))]
fn is_writable(_: &Path) -> bool {
    true
}

#[cfg(unix)]
pub async fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// An elevated process has a high integrity level. The name of the group is
/// translated on every system, its identifier is not.
#[cfg(not(unix))]
pub async fn is_root() -> bool {
    let groups = process::read("whoami", &["/groups"]).await.unwrap_or_default();
    ["S-1-16-12288", "S-1-16-16384"].iter().any(|level| groups.contains(level))
}

async fn host_firewall() -> Option<Target> {
    match std::env::consts::OS {
        "macos" => Some(Target::Pf),
        "windows" => Some(Target::Windows),
        _ => {
            // Reading the state of ufw needs root, its settings file does not.
            let settings = fs::read_to_string("/etc/ufw/ufw.conf").unwrap_or_default();
            if settings.lines().any(|line| line.trim() == "ENABLED=yes") {
                return Some(Target::Ufw);
            }
            let found = ["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"];
            found.iter().any(|p| Path::new(p).exists()).then_some(Target::Iptables)
        }
    }
}

fn forwards() -> bool {
    let setting = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
    setting.trim() == "1"
}

fn has_ipv6(firewall: Option<Target>) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    let settings = || fs::read_to_string("/etc/default/ufw").unwrap_or_default();
    Path::new("/proc/sys/net/ipv6").exists()
        && (firewall != Some(Target::Ufw) || settings().lines().any(|l| l.trim() == "IPV6=yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Action {
        Action::block_ip(text.parse().unwrap())
    }

    fn id(text: &str) -> IncidentId {
        IncidentId::try_from(format!("cav-20261222-{text}")).unwrap()
    }

    fn machine(is_root: bool) -> Machine {
        Machine {
            nginx: None,
            nginx_problem: None,
            firewall: Some(Target::Ufw),
            has_ipv6: true,
            forwards: false,
            is_root,
        }
    }

    fn titles(change: &Change) -> Vec<String> {
        change.steps.iter().map(Step::title).collect()
    }

    #[cfg(unix)]
    fn finished(change: Change) -> Ledger {
        change.ledger
    }

    /// Windows has no sudo, so the commands look different there.
    #[cfg(unix)]
    #[test]
    fn only_new_addresses_are_added_and_only_unused_ones_removed() {
        let machine = machine(false);
        let site = Site::default();
        let ledger = Ledger::default();
        let first = [ip("203.0.113.7"), ip("203.0.113.8")];
        let change =
            Change::apply(&machine, &ledger, Target::Ufw, &id("aaaaaa"), &first, site).unwrap();
        assert_eq!(
            titles(&change),
            [
                "Run sudo ufw prepend deny from 203.0.113.7 comment cavalry",
                "Run sudo ufw prepend deny from 203.0.113.8 comment cavalry",
            ]
        );

        let ledger = finished(change);
        let second = [ip("203.0.113.8"), ip("203.0.113.9")];
        let change =
            Change::apply(&machine, &ledger, Target::Ufw, &id("bbbbbb"), &second, site).unwrap();
        assert_eq!(titles(&change), ["Run sudo ufw prepend deny from 203.0.113.9 comment cavalry"]);

        let ledger = finished(change);
        let change = Change::undo(&machine, &ledger, &ledger.entries[0]).unwrap();
        assert_eq!(
            titles(&change),
            ["Run sudo ufw delete deny from 203.0.113.7"],
            "8 is still used"
        );
        assert_eq!(finished(change).entries.len(), 1);
    }

    #[test]
    fn a_firewall_does_not_get_rules_it_cannot_express() {
        let limit = Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 };
        let change = Change::apply(
            &machine(true),
            &Ledger::default(),
            Target::Iptables,
            &id("aaaaaa"),
            &[limit, ip("2001:db8::1")],
            Site::default(),
        )
        .unwrap();
        assert_eq!(
            titles(&change),
            ["Run ip6tables -I INPUT -s 2001:db8::1 -m comment --comment cavalry -j DROP"]
        );
        assert_eq!(change.ledger.entries[0].rules, [ip("2001:db8::1")]);
    }

    /// Windows has no sudo, so the commands look different there.
    #[cfg(unix)]
    #[test]
    fn the_macos_firewall_is_switched_on_and_off_once() {
        let machine = machine(false);
        let site = Site::default();
        let add = |ledger: &Ledger, name: &str, address: &str| {
            Change::apply(&machine, ledger, Target::Pf, &id(name), &[ip(address)], site).unwrap()
        };
        let first = add(&Ledger::default(), "aaaaaa", "203.0.113.7");
        assert_eq!(titles(&first)[1], "Run sudo pfctl -E");
        assert_eq!(
            pf_token(&first.steps[1], "pf enabled\nToken : 1234\n").as_deref(),
            Some("1234")
        );
        let mut ledger = finished(first);
        ledger.pf_token = Some("1234".into());

        let second = add(&ledger, "bbbbbb", "203.0.113.8");
        assert_eq!(second.steps.len(), 1);
        assert!(second.steps[0].body().unwrap().contains("{ 203.0.113.7, 203.0.113.8 }"));

        let mut ledger = finished(second);
        for _ in 0..2 {
            let change = Change::undo(&machine, &ledger, &ledger.entries[0].clone()).unwrap();
            let is_last = ledger.entries.len() == 1;
            assert_eq!(titles(&change).contains(&"Run sudo pfctl -X 1234".into()), is_last);
            ledger = finished(change);
        }
    }

    #[test]
    fn what_is_behind_this_machine_is_protected_too() {
        let mut machine = machine(true);
        (machine.firewall, machine.forwards) = (Some(Target::Iptables), true);
        let (ledger, rules) = (Ledger::default(), [ip("203.0.113.7")]);
        let site = Site::default();
        let change =
            Change::apply(&machine, &ledger, Target::Iptables, &id("aaaaaa"), &rules, site)
                .unwrap()
                .until("2026-12-23T00:00:00Z".into());
        let rule = "-s 203.0.113.7 -m comment --comment cavalry -j DROP";
        assert_eq!(
            titles(&change),
            [format!("Run iptables -I INPUT {rule}"), format!("Run iptables -I FORWARD {rule}")]
        );
        let ledger = change.ledger;
        assert!(ledger.entries[0].until.is_some());
        let again = Change::restore(&machine, &ledger, Target::Iptables).unwrap();
        assert_eq!(again.steps, change.steps, "after a restart of the machine");
        let undo = Change::undo(&machine, &ledger, &ledger.entries[0]).unwrap();
        assert_eq!(
            titles(&undo),
            [format!("Run iptables -D INPUT {rule}"), format!("Run iptables -D FORWARD {rule}")]
        );
    }

    #[test]
    fn rules_go_where_they_work() {
        let mut machine = machine(true);
        let stack = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let (direct, proxied) = (Site::default(), Site { behind_proxy: true, ..Site::default() });
        assert_eq!(machine.targets(&stack(&["apache"]), direct), [Target::Ufw]);
        assert_eq!(machine.targets(&stack(&["apache"]), proxied), [], "it would block the proxy");
        machine.nginx = Some(Nginx {
            program: "nginx".into(),
            conf: None,
            file: "/etc/nginx/conf.d/cavalry.conf".into(),
            sudo: false,
            is_wired: false,
        });
        assert_eq!(machine.targets(&stack(&["nginx"]), proxied), [Target::Nginx]);
        assert_eq!(
            machine.targets(&stack(&["nginx", "ssh"]), direct),
            [Target::Nginx, Target::Ufw]
        );
        assert_eq!(machine.targets(&stack(&["ssh"]), direct), [Target::Ufw]);
        let every = |site| machine.every_target(&stack(&["nginx"]), site);
        assert_eq!(every(direct), [Target::Nginx, Target::Ufw]);
        assert_eq!(every(proxied), [Target::Nginx], "it would block the proxy");
    }

    #[test]
    fn the_include_folder_is_found() {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["conf.d", "modules-enabled", "sites-enabled", "servers"] {
            fs::create_dir(dir.path().join(folder)).unwrap();
        }
        let debian = "include /etc/nginx/modules-enabled/*.conf;\nhttp {\n  include mime.types;\n  # include conf.x/*.conf;\n  include sites-enabled/*;\n  include conf.d/*.conf;\n}";
        assert_eq!(included_folder(debian, dir.path()), Some(dir.path().join("conf.d")));
        let homebrew = "http {\n    include servers/*;\n}";
        assert_eq!(included_folder(homebrew, dir.path()), Some(dir.path().join("servers")));
        let one_line =
            "http { include mime.types; include 'servers/*.conf'; server { listen 80; } }";
        assert_eq!(included_folder(one_line, dir.path()), Some(dir.path().join("servers")));
        assert_eq!(included_folder("http { include mime.types; }", dir.path()), None);
    }

    #[test]
    fn the_config_path_comes_from_the_build() {
        let build =
            "configure arguments: --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf";
        assert_eq!(conf_path(build), Some("/etc/nginx/nginx.conf".into()));
        assert_eq!(conf_path("arguments: --prefix=/opt/n"), Some("/opt/n/conf/nginx.conf".into()));
        assert_eq!(conf_path("nginx version: nginx/1.29"), None);
    }
}
