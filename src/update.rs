// Written by Thomas Conway
//! Replaces this program with a newer release.
//!
//! Every release comes with a list of its files, signed with a key that is not
//! on GitHub. Someone who takes over the account there can publish files, but no
//! machine installs them. The version is part of what is signed, so an old
//! release cannot be passed off as a new one.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use data_encoding::HEXLOWER;
use reqwest::Client;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::crypto::{NodeId, Purpose, Signed};
use crate::process;

/// Only what this key signed gets installed.
pub const RELEASE_KEY: &str = "71ad328cbd29818155cbce422b322aa9254ed82c78529d91118a2bc6a06518fd";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const RELEASES: &str = "https://github.com/ThomasConway01/cavalry/releases";

const LIST_LIMIT: usize = 64 << 10;
const PROGRAM_LIMIT: usize = 64 << 20;

/// What a release consists of. Signed as a whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    /// The SHA-256 of the program for each system.
    pub files: BTreeMap<String, String>,
}

/// True for the programs in a release. A copy that somebody built stays as it is.
pub fn is_official() -> bool {
    option_env!("CAVALRY_OFFICIAL_BUILD").is_some() && system().is_some()
}

/// The name of this system in a release.
pub fn system() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "aarch64") => Some("macos-arm64"),
        ("macos", "x86_64") => Some("macos-x86_64"),
        ("windows", "x86_64") => Some("windows-x86_64"),
        _ => None,
    }
}

/// The name of the bare program in a release.
pub fn file_name(system: &str) -> String {
    let ending = if system.starts_with("windows") { ".exe" } else { "" };
    format!("cavalry-{system}{ending}")
}

/// Where this program is, or was before another Cavalry replaced it.
pub fn program() -> Result<PathBuf> {
    let path = std::env::current_exe().context("could not find the program itself")?;
    #[cfg(target_os = "linux")]
    let path = without_mark(path);
    // A link stays a link, and the file behind it is replaced.
    #[cfg(unix)]
    let path = path.canonicalize()?;
    Ok(path)
}

/// Linux adds this to the path of a program whose file was replaced.
#[cfg(any(target_os = "linux", test))]
fn without_mark(path: PathBuf) -> PathBuf {
    let kept = path.to_str().and_then(|text| text.strip_suffix(" (deleted)")).map(PathBuf::from);
    kept.unwrap_or(path)
}

fn parts(version: &str) -> Option<[u64; 3]> {
    let numbers: Vec<u64> =
        version.split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
    numbers.try_into().ok()
}

pub fn is_newer(version: &str, than: &str) -> bool {
    matches!((parts(version), parts(than)), (Some(new), Some(old)) if new > old)
}

/// Reads a signed list, and refuses one from anybody else.
fn read(text: &str, key: NodeId) -> Result<Release> {
    let signed: Signed = serde_json::from_str(text).context("the list of files is damaged")?;
    if signed.signer != key {
        bail!("the release is signed with a key that this program does not know");
    }
    let release: Release = signed.read(Purpose::Release)?;
    // The version becomes part of an address.
    if parts(&release.version).is_none() {
        bail!("the release has no proper version");
    }
    Ok(release)
}

pub struct Updater {
    http: Client,
    source: String,
}

impl Updater {
    pub fn new() -> Result<Self> {
        let source = std::env::var("CAVALRY_UPDATES").unwrap_or_else(|_| RELEASES.into());
        let http = Client::builder()
            .tls_backend_preconfigured(crate::link::tls_config()?.as_ref().clone())
            .user_agent("cavalry")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            .build()?;
        Ok(Updater { http, source: source.trim_end_matches('/').to_owned() })
    }

    /// The newest release, if it is newer than this program.
    pub async fn look(&self) -> Result<Option<Release>> {
        let list = self.fetch("latest/download/update.json", LIST_LIMIT).await?;
        let release = read(std::str::from_utf8(&list)?, RELEASE_KEY.parse()?)?;
        Ok(is_newer(&release.version, CURRENT).then_some(release))
    }

    /// Puts a release in the place of `program`.
    pub async fn install(&self, release: &Release, program: &Path) -> Result<()> {
        // Another Cavalry on this machine may have been faster.
        if runs_as(program, &release.version).await {
            return Ok(());
        }
        let system = system().context("there is no release for this system")?;
        let expected = release.files.get(system).context("the release lacks this system")?;
        let path = format!("download/v{}/{}", release.version, file_name(system));
        let bytes = self.fetch(&path, PROGRAM_LIMIT).await?;
        if HEXLOWER.encode(digest(&SHA256, &bytes).as_ref()) != *expected {
            bail!("the download does not match its checksum, nothing was installed");
        }
        replace(program, &bytes, &release.version).await
    }

    async fn fetch(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let url = format!("{}/{path}", self.source);
        let mut response = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|response| response.error_for_status())
            .with_context(|| format!("could not download {url}"))?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > limit {
                bail!("{url} is larger than it should be");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

/// True if a program starts on this machine and says that it is this version.
async fn runs_as(program: &Path, version: &str) -> bool {
    let program = program.to_string_lossy();
    let answer = process::output(&program, &["--version"], Duration::from_secs(20)).await;
    answer.is_ok_and(|answer| {
        String::from_utf8_lossy(&answer.stdout).trim() == format!("cavalry {version}")
    })
}

/// Tries the new program first. One that does not start never takes the place of
/// one that does.
async fn replace(program: &Path, bytes: &[u8], version: &str) -> Result<()> {
    let folder = program.parent().context("the program is in no folder")?;
    let ending = if cfg!(windows) { ".exe" } else { "" };
    let fresh = folder.join(format!(".cavalry-{}{ending}", std::process::id()));
    let result = async {
        write_program(&fresh, bytes, program)
            .with_context(|| format!("could not write to {}", folder.display()))?;
        if !runs_as(&fresh, version).await {
            bail!("the new version does not start on this machine, so the old one stays");
        }
        swap(&fresh, program).with_context(|| format!("could not replace {}", program.display()))
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&fresh);
    }
    result
}

fn write_program(path: &Path, bytes: &[u8], like: &Path) -> Result<()> {
    let _ = fs::remove_file(path);
    let mut file = File::options().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::metadata(like)?.permissions())?;
    Ok(file.sync_all()?)
}

#[cfg(unix)]
fn swap(fresh: &Path, program: &Path) -> std::io::Result<()> {
    fs::rename(fresh, program)
}

/// Windows does not let go of the file of a running program, but it can be renamed.
#[cfg(windows)]
fn swap(fresh: &Path, program: &Path) -> std::io::Result<()> {
    let old = program.with_extension(format!("{}.old", std::process::id()));
    fs::rename(program, &old)?;
    fs::rename(fresh, program).inspect_err(|_| _ = fs::rename(&old, program))
}

/// Removes programs that were replaced and do not run any more.
pub fn tidy(program: &Path) {
    let (Some(folder), Some(name)) = (program.parent(), program.file_stem()) else { return };
    let start = format!("{}.", name.to_string_lossy());
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let number = name.strip_prefix(&start).and_then(|rest| rest.strip_suffix(".old"));
        if number.is_some_and(|number| number.parse::<u32>().is_ok()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keyring;

    fn release(version: &str) -> Release {
        Release { version: version.into(), files: BTreeMap::new() }
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(is_newer("1.10.0", "1.9.9") && is_newer("2.0.0", "1.99.0"));
        assert!(!is_newer("1.1.0", "1.1.0") && !is_newer("1.0.9", "1.1.0"));
        for odd in ["", "1", "1.2", "1.2.3.4", "1.2.x", "v1.2.3", "../../1.2.3"] {
            assert!(!is_newer(odd, "0.0.1"), "{odd}");
        }
    }

    #[test]
    fn only_the_release_key_can_publish() {
        let (ours, theirs) = (Keyring::generate(None).unwrap(), Keyring::generate(None).unwrap());
        let text = |keys: &Keyring, purpose, version| {
            serde_json::to_string(&keys.sign(purpose, &release(version)).unwrap()).unwrap()
        };
        let good = text(&ours, Purpose::Release, "9.0.0");
        assert_eq!(read(&good, ours.id()).unwrap(), release("9.0.0"));
        assert!(read(&good.replace("9.0.0", "9.0.1"), ours.id()).is_err(), "it was changed");
        assert!(read(&text(&theirs, Purpose::Release, "9.0.0"), ours.id()).is_err());
        assert!(read(&text(&ours, Purpose::Incident, "9.0.0"), ours.id()).is_err());
        assert!(read(&text(&ours, Purpose::Release, "../9.0.0"), ours.id()).is_err());
    }

    #[test]
    fn a_replaced_program_still_finds_its_place() {
        for path in ["/usr/local/bin/cavalry", "/usr/local/bin/cavalry (deleted)"] {
            assert_eq!(without_mark(path.into()), Path::new("/usr/local/bin/cavalry"));
        }
    }

    #[test]
    fn the_release_key_is_a_key() {
        assert!(RELEASE_KEY.parse::<NodeId>().is_ok());
    }

    #[tokio::test]
    async fn a_program_that_does_not_start_replaces_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("cavalry.exe");
        fs::write(&program, "the old one").unwrap();
        assert!(replace(&program, b"no program at all", "9.0.0").await.is_err());
        assert_eq!(fs::read(&program).unwrap(), b"the old one");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "nothing is left behind");
    }

    #[test]
    fn only_replaced_programs_are_tidied_up() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["cavalry.exe", "cavalry.12.old", "cavalry.old", "cavalry.notes.old", "x.1.old"]
        {
            fs::write(dir.path().join(name), "x").unwrap();
        }
        tidy(&dir.path().join("cavalry.exe"));
        assert!(!dir.path().join("cavalry.12.old").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
    }
}
