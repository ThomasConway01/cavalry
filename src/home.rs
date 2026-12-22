// Written by Thomas Conway
//! Everything Cavalry stores lives in one folder: `~/.cavalry` on every
//! platform, or wherever `CAVALRY_HOME` points.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

#[derive(Clone, Debug)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    pub fn locate() -> Result<Self> {
        let system = Home::system();
        let root = match std::env::var_os("CAVALRY_HOME").filter(|v| !v.is_empty()) {
            Some(path) => PathBuf::from(path),
            // Only root can see this file, and then the rules on this machine
            // are the ones of auto mode.
            None if system.auto().exists() => return Ok(system),
            None => std::env::home_dir()
                .context("could not find your home folder, set CAVALRY_HOME")?
                .join(".cavalry"),
        };
        Ok(Home { root })
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Home { root: root.into() }
    }

    /// The folder of auto mode. It belongs to the system, not to a person.
    pub fn system() -> Self {
        Home::at(if cfg!(windows) {
            r"C:\Windows\System32\config\systemprofile\.cavalry"
        } else if cfg!(target_os = "macos") {
            "/Library/Application Support/Cavalry/data"
        } else {
            "/var/lib/cavalry"
        })
    }

    pub fn is_system(&self) -> bool {
        self.root == Home::system().root
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn identity(&self) -> PathBuf {
        self.root.join("node.key")
    }

    /// The relay has a key of its own, so a machine can be both.
    pub fn relay_identity(&self) -> PathBuf {
        self.root.join("relay.key")
    }

    /// How many attacks were defended through the relay on this machine.
    pub fn relay_stats(&self) -> PathBuf {
        self.root.join("relay-stats.json")
    }

    pub fn models(&self) -> PathBuf {
        self.root.join("models.json")
    }

    pub fn known_relays(&self) -> PathBuf {
        self.root.join("known_relays.json")
    }

    pub fn incidents(&self) -> PathBuf {
        self.root.join("incidents")
    }

    /// The rules that are active on this machine.
    pub fn applied(&self) -> PathBuf {
        self.root.join("applied.json")
    }

    /// The relay and the secret from the last `join`.
    pub fn swarm(&self) -> PathBuf {
        self.root.join("swarm.json")
    }

    /// Exists while auto mode is on.
    pub fn auto(&self) -> PathBuf {
        self.root.join("auto.json")
    }

    /// The bot that auto mode writes to its person with.
    pub fn telegram(&self) -> PathBuf {
        self.root.join("telegram.json")
    }

    /// Records of background processes.
    pub fn run(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }
}

/// Creates a folder that only the current user can read.
pub fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("could not create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("could not protect {}", path.display()))?;
    }
    Ok(())
}

/// Writes a file that only the current user can read. The write goes through a
/// temporary file and a rename, so a crash never leaves half a file behind.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("the path has no parent folder")?;
    if !dir.exists() {
        create_private_dir(dir)?;
    }
    let mut name = path.file_name().context("the path has no file name")?.to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let temp = path.with_file_name(name);

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    written
        .and_then(|()| fs::rename(&temp, path))
        .inspect_err(|_| _ = fs::remove_file(&temp))
        .with_context(|| format!("could not write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_replaced_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("secret");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
