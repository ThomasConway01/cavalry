// Written by Thomas Conway
//! Signs a release, so that machines install it by themselves.
//!
//!     cargo run --example sign -- KEY_FILE FOLDER
//!
//! FOLDER has the bare programs of a release, such as `cavalry-linux-arm64`. This
//! adds `update.json`. The key never leaves the machine of whoever publishes.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use cavalry::crypto::{Keyring, Purpose};
use cavalry::update::{CURRENT, RELEASE_KEY, Release, file_name};
use data_encoding::HEXLOWER;
use ring::digest::{SHA256, digest};

const SYSTEMS: [&str; 5] =
    ["linux-x86_64", "linux-arm64", "macos-arm64", "macos-x86_64", "windows-x86_64"];

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key, folder] = args.as_slice() else {
        anyhow::bail!("usage: sign KEY_FILE FOLDER");
    };
    let seed = std::fs::read_to_string(key).with_context(|| format!("could not read {key}"))?;
    let keys = Keyring::from_seed(&seed, None)?;
    ensure!(keys.id().to_string() == RELEASE_KEY, "this is not the key that Cavalry trusts");

    let mut files = BTreeMap::new();
    for system in SYSTEMS {
        let path = Path::new(folder).join(file_name(system));
        let bytes =
            std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
        files.insert(system.to_owned(), HEXLOWER.encode(digest(&SHA256, &bytes).as_ref()));
    }
    let release = Release { version: CURRENT.into(), files };
    let signed = serde_json::to_string(&keys.sign(Purpose::Release, &release)?)?;
    std::fs::write(Path::new(folder).join("update.json"), signed)?;
    println!("Signed {CURRENT}");
    Ok(())
}
