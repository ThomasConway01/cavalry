// Written by Thomas Conway
//! Finds out what this machine can run: NVIDIA and AMD cards, Apple unified
//! memory, or plain RAM.

use std::path::Path;

use serde::Serialize;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

use crate::process;
use crate::text::clean;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    Nvidia,
    Amd,
    Apple,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Gpu {
    pub vendor: Vendor,
    pub name: String,
    /// Memory the GPU can use for models.
    pub memory_mib: u64,
    pub free_mib: Option<u64>,
    /// True when the GPU shares its memory with the CPU.
    pub unified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hardware {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpu: String,
    pub cores: usize,
    pub ram_mib: u64,
    pub gpus: Vec<Gpu>,
}

/// How large a model may be on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Budget {
    /// The size class, in gigabytes as printed on the box.
    pub tier_gb: u64,
    /// What a model may use, after leaving room for the system.
    pub usable_mib: u64,
}

/// Cards below this are display adapters, not compute devices.
const SMALLEST_GPU_MIB: u64 = 3 << 10;

impl Hardware {
    pub async fn detect() -> Self {
        let system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_memory(MemoryRefreshKind::nothing().with_ram())
                .with_cpu(CpuRefreshKind::nothing()),
        )
        .ok();
        let system = system.as_ref();
        // A container may be allowed less memory than the machine has.
        let limit = system.and_then(|s| s.cgroup_limits()).map_or(u64::MAX, |c| c.total_memory);
        let mut hardware = Hardware {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            cpu: system
                .and_then(|s| s.cpus().first())
                .map_or("unknown".into(), |cpu| clean(cpu.brand(), 80)),
            cores: std::thread::available_parallelism().map_or(1, |n| n.get()),
            ram_mib: system.map_or(0, |s| s.total_memory()).min(limit) >> 20,
            gpus: Vec::new(),
        };
        hardware.gpus = detect_gpus(&hardware).await;
        hardware
    }

    /// The size class decides which models are considered, and the usable memory
    /// decides which of them fit.
    pub fn budget(&self) -> Budget {
        match self.gpus.first() {
            Some(gpu) if gpu.unified => Budget {
                tier_gb: gpu.memory_mib >> 10,
                usable_mib: gpu.memory_mib.saturating_sub(512),
            },
            // Drivers report a little less than the advertised size, 12282 MiB
            // for a 12 GB card, so round. The desktop and other programs use
            // some of the card too, so leave 1.5 GB free.
            Some(_) => {
                let total: u64 = self.gpus.iter().map(|gpu| gpu.memory_mib).sum();
                Budget { tier_gb: (total + 512) >> 10, usable_mib: total.saturating_sub(1536) }
            }
            // A CPU can load bigger models, but not at a useful speed.
            None => {
                let usable_mib = (self.ram_mib / 2).min((8 << 10) - 256);
                Budget { tier_gb: usable_mib >> 10, usable_mib }
            }
        }
    }

    /// `NVIDIA GeForce RTX 4070 SUPER, 12 GB`.
    pub fn accelerator(&self) -> String {
        match self.gpus.as_slice() {
            [] => format!("none, using the CPU with {} GB RAM", self.ram_gb()),
            [gpu] if gpu.vendor == Vendor::Apple => {
                format!("{}, {} GB unified memory", gpu.name, self.ram_gb())
            }
            [gpu] => format!("{}, {} GB", gpu.name, (gpu.memory_mib + 512) >> 10),
            [gpu, ..] => {
                format!("{} x {}, {} GB in total", self.gpus.len(), gpu.name, self.budget().tier_gb)
            }
        }
    }

    pub fn ram_gb(&self) -> u64 {
        (self.ram_mib + 512) >> 10
    }
}

async fn detect_gpus(hardware: &Hardware) -> Vec<Gpu> {
    if hardware.os == "macos" {
        return apple(hardware).await.into_iter().collect();
    }
    let mut gpus = nvidia(hardware.ram_mib).await;
    if gpus.is_empty() {
        gpus = if hardware.os == "windows" {
            windows_registry().await
        } else {
            amd_sysfs(Path::new("/sys/class/drm"))
        };
    }
    gpus.retain(|gpu| gpu.memory_mib >= SMALLEST_GPU_MIB);
    gpus.sort_by_key(|gpu| std::cmp::Reverse(gpu.memory_mib));
    gpus
}

async fn nvidia(ram_mib: u64) -> Vec<Gpu> {
    const QUERY: [&str; 2] =
        ["--query-gpu=name,memory.total,memory.free", "--format=csv,noheader,nounits"];
    // The last entries cover WSL and older Windows drivers, which are often
    // missing from PATH.
    for program in [
        "nvidia-smi",
        "/usr/lib/wsl/lib/nvidia-smi",
        r"C:\Windows\System32\nvidia-smi.exe",
        r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe",
    ] {
        if let Some(text) = process::read(program, &QUERY).await {
            return parse_nvidia_smi(&text, ram_mib);
        }
    }
    Vec::new()
}

fn parse_nvidia_smi(text: &str, ram_mib: u64) -> Vec<Gpu> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.rsplitn(3, ',').map(str::trim);
            let (free, total, name) = (fields.next()?, fields.next()?, fields.next()?);
            // Boards with memory shared between CPU and GPU report [N/A].
            let unified = total.contains("N/A");
            let memory_mib = if unified { ram_mib * 3 / 4 } else { total.parse().ok()? };
            Some(Gpu {
                vendor: Vendor::Nvidia,
                name: clean(name, 80),
                memory_mib,
                free_mib: free.parse().ok(),
                unified,
            })
        })
        .collect()
}

/// Apple Silicon shares its memory. macOS lets the GPU use about two thirds of
/// it on smaller machines and three quarters on larger ones.
async fn apple(hardware: &Hardware) -> Option<Gpu> {
    let query = "machdep.cpu.brand_string";
    let (chip, ram_mib) = match process::read("sysctl", &["-n", query, "hw.memsize"]).await {
        Some(text) => parse_sysctl(&text)?,
        None => {
            let text = process::read("system_profiler", &["SPHardwareDataType"]).await?;
            parse_system_profiler(&text)?
        }
    };
    if !chip.starts_with("Apple") {
        return None; // Ollama uses only the CPU on Intel Macs
    }
    let raised = process::read("sysctl", &["-n", "iogpu.wired_limit_mb"]).await;
    let raised = raised.and_then(|text| text.trim().parse().ok()).filter(|limit| *limit > 0);
    let default = unified_limit(ram_mib.max(hardware.ram_mib));
    Some(Gpu {
        vendor: Vendor::Apple,
        name: chip,
        memory_mib: raised.unwrap_or(default),
        free_mib: None,
        unified: true,
    })
}

fn unified_limit(ram_mib: u64) -> u64 {
    if ram_mib <= 36 << 10 { ram_mib * 2 / 3 } else { ram_mib * 3 / 4 }
}

fn parse_sysctl(text: &str) -> Option<(String, u64)> {
    let mut lines = text.lines();
    let chip = clean(lines.next()?, 80);
    let bytes: u64 = lines.next()?.trim().parse().ok()?;
    Some((chip, bytes >> 20))
}

fn parse_system_profiler(text: &str) -> Option<(String, u64)> {
    let value = |names: &[&str]| {
        text.lines()
            .filter_map(|line| line.trim().split_once(": "))
            .find_map(|(name, value)| names.contains(&name).then(|| clean(value, 80)))
    };
    let chip = value(&["Chip", "Processor Name"])?;
    let memory = value(&["Memory"])?;
    let (amount, unit) = memory.split_once(' ')?;
    let gb: u64 = amount.parse().ok()?;
    Some((chip, gb << if unit == "TB" { 20 } else { 10 }))
}

fn amd_sysfs(drm: &Path) -> Vec<Gpu> {
    let Ok(entries) = std::fs::read_dir(drm) else { return Vec::new() };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let digits = name.to_str().and_then(|n| n.strip_prefix("card")).unwrap_or_default();
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        })
        .filter_map(|entry| {
            let read = |file: &str| {
                let text = std::fs::read_to_string(entry.path().join("device").join(file)).ok()?;
                Some(text.trim().to_owned()).filter(|t| !t.is_empty())
            };
            if read("vendor")? != "0x1002" {
                return None;
            }
            let bytes = |file: &str| read(file)?.parse::<u64>().ok();
            let total = bytes("mem_info_vram_total")?;
            Some(Gpu {
                vendor: Vendor::Amd,
                name: read("product_name").map_or("AMD GPU".into(), |n| clean(&n, 80)),
                memory_mib: total >> 20,
                free_mib: bytes("mem_info_vram_used").map(|used| total.saturating_sub(used) >> 20),
                unified: false,
            })
        })
        .collect()
}

/// Every Windows display driver writes its memory size to the registry.
async fn windows_registry() -> Vec<Gpu> {
    const CLASS: &str =
        r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let query = |value: &'static str| async move {
        process::read("reg", &["query", CLASS, "/s", "/v", value]).await.unwrap_or_default()
    };
    let (sizes, names) =
        tokio::join!(query("HardwareInformation.qwMemorySize"), query("DriverDesc"));
    parse_registry(&sizes, &names)
}

fn parse_registry(sizes: &str, names: &str) -> Vec<Gpu> {
    fn values(text: &str) -> impl Iterator<Item = (&str, &str)> {
        let mut key = "";
        text.lines().filter_map(move |line| {
            if line.starts_with("HKEY") {
                key = line.trim();
                return None;
            }
            let (_, value) = line.split_once("REG_")?;
            Some((key, value.split_once(char::is_whitespace)?.1.trim()))
        })
    }
    let mut gpus: Vec<Gpu> = Vec::new();
    for (key, size) in values(sizes) {
        let Some(name) = values(names).find(|(k, _)| *k == key).map(|(_, name)| clean(name, 80))
        else {
            continue;
        };
        let bytes = u64::from_str_radix(size.trim_start_matches("0x"), 16).unwrap_or_default();
        let lower = name.to_lowercase();
        let vendor = match () {
            () if lower.contains("nvidia") => Vendor::Nvidia,
            () if lower.contains("amd") || lower.contains("radeon") => Vendor::Amd,
            () => continue, // Ollama cannot use it
        };
        // Old driver entries stay behind, so the same card can appear twice.
        if !gpus.iter().any(|gpu| gpu.name == name && gpu.memory_mib == bytes >> 20) {
            gpus.push(Gpu {
                vendor,
                name,
                memory_mib: bytes >> 20,
                free_mib: None,
                unified: false,
            });
        }
    }
    gpus
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn machine(ram_gb: u64, gpus: &[(Vendor, u64)]) -> Hardware {
        Hardware {
            os: "linux",
            arch: "x86_64",
            cpu: "Test CPU".into(),
            cores: 8,
            ram_mib: ram_gb << 10,
            gpus: gpus
                .iter()
                .map(|(vendor, memory_mib)| Gpu {
                    vendor: *vendor,
                    name: "Test GPU".into(),
                    memory_mib: *memory_mib,
                    free_mib: None,
                    unified: *vendor == Vendor::Apple,
                })
                .collect(),
        }
    }

    #[test]
    fn nvidia_smi_output() {
        let text = "NVIDIA GeForce RTX 4070 SUPER, 12282, 10871\nTesla T4, 15360, 15356\n";
        let gpus = parse_nvidia_smi(text, 0);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].name, "NVIDIA GeForce RTX 4070 SUPER");
        assert_eq!((gpus[0].memory_mib, gpus[0].free_mib), (12282, Some(10871)));
        assert!(
            parse_nvidia_smi("NVIDIA-SMI has failed because it couldn't communicate", 0).is_empty()
        );

        let shared = parse_nvidia_smi("NVIDIA GB10, [N/A], [N/A]", 128 << 10);
        assert!(shared[0].unified && shared[0].memory_mib == 96 << 10);
    }

    #[test]
    fn apple_output() {
        assert_eq!(
            parse_sysctl("Apple M3 Max\n68719476736\n"),
            Some(("Apple M3 Max".into(), 64 << 10))
        );
        let text = "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Pro\n      Chip: Apple M2\n      Memory: 16 GB\n";
        assert_eq!(parse_system_profiler(text), Some(("Apple M2".into(), 16 << 10)));
        assert_eq!(parse_system_profiler("nothing useful"), None);
    }

    #[test]
    fn windows_registry_output() {
        let key = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\";
        let sizes = format!(
            "\r\n{key}0000\r\n    HardwareInformation.qwMemorySize    REG_QWORD    0x5ff000000\r\n\r\n{key}0001\r\n    HardwareInformation.qwMemorySize    REG_QWORD    0x8000000\r\n\r\nEnd of search: 2 match(es) found.\r\n"
        );
        let names = format!(
            "\r\n{key}0000\r\n    DriverDesc    REG_SZ    AMD Radeon RX 7900 XTX\r\n\r\n{key}0001\r\n    DriverDesc    REG_SZ    Intel(R) UHD Graphics 770\r\n"
        );
        let gpus = parse_registry(&sizes, &names);
        assert_eq!(gpus.len(), 1);
        assert_eq!((gpus[0].name.as_str(), gpus[0].memory_mib), ("AMD Radeon RX 7900 XTX", 24560));
    }

    #[test]
    fn amd_cards_on_linux() {
        let dir = tempfile::tempdir().unwrap();
        for (card, vendor, bytes) in [
            ("card0", "0x8086", "0"),
            ("card1", "0x1002", "17163091968"),
            ("card1-DP-1", "0x1002", "1"),
        ] {
            let device = dir.path().join(card).join("device");
            std::fs::create_dir_all(&device).unwrap();
            std::fs::write(device.join("vendor"), vendor).unwrap();
            std::fs::write(device.join("mem_info_vram_total"), bytes).unwrap();
        }
        let gpus = amd_sysfs(dir.path());
        assert_eq!(gpus.len(), 1);
        assert_eq!((gpus[0].memory_mib, gpus[0].vendor), (16368, Vendor::Amd));
    }

    #[test]
    fn budgets_leave_room_for_the_system() {
        let tier = |hardware: Hardware| hardware.budget().tier_gb;
        assert_eq!(tier(machine(32, &[(Vendor::Nvidia, 12282)])), 12);
        assert_eq!(tier(machine(32, &[(Vendor::Nvidia, 8188)])), 8);
        assert_eq!(tier(machine(64, &[(Vendor::Nvidia, 24564)])), 24);
        assert_eq!(tier(machine(64, &[(Vendor::Nvidia, 12288), (Vendor::Nvidia, 12288)])), 24);
        assert!(tier(machine(128, &[])) < 8, "a CPU stays in the smallest tier");
        assert_eq!(machine(8, &[]).budget().usable_mib, 4096);

        let mac = |ram: u64| machine(ram, &[(Vendor::Apple, unified_limit(ram << 10))]);
        assert_eq!(tier(mac(16)), 10);
        assert_eq!(tier(mac(24)), 16);
        assert_eq!(tier(mac(64)), 48);
        assert!(mac(16).budget().usable_mib < 11 << 10);
    }
}
