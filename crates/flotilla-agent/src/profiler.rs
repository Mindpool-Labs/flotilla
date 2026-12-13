//! The hardware of the provider's machine, and the measured rate of its engine.
//!
//! The agent reports a [`CapabilityProfile`] when it registers. This module fills that profile
//! from the machine, so the owner does not have to state each number by hand.
//!
//! | source | what it gives |
//! |---|---|
//! | `sysctl` (macOS) | the memory, the processor name and the core count |
//! | `system_profiler SPDisplaysDataType -json` (macOS) | the name of the Apple silicon chip |
//! | `nvidia-smi` | the name and the memory of each NVIDIA accelerator |
//! | `rocm-smi`, then `/sys/class/drm` (Linux) | the name and the memory of each AMD accelerator |
//! | `/proc/meminfo`, `/proc/cpuinfo` (Linux) | the memory, the processor name and the core count |
//!
//! Each source has a parser that takes text and reads no file and runs no command, so each
//! parser is tested with recorded text. [`HardwareProfile::from_outputs`] joins the parsed
//! sources. [`detect_hardware`] reads the sources of this machine and calls it.
//!
//! [`probe_engine_tps`] runs one short chat job on the engine and measures the
//! prompt-processing rate and the generation rate.
//!
//! A source that is absent, or that gives text the parser does not know, gives no value. The
//! profile then holds a zero or a fallback, and detection never fails.
#![forbid(unsafe_code)]

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use flotilla_protocol::{CapabilityProfile, JobFailedReason, ModelId};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::backend::{BackendError, BackendEvent, BackendRequest, ChatMessage, InferenceBackend};

/// The PCI vendor number of AMD.
pub const AMD_PCI_VENDOR: u16 = 0x1002;

/// The most tokens the throughput probe asks the engine to generate.
pub const PROBE_MAX_TOKENS: u32 = 48;

/// The longest output the agent reads from one system command, in bytes.
const MAX_COMMAND_OUTPUT_BYTES: u64 = 1024 * 1024;

/// How long one system command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// The family of an accelerator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorKind {
    /// The graphics processor of an Apple silicon chip. It shares the memory of the machine.
    AppleSilicon,
    /// An NVIDIA accelerator.
    Nvidia,
    /// An AMD accelerator.
    Amd,
}

/// One accelerator of the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Accelerator {
    /// The family.
    pub kind: AcceleratorKind,
    /// The product name.
    pub name: String,
    /// The memory an engine can use on this accelerator, in MiB.
    pub memory_mb: u64,
}

/// What the machine has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareProfile {
    /// The operating system, for example `macos` or `linux`.
    pub os: String,
    /// The processor architecture, for example `aarch64` or `x86_64`.
    pub arch: String,
    /// The processor name, when the machine states it.
    pub cpu_model: Option<String>,
    /// The number of processor cores.
    pub cpu_cores: u32,
    /// The system memory, in MiB. It is 0 when the machine does not state it.
    pub memory_mb: u64,
    /// The accelerators. The list is empty for a machine that runs models on its processor.
    pub accelerators: Vec<Accelerator>,
}

/// A prompt-processing rate and a generation rate, in tokens per second.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RateEstimate {
    /// The prompt-processing rate.
    pub prefill_tps: f64,
    /// The generation rate.
    pub decode_tps: f64,
}

impl HardwareProfile {
    /// The memory of all accelerators together, in MiB. It is 0 for a machine with none.
    pub fn accelerator_memory_mb(&self) -> u64 {
        self.accelerators
            .iter()
            .fold(0u64, |sum, a| sum.saturating_add(a.memory_mb))
    }

    /// The family of the first accelerator.
    pub fn primary_accelerator(&self) -> Option<AcceleratorKind> {
        self.accelerators.first().map(|a| a.kind)
    }

    /// Coarse starting rates for the family of the first accelerator.
    ///
    /// These numbers are not measured. They only order machines by family until a measured
    /// rate is available: [`probe_engine_tps`] gives one before registration, and each
    /// heartbeat reports the rate of recent jobs.
    ///
    /// | accelerator | prompt-processing | generation |
    /// |---|---|---|
    /// | NVIDIA | 2000 | 60 |
    /// | AMD | 1200 | 40 |
    /// | Apple silicon | 600 | 30 |
    /// | none | 60 | 6 |
    pub fn rate_estimate(&self) -> RateEstimate {
        let (prefill_tps, decode_tps) = match self.primary_accelerator() {
            Some(AcceleratorKind::Nvidia) => (2000.0, 60.0),
            Some(AcceleratorKind::Amd) => (1200.0, 40.0),
            Some(AcceleratorKind::AppleSilicon) => (600.0, 30.0),
            None => (60.0, 6.0),
        };
        RateEstimate {
            prefill_tps,
            decode_tps,
        }
    }

    /// The capability profile for this machine.
    ///
    /// A rate that `measured` holds is used. A rate it does not hold comes from
    /// [`HardwareProfile::rate_estimate`]. Every rate in the result is finite and not
    /// negative.
    pub fn capability_profile(
        &self,
        max_concurrency: u32,
        measured: Option<&EngineThroughput>,
    ) -> CapabilityProfile {
        let estimate = self.rate_estimate();
        let prefill = measured.and_then(|m| m.prefill_tps).and_then(usable_rate);
        let decode = measured.and_then(|m| m.decode_tps).and_then(usable_rate);
        CapabilityProfile {
            max_concurrency,
            vram_mb: self.accelerator_memory_mb(),
            est_prefill_tps: prefill.unwrap_or(estimate.prefill_tps),
            est_decode_tps: decode.unwrap_or(estimate.decode_tps),
        }
    }

    /// Joins the text of every source into one profile. This function reads no file and runs
    /// no command.
    ///
    /// On Apple silicon the graphics processor shares the system memory. The profile gives it
    /// three quarters of that memory, and leaves the rest to the system.
    ///
    /// AMD accelerators come from `rocm-smi`. When it lists none, they come from the
    /// `/sys/class/drm` cards whose vendor is AMD.
    pub fn from_outputs(outputs: &ProbeOutputs) -> Self {
        let sysctl = outputs.sysctl.as_deref().map(parse_sysctl);
        let cpuinfo = outputs.cpuinfo.as_deref().map(parse_cpuinfo);
        let meminfo = outputs.meminfo.as_deref().and_then(parse_meminfo);

        let memory_mb = sysctl
            .as_ref()
            .and_then(|s| s.memory_bytes)
            .map(|bytes| bytes / BYTES_PER_MIB)
            .or(meminfo.map(|m| m.total_kb / 1024))
            .unwrap_or(0);
        let cpu_model = sysctl
            .as_ref()
            .and_then(|s| s.cpu_brand.clone())
            .or_else(|| cpuinfo.as_ref().and_then(|c| c.model.clone()));
        let cpu_cores = sysctl
            .as_ref()
            .and_then(|s| s.physical_cpus.or(s.logical_cpus))
            .or(cpuinfo.as_ref().map(|c| c.processors).filter(|n| *n > 0))
            .unwrap_or(outputs.logical_cpus);

        let mut accelerators = Vec::new();
        let arm64 = outputs.arch == "aarch64" || sysctl.as_ref().is_some_and(|s| s.arm64);
        if outputs.os == "macos" && arm64 {
            let adapter = outputs
                .system_profiler
                .as_deref()
                .map(parse_system_profiler_displays)
                .unwrap_or_default()
                .into_iter()
                .find(DisplayAdapter::is_apple);
            let name = adapter
                .map(|a| a.name)
                .or_else(|| cpu_model.clone())
                .unwrap_or_else(|| "Apple silicon".to_string());
            accelerators.push(Accelerator {
                kind: AcceleratorKind::AppleSilicon,
                name,
                memory_mb: memory_mb / 4 * 3,
            });
        }
        if let Some(text) = outputs.nvidia_smi.as_deref() {
            accelerators.extend(parse_nvidia_smi(text));
        }
        let mut amd = outputs
            .rocm_smi
            .as_deref()
            .map(parse_rocm_smi)
            .unwrap_or_default();
        if amd.is_empty() {
            amd = outputs
                .drm_cards
                .iter()
                .filter_map(DrmCard::accelerator)
                .collect();
        }
        accelerators.extend(amd);

        Self {
            os: outputs.os.clone(),
            arch: outputs.arch.clone(),
            cpu_model,
            cpu_cores,
            memory_mb,
            accelerators,
        }
    }
}

/// A rate that may go into a capability profile: finite and above zero.
fn usable_rate(rate: f64) -> Option<f64> {
    (rate.is_finite() && rate > 0.0).then_some(rate)
}

/// The text of every hardware source of one machine. A source that is absent is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOutputs {
    /// The operating system name, as [`std::env::consts::OS`] gives it.
    pub os: String,
    /// The architecture name, as [`std::env::consts::ARCH`] gives it.
    pub arch: String,
    /// The number of logical processors the runtime sees. It is the fallback core count.
    pub logical_cpus: u32,
    /// The output of `sysctl` for the keys in [`SYSCTL_KEYS`].
    pub sysctl: Option<String>,
    /// The output of `system_profiler SPDisplaysDataType -json`.
    pub system_profiler: Option<String>,
    /// The output of `nvidia-smi` with the arguments in [`NVIDIA_SMI_ARGS`].
    pub nvidia_smi: Option<String>,
    /// The output of `rocm-smi` with the arguments in [`ROCM_SMI_ARGS`].
    pub rocm_smi: Option<String>,
    /// The cards under `/sys/class/drm`.
    pub drm_cards: Vec<DrmCard>,
    /// The text of `/proc/meminfo`.
    pub meminfo: Option<String>,
    /// The text of `/proc/cpuinfo`.
    pub cpuinfo: Option<String>,
}

/// The `sysctl` keys the profiler reads on macOS.
pub const SYSCTL_KEYS: [&str; 5] = [
    "hw.memsize",
    "hw.physicalcpu",
    "hw.logicalcpu",
    "hw.optional.arm64",
    "machdep.cpu.brand_string",
];

/// The `nvidia-smi` arguments the profiler uses.
pub const NVIDIA_SMI_ARGS: [&str; 2] = [
    "--query-gpu=name,memory.total",
    "--format=csv,noheader,nounits",
];

/// The `rocm-smi` arguments the profiler uses.
pub const ROCM_SMI_ARGS: [&str; 4] = ["--showproductname", "--showmeminfo", "vram", "--json"];

// ---- sysctl ----

/// What `sysctl` states about a macOS machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysctlFacts {
    /// `hw.memsize`: the system memory, in bytes.
    pub memory_bytes: Option<u64>,
    /// `machdep.cpu.brand_string`: the processor name.
    pub cpu_brand: Option<String>,
    /// `hw.physicalcpu`: the number of physical cores.
    pub physical_cpus: Option<u32>,
    /// `hw.logicalcpu`: the number of logical cores.
    pub logical_cpus: Option<u32>,
    /// `hw.optional.arm64`: whether the processor is Apple silicon.
    pub arm64: bool,
}

/// Reads `sysctl` output. Each line is `key: value` or `key = value`. A line with another key,
/// and a value that is not a number where one is needed, are ignored.
pub fn parse_sysctl(text: &str) -> SysctlFacts {
    let mut facts = SysctlFacts::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':').or_else(|| line.split_once('=')) else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "hw.memsize" => facts.memory_bytes = value.parse().ok().filter(|n| *n > 0),
            "hw.physicalcpu" => facts.physical_cpus = value.parse().ok().filter(|n| *n > 0),
            "hw.logicalcpu" => facts.logical_cpus = value.parse().ok().filter(|n| *n > 0),
            "hw.optional.arm64" => facts.arm64 = value == "1",
            "machdep.cpu.brand_string" => facts.cpu_brand = clean_name(value),
            _ => {}
        }
    }
    facts
}

// ---- system_profiler ----

/// One graphics adapter in `system_profiler` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayAdapter {
    /// The chip or card name, for example `Apple M2 Max`.
    pub name: String,
    /// The vendor text, when the adapter has one.
    pub vendor: Option<String>,
    /// The number of graphics cores, when the adapter states it.
    pub cores: Option<u32>,
    /// The memory of the adapter in MiB, when the adapter has its own memory.
    pub vram_mb: Option<u64>,
}

impl DisplayAdapter {
    /// Whether the adapter is the graphics processor of an Apple silicon chip.
    pub fn is_apple(&self) -> bool {
        self.vendor
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains("apple"))
            || self.name.starts_with("Apple ")
    }
}

/// Reads the output of `system_profiler SPDisplaysDataType -json`. Text that is not such JSON
/// gives an empty list.
pub fn parse_system_profiler_displays(text: &str) -> Vec<DisplayAdapter> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(adapters) = value.get("SPDisplaysDataType").and_then(Value::as_array) else {
        return Vec::new();
    };
    let text_of = |adapter: &Value, keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|key| adapter.get(*key).and_then(Value::as_str))
            .and_then(clean_name)
    };
    adapters
        .iter()
        .filter_map(|adapter| {
            Some(DisplayAdapter {
                name: text_of(adapter, &["sppci_model", "_name"])?,
                vendor: text_of(adapter, &["sppci_vendor", "spdisplays_vendor"]),
                cores: text_of(adapter, &["sppci_cores"]).and_then(|c| c.parse().ok()),
                vram_mb: text_of(
                    adapter,
                    &[
                        "spdisplays_vram",
                        "_spdisplays_vram",
                        "spdisplays_vram_shared",
                    ],
                )
                .and_then(|size| parse_size_mb(&size)),
            })
        })
        .collect()
}

/// Reads a size such as `8 GB`, `1536 MB` or `24564 MiB` as MiB. A number with no unit is
/// MiB.
pub fn parse_size_mb(text: &str) -> Option<u64> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let number: u64 = text[..split].parse().ok()?;
    match text[split..].trim().to_ascii_lowercase().as_str() {
        "" | "mb" | "mib" => Some(number),
        "gb" | "gib" => number.checked_mul(1024),
        "tb" | "tib" => number.checked_mul(1024 * 1024),
        "kb" | "kib" => Some(number / 1024),
        _ => None,
    }
}

// ---- nvidia-smi ----

/// Reads the output of `nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits`.
///
/// Each line is one accelerator: its name, a comma, and its memory in MiB. A header line, a
/// line with no memory number, and a line with no name are ignored.
pub fn parse_nvidia_smi(text: &str) -> Vec<Accelerator> {
    text.lines()
        .filter_map(|line| {
            let (name, memory) = line.rsplit_once(',')?;
            Some(Accelerator {
                kind: AcceleratorKind::Nvidia,
                name: clean_name(name)?,
                memory_mb: parse_size_mb(memory)?,
            })
        })
        .collect()
}

// ---- rocm-smi ----

/// Reads the output of `rocm-smi --showproductname --showmeminfo vram --json`.
///
/// The output is an object with one member for each card (`card0`, `card1`, ...). The memory
/// is the member `VRAM Total Memory (B)`, in bytes. The name is the first of the members
/// `Card Series`, `Card Model`, `Device Name` and `Card SKU` that the card has; the names of
/// the members are compared with no regard to case. A card with no memory number is ignored.
/// The cards are listed in the order of their numbers.
pub fn parse_rocm_smi(text: &str) -> Vec<Accelerator> {
    let Ok(Value::Object(cards)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut found: Vec<(u32, Accelerator)> = cards
        .iter()
        .filter_map(|(key, card)| {
            let index: u32 = key.strip_prefix("card")?.parse().ok()?;
            let card = card.as_object()?;
            let member = |name: &str| {
                card.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            };
            let bytes = match member("VRAM Total Memory (B)")? {
                Value::String(text) => text.trim().parse::<u64>().ok()?,
                other => other.as_u64()?,
            };
            let name = ["Card Series", "Card Model", "Device Name", "Card SKU"]
                .iter()
                .find_map(|name| member(name).and_then(Value::as_str).and_then(clean_name))
                .unwrap_or_else(|| format!("AMD accelerator {index}"));
            Some((
                index,
                Accelerator {
                    kind: AcceleratorKind::Amd,
                    name,
                    memory_mb: bytes / BYTES_PER_MIB,
                },
            ))
        })
        .collect();
    found.sort_by_key(|(index, _)| *index);
    found.into_iter().map(|(_, a)| a).collect()
}

// ---- /sys/class/drm ----

/// One card under `/sys/class/drm`, as text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrmCard {
    /// The directory name, for example `card0`.
    pub name: String,
    /// The text of `device/vendor`, for example `0x1002`.
    pub vendor: String,
    /// The text of `device/mem_info_vram_total`: the memory in bytes.
    pub vram_total: Option<String>,
    /// The text of `device/product_name`, when the card has one.
    pub product_name: Option<String>,
}

impl DrmCard {
    /// The card as an AMD accelerator. The result is `None` for a card of another vendor and
    /// for a card that states no memory.
    pub fn accelerator(&self) -> Option<Accelerator> {
        if parse_pci_vendor(&self.vendor)? != AMD_PCI_VENDOR {
            return None;
        }
        let bytes: u64 = self.vram_total.as_deref()?.trim().parse().ok()?;
        if bytes == 0 {
            return None;
        }
        let name = self
            .product_name
            .as_deref()
            .and_then(clean_name)
            .unwrap_or_else(|| format!("AMD accelerator ({})", self.name));
        Some(Accelerator {
            kind: AcceleratorKind::Amd,
            name,
            memory_mb: bytes / BYTES_PER_MIB,
        })
    }
}

/// Reads a PCI vendor number such as `0x1002`.
pub fn parse_pci_vendor(text: &str) -> Option<u16> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u16::from_str_radix(digits, 16).ok()
}

// ---- /proc ----

/// The memory lines of `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    /// `MemTotal`, in kB.
    pub total_kb: u64,
    /// `MemAvailable`, in kB, when the kernel states it.
    pub available_kb: Option<u64>,
}

/// Reads `/proc/meminfo`. The result is `None` when the text has no `MemTotal` line with a
/// number above zero.
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let kb = |name: &str| -> Option<u64> {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim() != name {
                return None;
            }
            value.split_whitespace().next()?.parse().ok()
        })
    };
    Some(MemInfo {
        total_kb: kb("MemTotal").filter(|n| *n > 0)?,
        available_kb: kb("MemAvailable"),
    })
}

/// What `/proc/cpuinfo` states.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuInfo {
    /// The processor name: the first `model name` line, or the first `Model` or `Hardware`
    /// line on a machine that has no `model name`.
    pub model: Option<String>,
    /// The number of `processor` entries.
    pub processors: u32,
}

/// Reads `/proc/cpuinfo`.
pub fn parse_cpuinfo(text: &str) -> CpuInfo {
    let mut info = CpuInfo::default();
    let mut fallback = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "processor" => info.processors = info.processors.saturating_add(1),
            "model name" if info.model.is_none() => info.model = clean_name(value),
            "Model" | "Hardware" if fallback.is_none() => fallback = clean_name(value),
            _ => {}
        }
    }
    if info.model.is_none() {
        info.model = fallback;
    }
    info
}

/// A product name with no control characters and no outer whitespace, of at most 128
/// characters. The result is `None` for an empty name.
fn clean_name(text: &str) -> Option<String> {
    let name: String = text
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(128)
        .collect();
    (!name.is_empty()).then_some(name)
}

// ---- this machine ----

/// Reads the hardware of this machine.
///
/// The function runs the system commands in the module table and reads the files there. Each
/// command has a time limit of ten seconds, and a command that is absent or fails gives no
/// value. The function blocks while it works, so async code calls it through
/// `tokio::task::spawn_blocking`.
pub fn detect_hardware() -> HardwareProfile {
    HardwareProfile::from_outputs(&collect_outputs())
}

/// Where `sysctl` is on macOS.
const SYSCTL_PATHS: [&str; 1] = ["/usr/sbin/sysctl"];

/// Where `system_profiler` is on macOS.
const SYSTEM_PROFILER_PATHS: [&str; 1] = ["/usr/sbin/system_profiler"];

/// Where `nvidia-smi` is on Linux. The last path is its place under the Windows Subsystem
/// for Linux.
const NVIDIA_SMI_PATHS: [&str; 3] = [
    "/usr/bin/nvidia-smi",
    "/usr/local/bin/nvidia-smi",
    "/usr/lib/wsl/lib/nvidia-smi",
];

/// Where `rocm-smi` is on Linux.
const ROCM_SMI_PATHS: [&str; 2] = ["/opt/rocm/bin/rocm-smi", "/usr/bin/rocm-smi"];

/// How long the profiler waits for the output of a command that has already ended, at the
/// least. The output of such a command is in the pipe, so the wait is short.
const OUTPUT_GRACE: Duration = Duration::from_millis(250);

/// The first of `paths` that is a file.
///
/// On Linux and macOS the profiler runs a command only from these system directories. It
/// does not search `PATH`, so a program of the same name in another directory never runs.
fn trusted_program<'a>(paths: &[&'a str]) -> Option<&'a str> {
    paths
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
}

/// Runs the first of `paths` that is a file: see [`trusted_program`] and [`run_command`].
fn run_trusted(paths: &[&str], args: &[&str], rule: ExitRule) -> Option<String> {
    run_command(trusted_program(paths)?, args, COMMAND_TIMEOUT, rule)
}

/// Reads every source of this machine.
fn collect_outputs() -> ProbeOutputs {
    let os = std::env::consts::OS;
    let mut outputs = ProbeOutputs {
        os: os.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        logical_cpus: std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
            .unwrap_or(1),
        ..ProbeOutputs::default()
    };
    match os {
        "macos" => {
            // `sysctl` prints the keys it knows and then fails when one key is absent, as
            // `hw.optional.arm64` is on an Intel processor. Its output is read all the same.
            outputs.sysctl = run_trusted(&SYSCTL_PATHS, &SYSCTL_KEYS, ExitRule::Any);
            outputs.system_profiler = run_trusted(
                &SYSTEM_PROFILER_PATHS,
                &["SPDisplaysDataType", "-json"],
                ExitRule::Success,
            );
        }
        "linux" => {
            outputs.meminfo = read_small_file("/proc/meminfo");
            outputs.cpuinfo = read_small_file("/proc/cpuinfo");
            outputs.nvidia_smi =
                run_trusted(&NVIDIA_SMI_PATHS, &NVIDIA_SMI_ARGS, ExitRule::Success);
            outputs.rocm_smi = run_trusted(&ROCM_SMI_PATHS, &ROCM_SMI_ARGS, ExitRule::Success);
            outputs.drm_cards = read_drm_cards();
        }
        _ => {
            // Another system has no fixed directory for the command, so its name is used.
            outputs.nvidia_smi = run_command(
                "nvidia-smi",
                &NVIDIA_SMI_ARGS,
                COMMAND_TIMEOUT,
                ExitRule::Success,
            );
        }
    }
    outputs
}

/// Reads a text file of at most [`MAX_COMMAND_OUTPUT_BYTES`]. A longer file is cut there.
fn read_small_file(path: impl AsRef<std::path::Path>) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_COMMAND_OUTPUT_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Reads the cards under `/sys/class/drm`. A connector entry such as `card0-DP-1` is not a
/// card.
fn read_drm_cards() -> Vec<DrmCard> {
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return Vec::new();
    };
    let mut cards: Vec<DrmCard> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let number = name.strip_prefix("card")?;
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let device = entry.path().join("device");
            Some(DrmCard {
                vendor: read_small_file(device.join("vendor"))?,
                vram_total: read_small_file(device.join("mem_info_vram_total")),
                product_name: read_small_file(device.join("product_name")),
                name,
            })
        })
        .collect();
    cards.sort_by(|a, b| a.name.cmp(&b.name));
    cards
}

/// Which exit status of a command gives an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitRule {
    /// Only a command that exits with success.
    Success,
    /// A command that exits with any status.
    Any,
}

/// Runs one command and returns its standard output as text.
///
/// The result is `None` when the command is absent, when it takes longer than `limit`, and
/// when its exit status does not meet `rule`. A command that takes too long is stopped. At
/// most [`MAX_COMMAND_OUTPUT_BYTES`] of output are kept.
///
/// The function never waits longer than `limit` and a short grace time. A command can end
/// and leave another process that keeps its output open. The result is then `None` after the
/// time limit, and the function does not wait for that process.
fn run_command(program: &str, args: &[&str], limit: Duration, rule: ExitRule) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    // The output is read on its own thread, so a command that writes more than the pipe
    // holds does not wait for a reader. The thread sends the kept output when the output
    // ends or reaches the limit, and then reads and drops the rest. The thread is never
    // joined: it ends by itself when the last writer closes the pipe.
    let (sender, receiver) = sync_channel::<Vec<u8>>(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout
            .by_ref()
            .take(MAX_COMMAND_OUTPUT_BYTES)
            .read_to_end(&mut bytes);
        // The channel has room for the one message, so this never blocks.
        let _ = sender.send(bytes);
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
    });

    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let status = status?;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(OUTPUT_GRACE);
    let bytes = receiver.recv_timeout(remaining).ok()?;
    (rule == ExitRule::Any || status.success())
        .then(|| String::from_utf8_lossy(&bytes).into_owned())
}

// ---- the engine ----

/// The measured rate of one engine on one model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EngineThroughput {
    /// The model the probe ran.
    pub model: ModelId,
    /// The number of prompt tokens.
    pub input_tokens: u64,
    /// The number of generated tokens.
    pub output_tokens: u64,
    /// The time from the request to the first generated text, in milliseconds.
    pub time_to_first_token_ms: u64,
    /// The time from the request to the end of the job, in milliseconds.
    pub total_ms: u64,
    /// The prompt-processing rate, in tokens per second. It is `None` when the probe gives
    /// no usable number.
    pub prefill_tps: Option<f64>,
    /// The generation rate, in tokens per second. It is `None` when the engine generated
    /// fewer than two tokens, and when the probe gives no usable number.
    pub decode_tps: Option<f64>,
}

/// The prompt of the throughput probe. It is long enough that the prompt-processing time
/// stands out from the fixed cost of one request.
fn probe_prompt() -> String {
    let sentence = "A provider runs open models on hardware that its owner controls. ";
    format!(
        "{}Count from one to twenty in words, separated by commas.",
        sentence.repeat(24)
    )
}

/// Computes the rates of one probe run.
///
/// | rate | formula |
/// |---|---|
/// | prompt-processing | prompt tokens / time to the first text |
/// | generation | (generated tokens - 1) / time from the first text to the end |
///
/// A rate that is not finite or not above zero is `None`.
pub fn throughput_from_timings(
    model: ModelId,
    input_tokens: u64,
    output_tokens: u64,
    time_to_first_token: Duration,
    total: Duration,
) -> EngineThroughput {
    let first = time_to_first_token.min(total);
    let first_secs = first.as_secs_f64();
    let decode_secs = (total - first).as_secs_f64();
    let prefill_tps = (input_tokens > 0 && first_secs > 0.0)
        .then(|| input_tokens as f64 / first_secs)
        .and_then(usable_rate);
    let decode_tps = (output_tokens >= 2 && decode_secs > 0.0)
        .then(|| (output_tokens - 1) as f64 / decode_secs)
        .and_then(usable_rate);
    EngineThroughput {
        model,
        input_tokens,
        output_tokens,
        time_to_first_token_ms: u64::try_from(first.as_millis()).unwrap_or(u64::MAX),
        total_ms: u64::try_from(total.as_millis()).unwrap_or(u64::MAX),
        prefill_tps,
        decode_tps,
    }
}

/// Measures the rate of `backend` on `model` with one short chat job.
///
/// The job has a fixed prompt, temperature 0 and at most [`PROBE_MAX_TOKENS`] generated
/// tokens. The token counts are the counts the backend returns: the engine's own counts when
/// it reports them, and the backend's estimate when it does not.
///
/// The result is an error when the engine fails, and `engine_unavailable` when the job takes
/// longer than `limit`. The job is stopped in both cases.
pub async fn probe_engine_tps(
    backend: &dyn InferenceBackend,
    model: &ModelId,
    limit: Duration,
) -> Result<EngineThroughput, BackendError> {
    let request = BackendRequest {
        model: model.clone(),
        messages: vec![ChatMessage {
            role: "user".to_string(),
            content: probe_prompt(),
        }],
        temperature: Some(0.0),
        top_p: None,
        max_tokens: Some(PROBE_MAX_TOKENS),
        stop: Vec::new(),
        seed: None,
        logprobs: false,
        top_logprobs: None,
    };

    let (tx, mut rx) = mpsc::channel::<BackendEvent>(64);
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let run = backend.run_chat(request, tx, cancel.clone());
    tokio::pin!(run);
    let deadline = tokio::time::sleep(limit);
    tokio::pin!(deadline);

    let mut first_text: Option<Duration> = None;
    let mut events_open = true;
    let usage = loop {
        tokio::select! {
            biased;
            event = rx.recv(), if events_open => match event {
                Some(BackendEvent::Delta { text, .. }) if !text.is_empty() => {
                    first_text.get_or_insert_with(|| started.elapsed());
                }
                Some(_) => {}
                None => events_open = false,
            },
            result = &mut run => break result?,
            _ = &mut deadline => {
                cancel.cancel();
                return Err(BackendError::new(
                    JobFailedReason::EngineUnavailable,
                    "the engine did not complete the throughput probe in time",
                ));
            }
        }
    };
    let total = started.elapsed();
    // Text that arrived with the end of the job has no time of its own.
    let first_text = first_text.unwrap_or(total);
    Ok(throughput_from_timings(
        model.clone(),
        usage.input_tokens,
        usage.output_tokens,
        first_text,
        total,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendUsage;
    use async_trait::async_trait;
    use flotilla_protocol::ModelSpec;

    const SYSCTL_M2_MAX: &str = "hw.memsize: 68719476736\n\
        hw.physicalcpu: 12\n\
        hw.logicalcpu: 12\n\
        hw.optional.arm64: 1\n\
        machdep.cpu.brand_string: Apple M2 Max\n";

    const SYSTEM_PROFILER_M2_MAX: &str = r#"{
      "SPDisplaysDataType" : [
        {
          "_name" : "Apple M2 Max",
          "spdisplays_mtlgpufamilysupport" : "spdisplays_metal3",
          "spdisplays_ndrvs" : [
            { "_name" : "Color LCD", "spdisplays_main" : "spdisplays_yes" }
          ],
          "spdisplays_vendor" : "sppci_vendor_Apple",
          "sppci_bus" : "spdisplays_builtin",
          "sppci_cores" : "38",
          "sppci_device_type" : "spdisplays_gpu",
          "sppci_model" : "Apple M2 Max"
        }
      ]
    }"#;

    const NVIDIA_TWO: &str = "NVIDIA GeForce RTX 4090, 24564\nNVIDIA RTX A6000, 49140\n";

    const ROCM_TWO: &str = r#"{
      "card1": {
        "Card series": "Radeon RX 7900 XTX",
        "Card model": "0x744c",
        "Card vendor": "Advanced Micro Devices, Inc. [AMD/ATI]",
        "VRAM Total Memory (B)": "25753026560",
        "VRAM Total Used Memory (B)": "1073741824"
      },
      "card0": {
        "Card Series": "AMD Radeon PRO W7900",
        "VRAM Total Memory (B)": "51522830336",
        "VRAM Total Used Memory (B)": "0"
      },
      "system": {"Driver version": "6.8.5"}
    }"#;

    const MEMINFO: &str = "MemTotal:       65777512 kB\n\
        MemFree:         1203716 kB\n\
        MemAvailable:   60412340 kB\n\
        Buffers:          431200 kB\n";

    const CPUINFO: &str = "processor\t: 0\n\
        vendor_id\t: AuthenticAMD\n\
        model name\t: AMD Ryzen 9 7950X 16-Core Processor\n\
        cpu cores\t: 16\n\
        \n\
        processor\t: 1\n\
        vendor_id\t: AuthenticAMD\n\
        model name\t: AMD Ryzen 9 7950X 16-Core Processor\n\
        cpu cores\t: 16\n";

    fn model() -> ModelId {
        ModelId::new("test-model").unwrap()
    }

    fn linux() -> ProbeOutputs {
        ProbeOutputs {
            os: "linux".into(),
            arch: "x86_64".into(),
            logical_cpus: 32,
            meminfo: Some(MEMINFO.into()),
            cpuinfo: Some(CPUINFO.into()),
            ..ProbeOutputs::default()
        }
    }

    // ---- parsers ----

    #[test]
    fn sysctl_output_is_read() {
        assert_eq!(
            parse_sysctl(SYSCTL_M2_MAX),
            SysctlFacts {
                memory_bytes: Some(68_719_476_736),
                cpu_brand: Some("Apple M2 Max".into()),
                physical_cpus: Some(12),
                logical_cpus: Some(12),
                arm64: true,
            }
        );
        // The `key = value` form, an Intel processor, and lines the parser does not know.
        let intel = "hw.memsize = 17179869184\n\
            machdep.cpu.brand_string = Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz\n\
            hw.optional.arm64 = 0\n\
            kern.ostype: Darwin\n\
            not a line\n";
        let facts = parse_sysctl(intel);
        assert_eq!(facts.memory_bytes, Some(17_179_869_184));
        assert_eq!(
            facts.cpu_brand.as_deref(),
            Some("Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz")
        );
        assert!(!facts.arm64);
        assert_eq!(facts.physical_cpus, None);

        for text in [
            "",
            "hw.memsize: many\nhw.physicalcpu: -4\n",
            "hw.memsize: 0\n",
        ] {
            assert_eq!(parse_sysctl(text), SysctlFacts::default(), "{text:?}");
        }
    }

    #[test]
    fn system_profiler_output_is_read() {
        assert_eq!(
            parse_system_profiler_displays(SYSTEM_PROFILER_M2_MAX),
            vec![DisplayAdapter {
                name: "Apple M2 Max".into(),
                vendor: Some("sppci_vendor_Apple".into()),
                cores: Some(38),
                vram_mb: None,
            }]
        );
        let discrete = r#"{"SPDisplaysDataType": [
            {"_name": "Intel UHD Graphics 630", "sppci_model": "Intel UHD Graphics 630",
             "spdisplays_vendor": "Intel", "spdisplays_vram_shared": "1536 MB"},
            {"sppci_model": "Radeon Pro 5500M", "spdisplays_vendor": "sppci_vendor_amd",
             "spdisplays_vram": "8 GB"},
            {"spdisplays_vendor": "no name"}
        ]}"#;
        let adapters = parse_system_profiler_displays(discrete);
        assert_eq!(adapters.len(), 2);
        assert_eq!(adapters[0].vram_mb, Some(1536));
        assert_eq!(adapters[1].vram_mb, Some(8192));
        assert!(adapters.iter().all(|a| !a.is_apple()));

        for text in [
            "",
            "not json",
            "{}",
            r#"{"SPDisplaysDataType": "none"}"#,
            "[]",
        ] {
            assert!(parse_system_profiler_displays(text).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn sizes_are_read_as_mib() {
        for (text, mib) in [
            ("8 GB", Some(8192)),
            ("1536 MB", Some(1536)),
            ("24564 MiB", Some(24564)),
            (" 24564 ", Some(24564)),
            ("2TB", Some(2 * 1024 * 1024)),
            ("2048 kB", Some(2)),
            ("", None),
            ("GB", None),
            ("[N/A]", None),
            ("8 parsecs", None),
            ("-8 GB", None),
            ("18446744073709551615 GB", None),
        ] {
            assert_eq!(parse_size_mb(text), mib, "{text:?}");
        }
    }

    #[test]
    fn nvidia_smi_output_is_read() {
        assert_eq!(
            parse_nvidia_smi(NVIDIA_TWO),
            vec![
                Accelerator {
                    kind: AcceleratorKind::Nvidia,
                    name: "NVIDIA GeForce RTX 4090".into(),
                    memory_mb: 24564,
                },
                Accelerator {
                    kind: AcceleratorKind::Nvidia,
                    name: "NVIDIA RTX A6000".into(),
                    memory_mb: 49140,
                },
            ]
        );
        // With a header and units, and with lines that state no memory.
        let with_units = "name, memory.total [MiB]\r\n\
            Tesla T4, 15360 MiB\r\n\
            Broken Card, [N/A]\r\n\
            , 4096\r\n\
            no comma here\r\n";
        let found = parse_nvidia_smi(with_units);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].name.as_str(), found[0].memory_mb),
            ("Tesla T4", 15360)
        );
        // A name with a comma keeps the comma.
        let found = parse_nvidia_smi("Vendor, Model X, 8192\n");
        assert_eq!(found[0].name, "Vendor, Model X");
        assert!(parse_nvidia_smi("").is_empty());
        assert!(
            parse_nvidia_smi("NVIDIA-SMI has failed because it couldn't communicate").is_empty()
        );
    }

    #[test]
    fn rocm_smi_output_is_read() {
        assert_eq!(
            parse_rocm_smi(ROCM_TWO),
            vec![
                Accelerator {
                    kind: AcceleratorKind::Amd,
                    name: "AMD Radeon PRO W7900".into(),
                    memory_mb: 49136,
                },
                Accelerator {
                    kind: AcceleratorKind::Amd,
                    name: "Radeon RX 7900 XTX".into(),
                    memory_mb: 24560,
                },
            ]
        );
        // A memory number as a JSON number, no name, and cards with no memory.
        let found = parse_rocm_smi(
            r#"{"card2": {"VRAM Total Memory (B)": 8589934592},
                "card3": {"Card Series": "No memory"},
                "card4": {"VRAM Total Memory (B)": "unknown"},
                "cardX": {"VRAM Total Memory (B)": "8589934592"},
                "card5": "text"}"#,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "AMD accelerator 2");
        assert_eq!(found[0].memory_mb, 8192);
        for text in ["", "not json", "[]", "{}", "ERROR: no AMD GPUs"] {
            assert!(parse_rocm_smi(text).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn drm_cards_are_read() {
        let card = |vendor: &str, vram: Option<&str>, product: Option<&str>| DrmCard {
            name: "card0".into(),
            vendor: vendor.into(),
            vram_total: vram.map(str::to_string),
            product_name: product.map(str::to_string),
        };
        assert_eq!(
            card(
                "0x1002\n",
                Some("25753026560\n"),
                Some("Radeon RX 7900 XTX\n")
            )
            .accelerator(),
            Some(Accelerator {
                kind: AcceleratorKind::Amd,
                name: "Radeon RX 7900 XTX".into(),
                memory_mb: 24560,
            })
        );
        assert_eq!(
            card("0x1002", Some("8589934592"), None)
                .accelerator()
                .unwrap()
                .name,
            "AMD accelerator (card0)"
        );
        // Another vendor, no memory file, a memory of zero, and text that is not a number.
        assert_eq!(
            card("0x10de\n", Some("8589934592"), None).accelerator(),
            None
        );
        assert_eq!(
            card("0x8086\n", Some("8589934592"), None).accelerator(),
            None
        );
        assert_eq!(card("0x1002\n", None, None).accelerator(), None);
        assert_eq!(card("0x1002\n", Some("0\n"), None).accelerator(), None);
        assert_eq!(card("0x1002\n", Some("lots"), None).accelerator(), None);
        assert_eq!(card("amd", Some("8589934592"), None).accelerator(), None);

        assert_eq!(parse_pci_vendor("0x1002\n"), Some(0x1002));
        assert_eq!(parse_pci_vendor("0X10DE"), Some(0x10de));
        assert_eq!(parse_pci_vendor("1002"), Some(0x1002));
        assert_eq!(parse_pci_vendor(""), None);
        assert_eq!(parse_pci_vendor("0x10022"), None);
    }

    #[test]
    fn proc_files_are_read() {
        assert_eq!(
            parse_meminfo(MEMINFO),
            Some(MemInfo {
                total_kb: 65_777_512,
                available_kb: Some(60_412_340),
            })
        );
        assert_eq!(
            parse_meminfo("MemTotal: 1024 kB\n"),
            Some(MemInfo {
                total_kb: 1024,
                available_kb: None
            })
        );
        for text in [
            "",
            "MemFree: 12 kB\n",
            "MemTotal: 0 kB\n",
            "MemTotal: big kB\n",
        ] {
            assert_eq!(parse_meminfo(text), None, "{text:?}");
        }

        assert_eq!(
            parse_cpuinfo(CPUINFO),
            CpuInfo {
                model: Some("AMD Ryzen 9 7950X 16-Core Processor".into()),
                processors: 2,
            }
        );
        // An ARM board has no `model name` line.
        let arm = "processor\t: 0\nBogoMIPS\t: 108.00\n\nprocessor\t: 1\n\n\
            Hardware\t: BCM2835\nModel\t\t: Raspberry Pi 5 Model B Rev 1.0\n";
        assert_eq!(
            parse_cpuinfo(arm),
            CpuInfo {
                model: Some("BCM2835".into()),
                processors: 2,
            }
        );
        assert_eq!(parse_cpuinfo(""), CpuInfo::default());
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Tesla T4\r\n").as_deref(), Some("Tesla T4"));
        assert_eq!(clean_name("a\u{1b}[31mb\0c").as_deref(), Some("a[31mbc"));
        assert_eq!(clean_name(" \t\n"), None);
        assert_eq!(clean_name(&"x".repeat(500)).unwrap().len(), 128);
    }

    // ---- the joined profile ----

    #[test]
    fn an_apple_silicon_machine_reports_a_share_of_its_memory() {
        let outputs = ProbeOutputs {
            os: "macos".into(),
            arch: "aarch64".into(),
            logical_cpus: 12,
            sysctl: Some(SYSCTL_M2_MAX.into()),
            system_profiler: Some(SYSTEM_PROFILER_M2_MAX.into()),
            ..ProbeOutputs::default()
        };
        let profile = HardwareProfile::from_outputs(&outputs);
        assert_eq!(
            profile,
            HardwareProfile {
                os: "macos".into(),
                arch: "aarch64".into(),
                cpu_model: Some("Apple M2 Max".into()),
                cpu_cores: 12,
                memory_mb: 65536,
                accelerators: vec![Accelerator {
                    kind: AcceleratorKind::AppleSilicon,
                    name: "Apple M2 Max".into(),
                    memory_mb: 49152,
                }],
            }
        );
        assert_eq!(profile.accelerator_memory_mb(), 49152);
        assert_eq!(
            profile.rate_estimate(),
            RateEstimate {
                prefill_tps: 600.0,
                decode_tps: 30.0
            }
        );

        // With no `system_profiler` output, the processor name is the chip name. With no
        // output at all, the machine is still Apple silicon, with a memory of zero.
        let no_profiler = ProbeOutputs {
            system_profiler: None,
            ..outputs.clone()
        };
        assert_eq!(
            HardwareProfile::from_outputs(&no_profiler).accelerators[0].name,
            "Apple M2 Max"
        );
        let nothing = ProbeOutputs {
            sysctl: None,
            system_profiler: Some("not json".into()),
            ..outputs
        };
        let bare = HardwareProfile::from_outputs(&nothing);
        assert_eq!(bare.accelerators[0].name, "Apple silicon");
        assert_eq!(bare.accelerator_memory_mb(), 0);
        assert_eq!(bare.cpu_cores, 12);

        // An Intel Mac has no Apple silicon accelerator.
        let intel = ProbeOutputs {
            os: "macos".into(),
            arch: "x86_64".into(),
            logical_cpus: 12,
            sysctl: Some("hw.memsize: 17179869184\nhw.optional.arm64: 0\n".into()),
            ..ProbeOutputs::default()
        };
        let profile = HardwareProfile::from_outputs(&intel);
        assert!(profile.accelerators.is_empty());
        assert_eq!(profile.memory_mb, 16384);
    }

    #[test]
    fn nvidia_and_amd_machines_report_the_sum_of_their_accelerators() {
        let nvidia = HardwareProfile::from_outputs(&ProbeOutputs {
            nvidia_smi: Some(NVIDIA_TWO.into()),
            ..linux()
        });
        assert_eq!(nvidia.memory_mb, 64235);
        assert_eq!(
            nvidia.cpu_model.as_deref(),
            Some("AMD Ryzen 9 7950X 16-Core Processor")
        );
        assert_eq!(nvidia.cpu_cores, 2);
        assert_eq!(nvidia.accelerators.len(), 2);
        assert_eq!(nvidia.accelerator_memory_mb(), 24564 + 49140);
        assert_eq!(nvidia.primary_accelerator(), Some(AcceleratorKind::Nvidia));
        assert_eq!(nvidia.rate_estimate().decode_tps, 60.0);

        let drm = vec![
            DrmCard {
                name: "card0".into(),
                vendor: "0x1002\n".into(),
                vram_total: Some("25753026560\n".into()),
                product_name: None,
            },
            DrmCard {
                name: "card1".into(),
                vendor: "0x8086\n".into(),
                vram_total: None,
                product_name: None,
            },
        ];
        // `rocm-smi` comes before the `/sys/class/drm` cards, so no card counts twice.
        let rocm = HardwareProfile::from_outputs(&ProbeOutputs {
            rocm_smi: Some(ROCM_TWO.into()),
            drm_cards: drm.clone(),
            ..linux()
        });
        assert_eq!(rocm.accelerators.len(), 2);
        assert_eq!(rocm.accelerator_memory_mb(), 49136 + 24560);
        assert_eq!(rocm.rate_estimate().prefill_tps, 1200.0);

        // With no usable `rocm-smi` output, the cards give the accelerators.
        for rocm_smi in [None, Some("ERROR".to_string()), Some("{}".to_string())] {
            let sysfs = HardwareProfile::from_outputs(&ProbeOutputs {
                rocm_smi,
                drm_cards: drm.clone(),
                ..linux()
            });
            assert_eq!(sysfs.accelerators.len(), 1);
            assert_eq!(sysfs.accelerators[0].kind, AcceleratorKind::Amd);
            assert_eq!(sysfs.accelerator_memory_mb(), 24560);
        }
    }

    #[test]
    fn a_machine_with_no_accelerator_reports_none() {
        let profile = HardwareProfile::from_outputs(&linux());
        assert!(profile.accelerators.is_empty());
        assert_eq!(profile.accelerator_memory_mb(), 0);
        assert_eq!(profile.primary_accelerator(), None);
        assert_eq!(
            profile.rate_estimate(),
            RateEstimate {
                prefill_tps: 60.0,
                decode_tps: 6.0
            }
        );

        // With no source at all, the profile holds the fallbacks.
        let empty = HardwareProfile::from_outputs(&ProbeOutputs {
            os: "freebsd".into(),
            arch: "x86_64".into(),
            logical_cpus: 8,
            ..ProbeOutputs::default()
        });
        assert_eq!(
            empty,
            HardwareProfile {
                os: "freebsd".into(),
                arch: "x86_64".into(),
                cpu_model: None,
                cpu_cores: 8,
                memory_mb: 0,
                accelerators: Vec::new(),
            }
        );
    }

    #[test]
    fn the_capability_profile_uses_measured_rates_first() {
        let hardware = HardwareProfile::from_outputs(&ProbeOutputs {
            nvidia_smi: Some(NVIDIA_TWO.into()),
            ..linux()
        });
        assert_eq!(
            hardware.capability_profile(3, None),
            CapabilityProfile {
                max_concurrency: 3,
                vram_mb: 73704,
                est_prefill_tps: 2000.0,
                est_decode_tps: 60.0,
            }
        );
        let mut measured = throughput_from_timings(
            model(),
            400,
            41,
            Duration::from_millis(500),
            Duration::from_millis(1500),
        );
        assert_eq!(
            hardware.capability_profile(1, Some(&measured)),
            CapabilityProfile {
                max_concurrency: 1,
                vram_mb: 73704,
                est_prefill_tps: 800.0,
                est_decode_tps: 40.0,
            }
        );
        // A rate that is absent or not usable falls back to the estimate, each on its own.
        measured.decode_tps = None;
        measured.prefill_tps = Some(f64::INFINITY);
        let profile = hardware.capability_profile(1, Some(&measured));
        assert_eq!(
            (profile.est_prefill_tps, profile.est_decode_tps),
            (2000.0, 60.0)
        );
        for bad in [f64::NAN, f64::NEG_INFINITY, -5.0, 0.0] {
            measured.decode_tps = Some(bad);
            measured.prefill_tps = Some(900.0);
            let profile = hardware.capability_profile(1, Some(&measured));
            assert_eq!(
                (profile.est_prefill_tps, profile.est_decode_tps),
                (900.0, 60.0)
            );
        }
        // The profile makes a frame the wire accepts.
        let frame = flotilla_protocol::WireMessage::Register {
            session_id: [0; 32],
            nonce: [0; 32],
            provider: [0; 20],
            class_claim: flotilla_protocol::PrivacyClass::P0,
            profile,
            models: vec![ModelSpec {
                model_id: model(),
                context_window: 4096,
            }],
            signature: vec![0; 65],
            hpke_pubkey: None,
            xwing_pubkey: None,
            attestation: None,
        };
        frame.validate().unwrap();
    }

    #[test]
    fn the_profile_is_printed_as_json() {
        let profile = HardwareProfile::from_outputs(&ProbeOutputs {
            nvidia_smi: Some("Tesla T4, 15360\n".into()),
            ..linux()
        });
        assert_eq!(
            serde_json::to_value(&profile).unwrap(),
            serde_json::json!({
                "os": "linux",
                "arch": "x86_64",
                "cpu_model": "AMD Ryzen 9 7950X 16-Core Processor",
                "cpu_cores": 2,
                "memory_mb": 64235,
                "accelerators": [{"kind": "nvidia", "name": "Tesla T4", "memory_mb": 15360}]
            })
        );
        assert_eq!(
            serde_json::to_value(AcceleratorKind::AppleSilicon).unwrap(),
            "apple_silicon"
        );
    }

    // ---- this machine ----

    #[test]
    fn detection_on_this_machine_gives_a_profile() {
        let profile = detect_hardware();
        assert_eq!(profile.os, std::env::consts::OS);
        assert_eq!(profile.arch, std::env::consts::ARCH);
        assert!(profile.cpu_cores >= 1);
        let capability = profile.capability_profile(1, None);
        assert!(capability.est_prefill_tps.is_finite() && capability.est_prefill_tps > 0.0);
        assert!(capability.est_decode_tps.is_finite() && capability.est_decode_tps > 0.0);
        assert_eq!(capability.vram_mb, profile.accelerator_memory_mb());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_has_a_time_limit_and_a_failure_gives_no_output() {
        use ExitRule::{Any, Success};
        let limit = Duration::from_secs(5);
        let sh = |script: &'static str, limit: Duration, rule: ExitRule| {
            run_command("/bin/sh", &["-c", script], limit, rule)
        };
        assert_eq!(sh("echo hello", limit, Success).as_deref(), Some("hello\n"));
        assert_eq!(sh("echo no; exit 3", limit, Success), None);
        // The output of a command that fails is kept only when the caller asks for it.
        assert_eq!(
            sh("echo part; exit 3", limit, Any).as_deref(),
            Some("part\n")
        );
        for rule in [Success, Any] {
            assert_eq!(run_command("/no/such/program", &[], limit, rule), None);

            let started = Instant::now();
            assert_eq!(sh("exec sleep 30", Duration::from_millis(200), rule), None);
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the command is stopped"
            );
        }

        // Output above the limit is cut, and the command still ends.
        let long = sh("head -c 3000000 /dev/zero | tr '\\0' 'x'", limit, Success).unwrap();
        assert_eq!(long.len() as u64, MAX_COMMAND_OUTPUT_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_keeps_the_output_open_does_not_hold_the_profiler() {
        // The shell ends at once, and `sleep` keeps the output pipe open.
        for rule in [ExitRule::Success, ExitRule::Any] {
            let started = Instant::now();
            assert_eq!(
                run_command(
                    "/bin/sh",
                    &["-c", "sleep 8 & echo started"],
                    Duration::from_millis(300),
                    rule
                ),
                None
            );
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "the profiler does not wait for the process that holds the output"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_runs_only_from_a_listed_path() {
        assert_eq!(
            trusted_program(&["/no/such/dir/sh", "/bin/sh", "/usr/bin/env"]),
            Some("/bin/sh")
        );
        // A directory is not a program, and a bare name is not searched in `PATH`.
        assert_eq!(trusted_program(&["/no/such/program", "/bin", "sh"]), None);
        assert_eq!(trusted_program(&[]), None);
        assert_eq!(run_trusted(&["/no/such/program"], &[], ExitRule::Any), None);
        assert_eq!(
            run_trusted(
                &["/no/such/sh", "/bin/sh"],
                &["-c", "echo hello"],
                ExitRule::Success
            )
            .as_deref(),
            Some("hello\n")
        );

        // Every listed path is absolute and in a system directory.
        for path in SYSCTL_PATHS
            .iter()
            .chain(&SYSTEM_PROFILER_PATHS)
            .chain(&NVIDIA_SMI_PATHS)
            .chain(&ROCM_SMI_PATHS)
        {
            assert!(
                ["/usr/", "/opt/rocm/"]
                    .iter()
                    .any(|dir| path.starts_with(dir)),
                "{path}"
            );
            assert!(!path.contains(".."), "{path}");
        }
    }

    // ---- the engine probe ----

    #[test]
    fn rates_are_computed_from_the_timings() {
        let rates = throughput_from_timings(
            model(),
            300,
            31,
            Duration::from_millis(250),
            Duration::from_millis(1250),
        );
        assert_eq!(rates.prefill_tps, Some(1200.0));
        assert_eq!(rates.decode_tps, Some(30.0));
        assert_eq!((rates.time_to_first_token_ms, rates.total_ms), (250, 1250));

        let none = |input, output, first_ms, total_ms| {
            let rates = throughput_from_timings(
                model(),
                input,
                output,
                Duration::from_millis(first_ms),
                Duration::from_millis(total_ms),
            );
            (rates.prefill_tps.is_none(), rates.decode_tps.is_none())
        };
        // No prompt tokens, one generated token, and a first text at the end of the job.
        assert_eq!(none(0, 10, 100, 200), (true, false));
        assert_eq!(none(10, 1, 100, 200), (false, true));
        assert_eq!(none(10, 0, 100, 200), (false, true));
        assert_eq!(none(10, 10, 200, 200), (false, true));
        assert_eq!(none(10, 10, 0, 0), (true, true));
        // A first text after the end is taken as the end.
        let late = throughput_from_timings(
            model(),
            10,
            10,
            Duration::from_millis(900),
            Duration::from_millis(300),
        );
        assert_eq!(late.time_to_first_token_ms, 300);
        assert_eq!(late.decode_tps, None);
    }

    /// An engine that takes a fixed time for the prompt and for each piece of text.
    struct TimedBackend {
        prefill: Duration,
        pieces: usize,
        per_piece: Duration,
        usage: BackendUsage,
        fail: Option<JobFailedReason>,
        seen: std::sync::Mutex<Vec<BackendRequest>>,
    }

    impl TimedBackend {
        fn new(prefill_ms: u64, pieces: usize, per_piece_ms: u64) -> Self {
            Self {
                prefill: Duration::from_millis(prefill_ms),
                pieces,
                per_piece: Duration::from_millis(per_piece_ms),
                usage: BackendUsage {
                    input_tokens: 400,
                    output_tokens: pieces as u64,
                },
                fail: None,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl InferenceBackend for TimedBackend {
        async fn list_models(&self) -> Result<Vec<ModelSpec>, BackendError> {
            Ok(Vec::new())
        }

        async fn run_chat(
            &self,
            req: BackendRequest,
            tx: mpsc::Sender<BackendEvent>,
            cancel: CancellationToken,
        ) -> Result<BackendUsage, BackendError> {
            self.seen.lock().unwrap().push(req);
            if let Some(reason) = self.fail {
                return Err(BackendError::new(reason, "scripted failure"));
            }
            tokio::time::sleep(self.prefill).await;
            for _ in 0..self.pieces {
                if cancel.is_cancelled() {
                    break;
                }
                let _ = tx.send(BackendEvent::delta("tok")).await;
                tokio::time::sleep(self.per_piece).await;
            }
            let _ = tx.send(BackendEvent::Finish("length".into())).await;
            Ok(self.usage)
        }
    }

    #[tokio::test]
    async fn the_probe_times_a_real_run() {
        let backend = TimedBackend::new(60, 11, 10);
        let measured = probe_engine_tps(&backend, &model(), Duration::from_secs(30))
            .await
            .unwrap();
        assert!(measured.time_to_first_token_ms >= 60);
        assert!(measured.total_ms >= 160);
        // 400 prompt tokens in 60 ms or more, and 10 tokens in 100 ms or more.
        let prefill = measured.prefill_tps.unwrap();
        let decode = measured.decode_tps.unwrap();
        assert!(prefill > 0.0 && prefill <= 400.0 / 0.060, "{prefill}");
        assert!(decode > 0.0 && decode <= 10.0 / 0.100, "{decode}");
        assert_eq!(measured.model, model());
        assert_eq!((measured.input_tokens, measured.output_tokens), (400, 11));

        // The probe job holds data only: one user message and a short output limit.
        let seen = backend.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let request = &seen[0];
        assert_eq!(request.model, model());
        assert_eq!(request.max_tokens, Some(PROBE_MAX_TOKENS));
        assert_eq!(request.temperature, Some(0.0));
        assert!(!request.logprobs && request.seed.is_none() && request.top_logprobs.is_none());
        assert_eq!(request.messages.len(), 1);
        assert_eq!(request.messages[0].role, "user");
        assert!(request.messages[0].content.len() > 1000);
    }

    #[tokio::test]
    async fn a_probe_that_takes_too_long_or_fails_is_an_error() {
        let slow = TimedBackend::new(60_000, 5, 10);
        let error = probe_engine_tps(&slow, &model(), Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(error.reason, JobFailedReason::EngineUnavailable);
        assert!(error.detail.contains("in time"));

        let mut failing = TimedBackend::new(0, 0, 0);
        failing.fail = Some(JobFailedReason::OutOfMemory);
        let error = probe_engine_tps(&failing, &model(), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(error.reason, JobFailedReason::OutOfMemory);

        // An engine that generates nothing gives no rate, and no error.
        let mut silent = TimedBackend::new(10, 0, 0);
        silent.usage = BackendUsage {
            input_tokens: 0,
            output_tokens: 0,
        };
        let measured = probe_engine_tps(&silent, &model(), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!((measured.prefill_tps, measured.decode_tps), (None, None));
    }
}
