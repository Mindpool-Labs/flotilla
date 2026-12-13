//! The Flotilla provider agent binary.
//!
//! With no subcommand, the agent serves chat jobs from a coordinator. The `profile`
//! subcommand prints the hardware and engine profile of this machine as JSON, and connects
//! to no coordinator.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use flotilla_agent::{
    detect_hardware, load_or_generate_key, probe_engine_tps, run_agent, AgentConfig,
    DirectoryAttestationSource, EngineKind, EngineThroughput, HardwareProfile, InferenceBackend,
    OpenAiHttpBackend, OwnerPolicy, ScheduleWindow,
};
use flotilla_protocol::{Address, CapabilityProfile, ModelId, PrivacyClass};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

/// How long the throughput probe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(60);

/// Serve chat jobs from a coordinator on a local inference engine.
#[derive(Debug, Parser)]
#[command(
    name = "flotilla-agent",
    version,
    about,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// The coordinator's provider endpoint, for example wss://host/ws/provider. A ws:// URL
    /// is accepted only for 127.0.0.1, localhost or [::1].
    #[arg(long, required = true)]
    coordinator_url: Option<String>,

    /// The coordinator account to expect, as 0x and 40 hex digits. The agent registers only
    /// with a coordinator that names this account.
    #[arg(long, value_parser = parse_address)]
    expected_coordinator: Option<Address>,

    /// The chain identifier to expect. The agent registers only with a coordinator that names
    /// this chain.
    #[arg(long)]
    expected_chain_id: Option<u64>,

    /// Accept a ws:// URL for a host that is not a loopback host. The connection is then not
    /// encrypted, and the endpoint is not authenticated.
    #[arg(long)]
    allow_insecure_ws: bool,

    /// The local OpenAI-compatible engine. With --class p1, the host must be 127.0.0.1,
    /// localhost or [::1], because the agent sends the opened sealed requests to it.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    engine_url: String,

    /// The server behind the engine URL: auto, llama-server, vllm or mlx. With auto, the
    /// agent reads the kind from the engine's model list.
    #[arg(long, default_value_t = EngineKind::Auto, value_parser = parse_engine_kind)]
    engine_kind: EngineKind,

    /// The provider key file. A key is generated there when the file does not exist.
    #[arg(long, required = true)]
    key_path: Option<PathBuf>,

    /// The most jobs to run at once.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    max_concurrency: u32,

    /// The models to offer, separated by commas. The default is every model the engine lists.
    #[arg(long, value_delimiter = ',', value_parser = parse_model)]
    models: Option<Vec<ModelId>>,

    /// The hours of the day, in UTC, in which jobs are accepted, as START-END. For example
    /// 22-6 accepts jobs from 22:00 to 06:00. The default is every hour.
    #[arg(long, value_parser = parse_window)]
    window_hours: Option<ScheduleWindow>,

    /// The accelerator memory to report, in MiB. The default is the memory the agent reads
    /// from this machine.
    #[arg(long)]
    vram_mb: Option<u64>,

    /// The prompt-processing rate to report, in tokens per second. The default is the rate
    /// the agent measures on the engine, or an estimate for the hardware.
    #[arg(long, alias = "prefill-tps", value_parser = parse_rate)]
    est_prefill_tps: Option<f64>,

    /// The generation rate to report, in tokens per second. The default is the rate the
    /// agent measures on the engine, or an estimate for the hardware.
    #[arg(long, alias = "decode-tps", value_parser = parse_rate)]
    est_decode_tps: Option<f64>,

    /// Do not run a short job on the engine at startup to measure its rates. The rates that
    /// are not given then come from an estimate for the hardware.
    #[arg(long)]
    no_engine_probe: bool,

    /// Ask the engine to report token counts on each stream. Some engines report counts only
    /// when asked.
    #[arg(long)]
    request_usage: bool,

    /// The privacy class to claim: p0 serves plaintext jobs; p1 also serves sealed jobs on
    /// attested AMD SEV-SNP and NVIDIA confidential-computing hardware. p1 needs
    /// --attestation-dir.
    #[arg(long = "class", default_value_t = PrivacyClass::P0, value_parser = parse_class)]
    class: PrivacyClass,

    /// The directory of the hardware attestation evidence: the AMD and NVIDIA certificates,
    /// and the evidence helper or the per-session evidence files. Used with --class p1 only.
    #[arg(long)]
    attestation_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the hardware and engine profile of this machine as JSON.
    Profile(ProfileArgs),
}

/// The arguments of the `profile` subcommand.
#[derive(Debug, Args)]
struct ProfileArgs {
    /// The local OpenAI-compatible engine.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    engine_url: String,

    /// The server behind the engine URL: auto, llama-server, vllm or mlx.
    #[arg(long, default_value_t = EngineKind::Auto, value_parser = parse_engine_kind)]
    engine_kind: EngineKind,

    /// The concurrency limit to show in the capability profile.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    max_concurrency: u32,

    /// Run one short job on the engine and measure its rates.
    #[arg(long)]
    probe: bool,

    /// The model for the measurement. The default is the first model the engine lists.
    #[arg(long, value_parser = parse_model)]
    model: Option<ModelId>,

    /// Ask the engine to report token counts on the measurement stream.
    #[arg(long)]
    request_usage: bool,
}

fn parse_engine_kind(text: &str) -> Result<EngineKind, String> {
    text.parse::<EngineKind>().map_err(|e| e.to_string())
}

fn parse_model(text: &str) -> Result<ModelId, String> {
    ModelId::new(text.trim()).map_err(|e| e.to_string())
}

fn parse_address(text: &str) -> Result<Address, String> {
    flotilla_protocol::parse_hex_fixed::<20>(text.trim()).map_err(|e| e.to_string())
}

fn parse_window(text: &str) -> Result<ScheduleWindow, String> {
    ScheduleWindow::parse(text).map_err(|e| e.to_string())
}

fn parse_class(text: &str) -> Result<PrivacyClass, String> {
    PrivacyClass::parse(text.trim()).ok_or_else(|| "the class must be p0 or p1".to_string())
}

/// Checks that `--attestation-dir` is given exactly when the class is p1.
fn attestation_dir_for(
    class: PrivacyClass,
    dir: Option<&std::path::Path>,
) -> Result<Option<&std::path::Path>, &'static str> {
    match (class, dir) {
        (PrivacyClass::P1, None) => Err("--class p1 needs --attestation-dir"),
        (PrivacyClass::P1, Some(dir)) => Ok(Some(dir)),
        (PrivacyClass::P0, Some(_)) => Err("--attestation-dir is used with --class p1 only"),
        (PrivacyClass::P0, None) => Ok(None),
    }
}

/// Checks that the engine of a p1 agent is on this machine.
///
/// A p1 agent sends the opened text of sealed requests to its engine, and the engine URL may
/// be plain `http://`. So with class p1 the URL host must be a loopback host: `localhost`, or
/// a loopback address such as `127.0.0.1` or `[::1]`. The URL is read with the parser that
/// the engine client uses, so the check and the connection agree on the host.
fn check_engine_url_for(class: PrivacyClass, engine_url: &str) -> Result<(), &'static str> {
    if class != PrivacyClass::P1 {
        return Ok(());
    }
    let url =
        reqwest::Url::parse(engine_url.trim()).map_err(|_| "--engine-url is not a valid URL")?;
    // The parser writes an IPv4 host as four decimal numbers and an IPv6 host in brackets.
    let loopback = match url.host_str() {
        Some(host) if host.eq_ignore_ascii_case("localhost") => true,
        Some(host) => match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|address| address.is_loopback()),
            None => host
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|address| address.is_loopback()),
        },
        None => false,
    };
    if loopback {
        Ok(())
    } else {
        Err("--class p1 needs an --engine-url on this machine: 127.0.0.1, localhost or [::1]")
    }
}

fn parse_rate(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(rate) if rate.is_finite() && rate >= 0.0 => Ok(rate),
        _ => Err("the rate must be a finite number that is not negative".to_string()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let result = match cli.command {
        Some(Command::Profile(ref args)) => profile(args).await,
        None => run(cli).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// The capability numbers the owner gave on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
struct CapabilityOverrides {
    vram_mb: Option<u64>,
    est_prefill_tps: Option<f64>,
    est_decode_tps: Option<f64>,
}

impl CapabilityOverrides {
    /// Whether every number is given, so nothing is read from the machine.
    fn is_complete(&self) -> bool {
        self.vram_mb.is_some() && self.has_rates()
    }

    /// Whether both rates are given, so the engine is not measured.
    fn has_rates(&self) -> bool {
        self.est_prefill_tps.is_some() && self.est_decode_tps.is_some()
    }

    /// The profile to report: each given number as it is, and each other number from
    /// `detected`.
    fn apply(&self, detected: CapabilityProfile) -> CapabilityProfile {
        CapabilityProfile {
            max_concurrency: detected.max_concurrency,
            vram_mb: self.vram_mb.unwrap_or(detected.vram_mb),
            est_prefill_tps: self.est_prefill_tps.unwrap_or(detected.est_prefill_tps),
            est_decode_tps: self.est_decode_tps.unwrap_or(detected.est_decode_tps),
        }
    }
}

/// Reads the hardware of this machine on a blocking thread.
async fn hardware_profile() -> Result<HardwareProfile, Box<dyn std::error::Error>> {
    Ok(tokio::task::spawn_blocking(detect_hardware).await?)
}

/// Measures the engine on `model`, or on the first model the engine lists. The result is an
/// error text when the engine has no model or the measurement fails.
async fn measure_engine(
    backend: &OpenAiHttpBackend,
    model: Option<&ModelId>,
) -> Result<EngineThroughput, String> {
    let model = match model {
        Some(model) => model.clone(),
        None => backend
            .list_models()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .next()
            .map(|spec| spec.model_id)
            .ok_or_else(|| "the engine lists no model".to_string())?,
    };
    probe_engine_tps(backend, &model, PROBE_LIMIT)
        .await
        .map_err(|e| e.to_string())
}

/// The capability profile the agent reports: the owner's numbers, and for each number the
/// owner did not give, the number read from this machine and its engine.
async fn startup_capability(
    overrides: CapabilityOverrides,
    max_concurrency: u32,
    probe: bool,
    backend: &OpenAiHttpBackend,
    model: Option<&ModelId>,
) -> Result<CapabilityProfile, Box<dyn std::error::Error>> {
    // The starting numbers are only placeholders when the owner gave every number.
    if overrides.is_complete() {
        return Ok(overrides.apply(CapabilityProfile {
            max_concurrency,
            vram_mb: 0,
            est_prefill_tps: 0.0,
            est_decode_tps: 0.0,
        }));
    }
    let hardware = hardware_profile().await?;
    tracing::info!(
        os = %hardware.os,
        arch = %hardware.arch,
        memory_mb = hardware.memory_mb,
        accelerators = hardware.accelerators.len(),
        accelerator_memory_mb = hardware.accelerator_memory_mb(),
        "the hardware profile is read"
    );
    let measured = if probe && !overrides.has_rates() {
        match measure_engine(backend, model).await {
            Ok(measured) => {
                tracing::info!(
                    model = %measured.model,
                    prefill_tps = ?measured.prefill_tps,
                    decode_tps = ?measured.decode_tps,
                    "the engine rates are measured"
                );
                Some(measured)
            }
            Err(error) => {
                tracing::warn!(%error, "the engine rates are not measured; estimates are reported");
                None
            }
        }
    } else {
        None
    };
    Ok(overrides.apply(hardware.capability_profile(max_concurrency, measured.as_ref())))
}

/// Builds the report of the `profile` subcommand.
///
/// The report always holds the hardware. An engine that does not answer gives `ready: false`
/// and an error text, and the report is still complete.
async fn profile_report(args: &ProfileArgs, hardware: &HardwareProfile) -> Result<Value, String> {
    let backend = OpenAiHttpBackend::new(&args.engine_url)
        .map_err(|e| e.to_string())?
        .with_engine_kind(args.engine_kind)
        .with_usage_request(args.request_usage);

    let ready = backend.check_ready().await;
    let (kind, models) = match &ready {
        Ok(()) => (
            backend.resolved_engine_kind().await.ok(),
            backend.list_models().await.unwrap_or_default(),
        ),
        Err(_) => (None, Vec::new()),
    };
    let measured = if args.probe && ready.is_ok() {
        Some(measure_engine(&backend, args.model.as_ref()).await)
    } else {
        None
    };
    let throughput = measured.as_ref().and_then(|m| m.as_ref().ok());
    let capability = hardware.capability_profile(args.max_concurrency, throughput);

    Ok(json!({
        "hardware": hardware,
        "engine": {
            // The address is printed with no user name, password, query or fragment.
            "url": backend.redacted_url(),
            "configured_kind": args.engine_kind.as_str(),
            "kind": kind.map(EngineKind::as_str),
            "ready": ready.is_ok(),
            "error": ready.as_ref().err().map(ToString::to_string),
            "models": models,
            "throughput": throughput,
            "throughput_error": measured.as_ref().and_then(|m| m.as_ref().err()),
        },
        "capability": capability,
    }))
}

/// Runs the `profile` subcommand: prints the report on standard output.
async fn profile(args: &ProfileArgs) -> Result<(), Box<dyn std::error::Error>> {
    let hardware = hardware_profile().await?;
    let report = profile_report(args, &hardware).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let coordinator_url = cli
        .coordinator_url
        .ok_or("the coordinator URL is not given")?;
    // The evidence is checked before anything else starts, so a missing or malformed file
    // stops the agent at once.
    check_engine_url_for(cli.class, &cli.engine_url)?;
    let attestation = match attestation_dir_for(cli.class, cli.attestation_dir.as_deref())? {
        None => None,
        Some(dir) => {
            let source = DirectoryAttestationSource::open(dir)?;
            tracing::info!(
                dir = %source.directory().display(),
                helper = source.uses_helper(),
                "the attestation evidence is readable"
            );
            Some(Arc::new(source))
        }
    };
    let key_path = cli.key_path.ok_or("the key path is not given")?;
    let key = Arc::new(load_or_generate_key(&key_path)?);
    tracing::info!(
        provider = %flotilla_protocol::format_hex(&key.address()),
        "the provider key is loaded"
    );

    let backend = Arc::new(
        OpenAiHttpBackend::new(&cli.engine_url)?
            .with_engine_kind(cli.engine_kind)
            .with_usage_request(cli.request_usage),
    );

    let overrides = CapabilityOverrides {
        vram_mb: cli.vram_mb,
        est_prefill_tps: cli.est_prefill_tps,
        est_decode_tps: cli.est_decode_tps,
    };
    let capability = startup_capability(
        overrides,
        cli.max_concurrency,
        !cli.no_engine_probe,
        &backend,
        cli.models.as_ref().and_then(|models| models.first()),
    )
    .await?;
    tracing::info!(
        engine_kind = %cli.engine_kind,
        vram_mb = capability.vram_mb,
        est_prefill_tps = capability.est_prefill_tps,
        est_decode_tps = capability.est_decode_tps,
        "the capability profile is set"
    );

    let mut policy = OwnerPolicy::new(cli.max_concurrency)?;
    if let Some(window) = cli.window_hours {
        policy = policy.with_window(window);
    }
    policy = policy.with_allowed_class(cli.class)?;
    let mut config = AgentConfig::new(coordinator_url, policy);
    config.attestation =
        attestation.map(|source| source as Arc<dyn flotilla_agent::AttestationSource>);
    config.models = cli.models;
    config.vram_mb = capability.vram_mb;
    config.est_prefill_tps = capability.est_prefill_tps;
    config.est_decode_tps = capability.est_decode_tps;
    config.expected_coordinator = cli.expected_coordinator;
    config.expected_chain_id = cli.expected_chain_id;
    config.allow_insecure_ws = cli.allow_insecure_ws;
    if config.expected_coordinator.is_none() {
        tracing::warn!(
            "no expected coordinator account is set; the agent registers with the account the endpoint names"
        );
    }

    let shutdown = CancellationToken::new();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tracing::info!("stopping");
            }
            shutdown.cancel();
        }
    });

    run_agent(config, key, backend, shutdown).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }

    #[test]
    fn every_documented_flag_parses() {
        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "--coordinator-url",
            "ws://127.0.0.1:9000/ws/provider",
            "--engine-url",
            "http://127.0.0.1:8081",
            "--key-path",
            "/var/lib/flotilla/provider.key",
            "--max-concurrency",
            "2",
            "--models",
            "llama-3.1-8b:q4,qwen3-8b",
            "--window-hours",
            "22-6",
            "--expected-coordinator",
            "0x00112233445566778899aabbccddeeff00112233",
            "--expected-chain-id",
            "137",
            "--allow-insecure-ws",
            "--engine-kind",
            "llama-server",
            "--vram-mb",
            "24564",
            "--est-prefill-tps",
            "1500",
            "--est-decode-tps",
            "45.5",
            "--no-engine-probe",
        ])
        .unwrap();
        assert_eq!(cli.engine_kind, EngineKind::LlamaServer);
        assert_eq!(cli.vram_mb, Some(24564));
        assert_eq!(cli.est_prefill_tps, Some(1500.0));
        assert_eq!(cli.est_decode_tps, Some(45.5));
        assert!(cli.no_engine_probe);
        assert_eq!(
            cli.expected_coordinator,
            Some([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff, 0x00, 0x11, 0x22, 0x33
            ])
        );
        assert_eq!(cli.expected_chain_id, Some(137));
        assert!(cli.allow_insecure_ws);
        assert!(cli.command.is_none());
        assert_eq!(
            cli.coordinator_url.as_deref(),
            Some("ws://127.0.0.1:9000/ws/provider")
        );
        assert_eq!(
            cli.key_path.as_deref(),
            Some(std::path::Path::new("/var/lib/flotilla/provider.key"))
        );
        assert_eq!(cli.engine_url, "http://127.0.0.1:8081");
        assert_eq!(cli.max_concurrency, 2);
        assert_eq!(
            cli.models.unwrap(),
            vec![
                ModelId::new("llama-3.1-8b:q4").unwrap(),
                ModelId::new("qwen3-8b").unwrap()
            ]
        );
        assert_eq!(cli.window_hours, Some(ScheduleWindow::new(22, 6).unwrap()));
        assert!(!cli.request_usage);
        assert_eq!(cli.class, PrivacyClass::P0);
        assert!(cli.attestation_dir.is_none());
    }

    #[test]
    fn class_p1_needs_an_attestation_directory_and_p0_takes_none() {
        let base = [
            "flotilla-agent",
            "--coordinator-url",
            "wss://coordinator.example/ws/provider",
            "--key-path",
            "k",
        ];
        let with = |extra: &[&str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };
        let cli = with(&["--class", "p1", "--attestation-dir", "/etc/flotilla/attest"]).unwrap();
        assert_eq!(cli.class, PrivacyClass::P1);
        assert_eq!(
            attestation_dir_for(cli.class, cli.attestation_dir.as_deref()),
            Ok(Some(std::path::Path::new("/etc/flotilla/attest")))
        );

        let cli = with(&["--class", "p1"]).unwrap();
        assert_eq!(
            attestation_dir_for(cli.class, cli.attestation_dir.as_deref()),
            Err("--class p1 needs --attestation-dir")
        );
        let cli = with(&["--attestation-dir", "/etc/flotilla/attest"]).unwrap();
        assert_eq!(cli.class, PrivacyClass::P0);
        assert_eq!(
            attestation_dir_for(cli.class, cli.attestation_dir.as_deref()),
            Err("--attestation-dir is used with --class p1 only")
        );
        let cli = with(&["--class", "p0"]).unwrap();
        assert_eq!(
            attestation_dir_for(cli.class, cli.attestation_dir.as_deref()),
            Ok(None)
        );
        for bad in ["p2", "P1", "", "plaintext"] {
            assert!(with(&["--class", bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn class_p1_needs_an_engine_on_this_machine() {
        for url in [
            "http://127.0.0.1:8080",
            "http://localhost:8080/v1",
            "http://LOCALHOST",
            "http://[::1]:8000",
            "https://127.0.0.1",
            "http://127.0.0.2:8080",
            "http://127.1:8080",
        ] {
            assert_eq!(check_engine_url_for(PrivacyClass::P1, url), Ok(()), "{url}");
        }
        for url in [
            "http://10.0.0.5:8080",
            "http://engine.example:8080",
            "https://engine.example",
            "http://localhost.example",
            "http://127.0.0.1.example",
            "http://127.0.0.1@engine.example",
            "http://[::2]:8080",
            "http://[::ffff:127.0.0.1]",
            "http://0.0.0.0:8080",
            "not a url",
            "",
        ] {
            assert!(
                check_engine_url_for(PrivacyClass::P1, url).is_err(),
                "{url}"
            );
        }
        // A p0 agent sends only plaintext jobs, so any engine host is accepted.
        assert_eq!(
            check_engine_url_for(PrivacyClass::P0, "http://engine.example:8080"),
            Ok(())
        );
    }

    #[tokio::test]
    async fn class_p1_with_an_engine_on_another_host_stops_at_once() {
        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "--coordinator-url",
            "ws://127.0.0.1:1/ws/provider",
            "--key-path",
            "/no/such/dir/provider.key",
            "--class",
            "p1",
            "--attestation-dir",
            "/no/such/attestation/dir",
            "--engine-url",
            "http://engine.example:8080",
        ])
        .unwrap();
        let error = run(cli).await.unwrap_err().to_string();
        assert!(error.contains("--engine-url"), "{error}");
        assert!(!std::path::Path::new("/no/such/dir/provider.key").exists());
    }

    #[tokio::test]
    async fn class_p1_with_an_unreadable_attestation_directory_stops_at_once() {
        let missing = std::env::temp_dir().join("flotilla-agent-no-such-attestation-dir");
        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "--coordinator-url",
            "ws://127.0.0.1:1/ws/provider",
            "--key-path",
            "/no/such/dir/provider.key",
            "--class",
            "p1",
            "--attestation-dir",
            missing.to_str().unwrap(),
        ])
        .unwrap();
        let error = run(cli).await.unwrap_err().to_string();
        assert!(error.contains("does not exist"), "{error}");
        assert!(!std::path::Path::new("/no/such/dir/provider.key").exists());

        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "--coordinator-url",
            "ws://127.0.0.1:1/ws/provider",
            "--key-path",
            "/no/such/dir/provider.key",
            "--class",
            "p1",
        ])
        .unwrap();
        let error = run(cli).await.unwrap_err().to_string();
        assert_eq!(error, "--class p1 needs --attestation-dir");
    }

    #[test]
    fn defaults_and_refusals() {
        let base = [
            "flotilla-agent",
            "--coordinator-url",
            "ws://h/ws",
            "--key-path",
            "k",
        ];
        let cli = Cli::try_parse_from(base).unwrap();
        assert_eq!(cli.engine_url, "http://127.0.0.1:8080");
        assert_eq!(cli.max_concurrency, 1);
        assert!(cli.models.is_none());
        assert!(cli.window_hours.is_none());
        assert!(cli.expected_coordinator.is_none());
        assert!(cli.expected_chain_id.is_none());
        assert_eq!(cli.engine_kind, EngineKind::Auto);
        // With no override, the numbers come from the machine and the engine.
        assert_eq!(
            (cli.vram_mb, cli.est_prefill_tps, cli.est_decode_tps),
            (None, None, None)
        );
        assert!(!cli.no_engine_probe);
        assert!(
            !cli.allow_insecure_ws,
            "an unencrypted connection is off by default"
        );

        let with = |extra: &[&str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };
        assert!(with(&["--max-concurrency", "0"]).is_err());
        assert!(with(&["--window-hours", "25-3"]).is_err());
        assert!(with(&["--window-hours", "7-7"]).is_err());
        assert!(with(&["--models", "has space"]).is_err());
        assert!(with(&["--est-decode-tps", "-1"]).is_err());
        assert!(with(&["--est-decode-tps", "nan"]).is_err());
        assert!(with(&["--expected-coordinator", "0x1234"]).is_err());
        assert!(with(&[
            "--expected-coordinator",
            "00112233445566778899aabbccddeeff00112233"
        ])
        .is_err());
        assert!(with(&["--expected-chain-id", "polygon"]).is_err());
        assert!(Cli::try_parse_from(["flotilla-agent", "--key-path", "k"]).is_err());
        assert!(Cli::try_parse_from(["flotilla-agent", "--coordinator-url", "ws://h/ws"]).is_err());
        assert!(Cli::try_parse_from(["flotilla-agent"]).is_err());
        assert!(with(&["--engine-kind", "ollama"]).is_err());
        assert!(with(&["--vram-mb", "-1"]).is_err());
        assert!(with(&["--est-prefill-tps", "inf"]).is_err());
    }

    #[test]
    fn every_engine_kind_and_the_short_rate_names_parse() {
        let with = |extra: &[&str]| {
            let mut args = vec![
                "flotilla-agent",
                "--coordinator-url",
                "ws://h/ws",
                "--key-path",
                "k",
            ];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args).unwrap()
        };
        for kind in EngineKind::ALL {
            assert_eq!(with(&["--engine-kind", kind.as_str()]).engine_kind, kind);
        }
        let cli = with(&["--prefill-tps", "900", "--decode-tps", "25"]);
        assert_eq!(cli.est_prefill_tps, Some(900.0));
        assert_eq!(cli.est_decode_tps, Some(25.0));
    }

    #[test]
    fn the_profile_subcommand_needs_no_coordinator_and_no_key() {
        let cli = Cli::try_parse_from(["flotilla-agent", "profile"]).unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("not the profile subcommand");
        };
        assert_eq!(args.engine_url, "http://127.0.0.1:8080");
        assert_eq!(args.engine_kind, EngineKind::Auto);
        assert_eq!(args.max_concurrency, 1);
        assert!(!args.probe && !args.request_usage);
        assert!(args.model.is_none());

        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "profile",
            "--engine-url",
            "http://127.0.0.1:8000",
            "--engine-kind",
            "vllm",
            "--max-concurrency",
            "4",
            "--probe",
            "--model",
            "qwen3-8b",
            "--request-usage",
        ])
        .unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("not the profile subcommand");
        };
        assert_eq!(args.engine_url, "http://127.0.0.1:8000");
        assert_eq!(args.engine_kind, EngineKind::Vllm);
        assert_eq!(args.max_concurrency, 4);
        assert!(args.probe && args.request_usage);
        assert_eq!(args.model, Some(ModelId::new("qwen3-8b").unwrap()));

        assert!(Cli::try_parse_from(["flotilla-agent", "profile", "--engine-kind", "x"]).is_err());
        assert!(
            Cli::try_parse_from(["flotilla-agent", "profile", "--max-concurrency", "0"]).is_err()
        );
        // The serve arguments and the subcommand do not mix.
        assert!(Cli::try_parse_from([
            "flotilla-agent",
            "--coordinator-url",
            "ws://h/ws",
            "--key-path",
            "k",
            "profile"
        ])
        .is_err());
    }

    fn nvidia_machine() -> HardwareProfile {
        HardwareProfile::from_outputs(&flotilla_agent::ProbeOutputs {
            os: "linux".into(),
            arch: "x86_64".into(),
            logical_cpus: 16,
            nvidia_smi: Some("NVIDIA GeForce RTX 4090, 24564\n".into()),
            meminfo: Some("MemTotal: 65777512 kB\n".into()),
            ..Default::default()
        })
    }

    #[test]
    fn each_override_replaces_one_detected_number() {
        let detected = nvidia_machine().capability_profile(2, None);
        assert_eq!(
            detected,
            CapabilityProfile {
                max_concurrency: 2,
                vram_mb: 24564,
                est_prefill_tps: 2000.0,
                est_decode_tps: 60.0,
            }
        );

        let none = CapabilityOverrides::default();
        assert!(!none.is_complete() && !none.has_rates());
        assert_eq!(none.apply(detected.clone()), detected);

        let vram = CapabilityOverrides {
            vram_mb: Some(0),
            ..none
        };
        assert!(!vram.is_complete());
        assert_eq!(
            vram.apply(detected.clone()),
            CapabilityProfile {
                vram_mb: 0,
                ..detected.clone()
            }
        );

        let rates = CapabilityOverrides {
            est_prefill_tps: Some(700.0),
            est_decode_tps: Some(0.0),
            ..none
        };
        assert!(rates.has_rates() && !rates.is_complete());
        assert_eq!(
            rates.apply(detected.clone()),
            CapabilityProfile {
                est_prefill_tps: 700.0,
                est_decode_tps: 0.0,
                ..detected.clone()
            }
        );

        let one_rate = CapabilityOverrides {
            est_decode_tps: Some(12.0),
            ..none
        };
        assert!(!one_rate.has_rates());
        let applied = one_rate.apply(detected.clone());
        assert_eq!(
            (applied.est_prefill_tps, applied.est_decode_tps),
            (2000.0, 12.0)
        );

        let all = CapabilityOverrides {
            vram_mb: Some(8192),
            est_prefill_tps: Some(500.0),
            est_decode_tps: Some(30.0),
        };
        assert!(all.is_complete());
    }

    #[tokio::test]
    async fn complete_overrides_read_nothing_from_the_machine_or_the_engine() {
        // Nothing listens on this address. With every number given, no request is made.
        let backend = OpenAiHttpBackend::new("http://127.0.0.1:1").unwrap();
        let all = CapabilityOverrides {
            vram_mb: Some(8192),
            est_prefill_tps: Some(500.0),
            est_decode_tps: Some(30.0),
        };
        assert_eq!(
            startup_capability(all, 3, true, &backend, None)
                .await
                .unwrap(),
            CapabilityProfile {
                max_concurrency: 3,
                vram_mb: 8192,
                est_prefill_tps: 500.0,
                est_decode_tps: 30.0,
            }
        );
    }

    #[tokio::test]
    async fn an_engine_that_does_not_answer_leaves_the_estimates() {
        let backend = OpenAiHttpBackend::new("http://127.0.0.1:1").unwrap();
        let overrides = CapabilityOverrides {
            vram_mb: Some(4096),
            ..Default::default()
        };
        for probe in [true, false] {
            let capability = startup_capability(overrides, 1, probe, &backend, None)
                .await
                .unwrap();
            assert_eq!(capability.vram_mb, 4096);
            assert!(capability.est_prefill_tps.is_finite() && capability.est_prefill_tps > 0.0);
            assert!(capability.est_decode_tps.is_finite() && capability.est_decode_tps > 0.0);
        }
    }

    #[tokio::test]
    async fn the_profile_report_is_complete_when_the_engine_does_not_answer() {
        let cli = Cli::try_parse_from([
            "flotilla-agent",
            "profile",
            "--engine-url",
            "http://127.0.0.1:1/v1",
            "--engine-kind",
            "mlx",
            "--max-concurrency",
            "2",
            "--probe",
        ])
        .unwrap();
        let Some(Command::Profile(args)) = cli.command else {
            panic!("not the profile subcommand");
        };
        let report = profile_report(&args, &nvidia_machine()).await.unwrap();
        assert_eq!(
            report,
            json!({
                "hardware": {
                    "os": "linux",
                    "arch": "x86_64",
                    "cpu_model": null,
                    "cpu_cores": 16,
                    "memory_mb": 64235,
                    "accelerators": [
                        {"kind": "nvidia", "name": "NVIDIA GeForce RTX 4090", "memory_mb": 24564}
                    ]
                },
                "engine": {
                    "url": "http://127.0.0.1:1",
                    "configured_kind": "mlx",
                    "kind": null,
                    "ready": false,
                    "error": "engine_unavailable: the engine is not reachable: could not connect",
                    "models": [],
                    "throughput": null,
                    "throughput_error": null
                },
                "capability": {
                    "max_concurrency": 2,
                    "vram_mb": 24564,
                    "est_prefill_tps": 2000.0,
                    "est_decode_tps": 60.0
                }
            })
        );

        let bad = ProfileArgs {
            engine_url: "ftp://127.0.0.1".into(),
            ..args
        };
        assert!(profile_report(&bad, &nvidia_machine()).await.is_err());
    }

    #[tokio::test]
    async fn the_profile_report_prints_no_credentials_of_the_engine_url() {
        for (engine_url, printed) in [
            (
                "http://operator:hunter2@127.0.0.1:1/v1",
                "http://127.0.0.1:1",
            ),
            (
                "http://operator:hunter2@127.0.0.1:1/base?api_key=hunter2#hunter2",
                "http://127.0.0.1:1/base",
            ),
            ("http://127.0.0.1:1/?token=hunter2", "http://127.0.0.1:1"),
        ] {
            let cli =
                Cli::try_parse_from(["flotilla-agent", "profile", "--engine-url", engine_url])
                    .unwrap();
            let Some(Command::Profile(args)) = cli.command else {
                panic!("not the profile subcommand");
            };
            let report = profile_report(&args, &nvidia_machine()).await.unwrap();
            assert_eq!(report["engine"]["url"], printed, "{engine_url}");
            let text = serde_json::to_string_pretty(&report).unwrap();
            for secret in ["hunter2", "operator", "api_key", "token"] {
                assert!(!text.contains(secret), "{engine_url}: {secret}");
            }
        }
    }
}
