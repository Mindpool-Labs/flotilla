//! The Flotilla coordinator server.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use flotilla_coordinator::batches::{spawn_batch_worker, BatchWorkerConfig};
use flotilla_coordinator::canary::{spawn_canary_runner, CanaryConfig};
use flotilla_coordinator::ledger_store::{
    is_valid_api_token, LedgerStore, DEFAULT_HOLDBACK_WINDOW_SECS,
};
use flotilla_coordinator::{
    key, run_server, spawn_holdback_releaser, CoordinatorConfig, CoordinatorState,
};
use flotilla_protocol::canary::CanarySpec;
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::{
    format_hex, parse_hex_fixed, Address, AttestationPolicy, ModelId, PrivacyClass,
};
use serde::Deserialize;

/// Runs a Flotilla coordinator: the OpenAI-compatible API, the provider hub and the ledger.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// The address to listen on.
    #[arg(long, default_value = "127.0.0.1:8787")]
    bind: SocketAddr,

    /// The SQLite ledger file. Created if missing.
    #[arg(long, default_value = "flotilla-coordinator.sqlite")]
    db_path: PathBuf,

    /// The coordinator key file. Generated with mode 0600 if missing.
    #[arg(long, default_value = "flotilla-coordinator.key")]
    key_path: PathBuf,

    /// The EIP-712 chain identifier.
    #[arg(long, default_value_t = 137)]
    chain_id: u64,

    /// The EIP-712 verifying contract, as 0x and 40 hex digits.
    #[arg(long, default_value = "0x0000000000000000000000000000000000000000", value_parser = parse_address)]
    verifying_contract: Address,

    /// The coordinator fee, in basis points.
    #[arg(long, default_value_t = 0)]
    fee_bps: u64,

    /// The account that earns the coordinator fee in the cumulative payout tree, as 0x and 40
    /// hex digits. The zero address earns nothing.
    #[arg(long, default_value = "0x0000000000000000000000000000000000000000", value_parser = parse_address)]
    fee_address: Address,

    /// The provider holdback, in basis points of the credit after the fee.
    #[arg(long, default_value_t = 0)]
    holdback_bps: u64,

    /// A JSON file listing model prices:
    /// `[{"model_id":"..","input_micro_usd_per_million":N,"output_micro_usd_per_million":N}]`.
    #[arg(long)]
    prices_json: PathBuf,

    /// Stores an API key if it is not stored yet: `TOKEN:CONSUMER_ID:CLASS:CREDIT_MICRO_USD`.
    /// May be repeated. An existing key keeps its balance. The `FLOTILLA_SEED_API_KEY`
    /// environment variable adds more, one per line, so tokens need not appear in the process
    /// arguments.
    #[arg(long, value_parser = parse_seed)]
    seed_api_key: Vec<SeedKey>,

    /// The most completion bytes one job may stream.
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    max_response_bytes: usize,

    /// How long each receipt's holdback stays locked, in seconds.
    #[arg(long, default_value_t = DEFAULT_HOLDBACK_WINDOW_SECS)]
    holdback_window_secs: u64,

    /// How often matured holdback is released into available credit, in seconds.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    holdback_release_interval_secs: u64,

    /// A JSON file listing canary specifications. The spot-checker runs only when it is set.
    #[arg(long)]
    canary_specs_json: Option<PathBuf>,

    /// The time between two canary rounds, in seconds.
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..))]
    canary_interval_secs: u64,

    /// How long a provider takes no job after a penalised canary failure, in seconds.
    #[arg(long, default_value_t = 86_400)]
    canary_quarantine_secs: u64,

    /// The top-k alternatives a canary asks for at each token position.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u8).range(0..=20))]
    canary_top_logprobs: u8,

    /// The longest one canary job may take from dispatch to its end, in seconds.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..))]
    canary_job_timeout_secs: u64,

    /// The most providers one canary round checks at once.
    #[arg(long, default_value_t = 8)]
    canary_concurrency: usize,

    /// The retryable canary refusals in a row that count as a failed canary.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..))]
    canary_refusal_threshold: u32,

    /// The most batch items in flight at once.
    #[arg(long, default_value_t = 4)]
    batch_concurrency: usize,

    /// The free slots a session must keep for interactive jobs after it takes a batch item.
    #[arg(long, default_value_t = 1)]
    batch_interactive_headroom: u32,

    /// The most attempts for one batch item before it fails.
    #[arg(long, default_value_t = 3)]
    batch_max_attempts: u32,

    /// How often the batch worker looks for queued items, in milliseconds.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    batch_poll_interval_ms: u64,

    /// How long a claimed batch item stays leased to this worker, in seconds. Must exceed the
    /// longest run of one item.
    #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
    batch_lease_secs: u64,

    /// A JSON file holding the hardware attestation policy for P1 providers: the pinned AMD and
    /// NVIDIA roots (base64 DER), the allowed SEV-SNP and GPU measurements (0x hex) and the
    /// minimum SEV-SNP TCB. When it is set, a P1 session must carry an attestation that
    /// verifies under it, and the sealed relay serves P1 jobs. When it is not set, every session
    /// runs at P0.
    #[arg(long)]
    attestation_policy_json: Option<PathBuf>,
}

/// The environment variable that holds seed API keys, one per line.
const SEED_ENV: &str = "FLOTILLA_SEED_API_KEY";

#[derive(Debug, Clone)]
struct SeedKey {
    token: String,
    consumer_id: String,
    class: PrivacyClass,
    credit: i64,
}

fn parse_address(s: &str) -> Result<Address, String> {
    parse_hex_fixed(s).map_err(|e| e.to_string())
}

fn parse_seed(s: &str) -> Result<SeedKey, String> {
    let mut parts = s.rsplitn(4, ':');
    let credit = parts.next();
    let class = parts.next();
    let consumer_id = parts.next();
    let token = parts.next();
    let (Some(token), Some(consumer_id), Some(class), Some(credit)) =
        (token, consumer_id, class, credit)
    else {
        return Err("expected TOKEN:CONSUMER_ID:CLASS:CREDIT_MICRO_USD".into());
    };
    if !is_valid_api_token(token) {
        return Err(
            "TOKEN must be 1 to 512 bytes of printable ASCII with no surrounding space".into(),
        );
    }
    Ok(SeedKey {
        token: token.to_owned(),
        consumer_id: consumer_id.to_owned(),
        class: PrivacyClass::parse(class).ok_or("CLASS must be p0 or p1")?,
        credit: credit
            .parse()
            .map_err(|_| "CREDIT_MICRO_USD must be an integer")?,
    })
}

/// Parses the seed keys in the value of [`SEED_ENV`]: one per line, blank lines skipped.
fn parse_seed_env(value: &str) -> Result<Vec<SeedKey>, String> {
    value
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| parse_seed(l).map_err(|e| format!("{SEED_ENV}: {e}")))
        .collect()
}

fn seeds_from_env() -> Result<Vec<SeedKey>, String> {
    match std::env::var(SEED_ENV) {
        Ok(value) => parse_seed_env(&value),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{SEED_ENV} is not valid UTF-8")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceEntry {
    model_id: ModelId,
    input_micro_usd_per_million: u64,
    output_micro_usd_per_million: u64,
}

fn load_canary_specs(path: &PathBuf) -> Result<Vec<CanarySpec>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?)
}

fn worker_configs(
    cli: &Cli,
) -> Result<(BatchWorkerConfig, Option<CanaryConfig>), Box<dyn std::error::Error>> {
    let batch = BatchWorkerConfig {
        concurrency: cli.batch_concurrency,
        interactive_headroom: cli.batch_interactive_headroom,
        max_attempts: cli.batch_max_attempts,
        poll_interval: Duration::from_millis(cli.batch_poll_interval_ms),
        lease: Duration::from_secs(cli.batch_lease_secs),
    };
    batch.validate()?;
    let canary = match &cli.canary_specs_json {
        None => None,
        Some(path) => {
            let config = CanaryConfig {
                specs: load_canary_specs(path)?,
                interval: Duration::from_secs(cli.canary_interval_secs),
                quarantine: Duration::from_secs(cli.canary_quarantine_secs),
                top_logprobs: cli.canary_top_logprobs,
                job_timeout: Duration::from_secs(cli.canary_job_timeout_secs),
                concurrency: cli.canary_concurrency,
                refusal_threshold: cli.canary_refusal_threshold,
            };
            config.validate()?;
            Some(config)
        }
    };
    Ok((batch, canary))
}

fn load_attestation_policy(
    path: &PathBuf,
) -> Result<AttestationPolicy, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let policy: AttestationPolicy =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    policy
        .check()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(policy)
}

fn load_prices(path: &PathBuf) -> Result<Vec<ModelPrice>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let entries: Vec<PriceEntry> =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    Ok(entries
        .into_iter()
        .map(|e| ModelPrice {
            model_id: e.model_id,
            input_micro_usd_per_million: e.input_micro_usd_per_million,
            output_micro_usd_per_million: e.output_micro_usd_per_million,
        })
        .collect())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();

    let attestation_policy = cli
        .attestation_policy_json
        .as_ref()
        .map(load_attestation_policy)
        .transpose()?;
    let max_accepted_class = if attestation_policy.is_some() {
        PrivacyClass::P1
    } else {
        PrivacyClass::P0
    };
    let config = CoordinatorConfig {
        chain_id: cli.chain_id,
        verifying_contract: cli.verifying_contract,
        fee_bps: cli.fee_bps,
        fee_address: cli.fee_address,
        holdback_bps: cli.holdback_bps,
        prices: load_prices(&cli.prices_json)?,
        max_response_bytes: cli.max_response_bytes,
        holdback_window_secs: cli.holdback_window_secs,
        max_accepted_class,
        attestation_policy,
        ..CoordinatorConfig::default()
    };
    config.validate()?;
    if config.attestation_policy.is_some() {
        tracing::info!("P1 attestation policy loaded; the sealed relay is enabled");
    }
    let (batch_config, canary_config) = worker_configs(&cli)?;
    let mut seeds = cli.seed_api_key.clone();
    seeds.extend(seeds_from_env()?);
    let key = key::load_or_generate(&cli.key_path)?;
    // The configured window also times the lots an older ledger gains when it is upgraded.
    let ledger = LedgerStore::open_with_holdback_window(&cli.db_path, cli.holdback_window_secs)?;
    for seed in &seeds {
        let rec = ledger.seed_api_key(&seed.token, &seed.consumer_id, seed.class, seed.credit)?;
        tracing::info!(consumer = %rec.consumer_id, "API key ready");
    }
    let state = CoordinatorState::new(config, key, ledger)?;
    tracing::info!(
        coordinator = %format_hex(&state.coordinator_address()),
        bind = %cli.bind,
        "coordinator starting"
    );

    let listener = tokio::net::TcpListener::bind(cli.bind).await?;
    spawn_holdback_releaser(
        state.clone(),
        Duration::from_secs(cli.holdback_release_interval_secs),
    );
    spawn_batch_worker(state.clone(), batch_config);
    if let Some(canary) = canary_config {
        tracing::info!(canaries = canary.specs.len(), "canary spot-checker enabled");
        spawn_canary_runner(state.clone(), canary);
    }
    run_server(listener, state, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_seed_keys() {
        let s = parse_seed("sk:with:colons:alice:p0:5000").unwrap();
        assert_eq!(s.token, "sk:with:colons");
        assert_eq!(s.consumer_id, "alice");
        assert_eq!(s.class, PrivacyClass::P0);
        assert_eq!(s.credit, 5000);
        assert!(parse_seed("sk:alice:p2:1").is_err());
        assert!(parse_seed("sk:alice:p0:x").is_err());
        assert!(parse_seed("alice:p0:1").is_err());
    }

    #[test]
    fn seed_tokens_follow_the_http_auth_rules() {
        assert!(parse_seed(" sk:alice:p0:1").is_err());
        assert!(parse_seed("sk :alice:p0:1").is_err());
        assert!(parse_seed(":alice:p0:1").is_err());
        assert!(parse_seed(&format!("{}:alice:p0:1", "k".repeat(513))).is_err());
        assert!(parse_seed(&format!("{}:alice:p0:1", "k".repeat(512))).is_ok());
    }

    #[test]
    fn parses_seed_keys_from_the_environment_value() {
        let seeds = parse_seed_env("sk-1:alice:p0:5\n\nsk-2:bob:p0:7\n").unwrap();
        assert_eq!(seeds.len(), 2);
        assert_eq!(seeds[0].token, "sk-1");
        assert_eq!(seeds[1].consumer_id, "bob");
        assert_eq!(seeds[1].credit, 7);
        assert_eq!(parse_seed_env("sk-1:alice:p0:5\r\n").unwrap()[0].credit, 5);
        assert!(parse_seed_env("bad").is_err());
        assert!(parse_seed_env("").unwrap().is_empty());
    }

    #[test]
    fn the_fee_address_flag_defaults_to_the_zero_address() {
        let cli = Cli::try_parse_from(["flotilla-coordinator", "--prices-json", "p.json"]).unwrap();
        assert_eq!(cli.fee_address, [0u8; 20]);

        let text = format!("0x{}", "ab".repeat(20));
        let cli = Cli::try_parse_from([
            "flotilla-coordinator",
            "--prices-json",
            "p.json",
            "--fee-address",
            &text,
        ])
        .unwrap();
        assert_eq!(cli.fee_address, [0xab; 20]);

        for bad in ["0x12", "ab", &"ab".repeat(20)] {
            let args = [
                "flotilla-coordinator",
                "--prices-json",
                "p.json",
                "--fee-address",
                bad,
            ];
            assert!(Cli::try_parse_from(args).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_batch_and_canary_flags_have_safe_defaults() {
        let cli = Cli::try_parse_from(["flotilla-coordinator", "--prices-json", "p.json"]).unwrap();
        assert_eq!(cli.holdback_window_secs, 604_800);
        assert!(cli.canary_specs_json.is_none());
        let (batch, canary) = worker_configs(&cli).unwrap();
        assert!(canary.is_none());
        assert_eq!(batch.concurrency, 4);
        assert_eq!(batch.interactive_headroom, 1);
        assert_eq!(batch.max_attempts, 3);

        for bad in [
            ["--canary-top-logprobs", "21"],
            ["--canary-interval-secs", "0"],
            ["--batch-poll-interval-ms", "0"],
        ] {
            let mut args = vec!["flotilla-coordinator", "--prices-json", "p.json"];
            args.extend(bad);
            assert!(Cli::try_parse_from(args).is_err(), "{bad:?}");
        }
        let cli = Cli::try_parse_from([
            "flotilla-coordinator",
            "--prices-json",
            "p.json",
            "--batch-concurrency",
            "0",
        ])
        .unwrap();
        assert!(worker_configs(&cli).is_err());
    }

    #[test]
    fn loads_canary_specs_from_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("canaries.json");
        std::fs::write(
            &path,
            r#"[{"id":"c-1","model":"m-1","messages":[{"role":"user","content":"2+2="}],
                "seed":1,"max_tokens":4,"expected_text":"4","max_logprob_l1_delta":0.5,
                "min_token_match_ratio":0.9}]"#,
        )
        .unwrap();
        let cli = Cli::try_parse_from([
            "flotilla-coordinator",
            "--prices-json",
            "p.json",
            "--canary-specs-json",
            path.to_str().unwrap(),
        ])
        .unwrap();
        let (_, canary) = worker_configs(&cli).unwrap();
        assert_eq!(canary.unwrap().specs[0].id, "c-1");
        std::fs::write(&path, "[]x").unwrap();
        assert!(worker_configs(&cli).is_err());
    }

    #[test]
    fn loads_an_attestation_policy_from_a_file() {
        let att = flotilla_protocol::attestation::test_pki::TestAttestation::new(
            flotilla_protocol::P1Binding {
                xwing_pubkey_hash: None,
                provider: [1; 20],
                hpke_pubkey: [2; 32],
                session_id: [3; 32],
                session_nonce: [4; 32],
            },
            1_800_000_000,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, serde_json::to_string(&att.policy).unwrap()).unwrap();
        let cli = Cli::try_parse_from([
            "flotilla-coordinator",
            "--prices-json",
            "p.json",
            "--attestation-policy-json",
            path.to_str().unwrap(),
        ])
        .unwrap();
        let loaded =
            load_attestation_policy(cli.attestation_policy_json.as_ref().unwrap()).unwrap();
        assert_eq!(loaded, att.policy);

        let mut empty = att.policy.clone();
        empty.nvidia_roots_der.clear();
        std::fs::write(&path, serde_json::to_string(&empty).unwrap()).unwrap();
        assert!(load_attestation_policy(&path).is_err());
        std::fs::write(&path, "{}").unwrap();
        assert!(load_attestation_policy(&path).is_err());
        assert!(load_attestation_policy(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn the_attestation_policy_flag_is_optional() {
        let cli = Cli::try_parse_from(["flotilla-coordinator", "--prices-json", "p.json"]).unwrap();
        assert!(cli.attestation_policy_json.is_none());
    }

    #[test]
    fn the_cli_is_well_formed() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }
}
