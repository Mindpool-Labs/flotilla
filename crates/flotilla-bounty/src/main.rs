//! `flotilla-bounty`: the verifiable bounties coordinator.
//!
//! The operator token comes from `FLOTILLA_BOUNTY_OPERATOR_TOKEN` or `--operator-token-file`,
//! never from a command-line value. Key files hold 64 hex digits and must have mode `0600`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use flotilla_bounty::{
    BountyConfig, BountyService, IsolatedProcessVerifier, ServiceParts, SystemClock,
};
use flotilla_settlement_core::{format_hex, parse_hex_fixed, Address, SigningKey};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "flotilla-bounty",
    version,
    about = "The Flotilla verifiable bounties coordinator"
)]
struct Cli {
    /// The listen address.
    #[arg(long, default_value = "127.0.0.1:8090")]
    listen: SocketAddr,
    /// The SQLite ledger file.
    #[arg(long)]
    db: PathBuf,
    /// The bundle directory.
    #[arg(long)]
    bundles: PathBuf,
    /// The chain of the bounty vault.
    #[arg(long)]
    chain_id: u64,
    /// The bounty vault address.
    #[arg(long, value_parser = parse_address)]
    vault: Address,
    /// The coordinator key file.
    #[arg(long)]
    coordinator_key: PathBuf,
    /// The verifier attestor key file. Without it, tasks must name no attestor.
    #[arg(long)]
    attestor_key: Option<PathBuf>,
    /// A file that holds the operator bearer token.
    #[arg(long)]
    operator_token_file: Option<PathBuf>,
    /// The fee rate, in basis points.
    #[arg(long, default_value_t = 0)]
    fee_bps: u64,
    /// The fee account.
    #[arg(long, value_parser = parse_address)]
    fee_address: Option<Address>,
    /// The holdback rate, in basis points.
    #[arg(long, default_value_t = 0)]
    holdback_bps: u64,
    /// The holdback window, in seconds after the receipt epoch's anchor.
    #[arg(long, default_value_t = 0)]
    holdback_window_secs: u64,
    /// The skill credential issuer.
    #[arg(long, value_parser = parse_address)]
    skill_issuer: Option<Address>,
    /// A directory of verifier executables, each installed under its SHA-256 digest.
    #[arg(long)]
    verifiers: PathBuf,
    /// The verifier wall-clock limit, in seconds.
    #[arg(long, default_value_t = 300)]
    verifier_timeout_secs: u64,
    /// The captured output limit per stream, in bytes.
    #[arg(long, default_value_t = 1 << 20)]
    verifier_max_output_bytes: usize,
    /// A sandbox launcher and its arguments, placed before every verifier command. Required:
    /// the coordinator never runs a verifier directly.
    #[arg(long, num_args = 1.., allow_hyphen_values = true, required = true)]
    launcher: Vec<OsString>,
    /// The most verifications the host runs at once.
    #[arg(long, default_value_t = 4)]
    max_concurrent_verifications: usize,
    /// How long a passed submission waits for the contributor's signature, in seconds.
    #[arg(long, default_value_t = 86_400)]
    signature_ttl_secs: u64,
    /// The lease length, in seconds.
    #[arg(long, default_value_t = 3_600)]
    lease_secs: u64,
    /// The most unexpired leases one contributor may hold.
    #[arg(long, default_value_t = 4)]
    max_active_leases: u64,
}

fn parse_address(text: &str) -> Result<Address, String> {
    parse_hex_fixed::<20>(text).map_err(|e| e.to_string())
}

fn read_secret(path: &Path) -> Result<Zeroizing<String>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} must be a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o077 != 0 {
            return Err(format!("{} must have mode 0600", path.display()));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Zeroizing::new(text.trim().to_owned()))
}

fn load_key(path: &Path) -> Result<SigningKey, String> {
    let text = read_secret(path)?;
    let bytes = Zeroizing::new(parse_hex_fixed::<32>(&text).map_err(|e| e.to_string())?);
    SigningKey::from_bytes(&bytes).map_err(|e| e.to_string())
}

async fn run(cli: Cli) -> Result<(), String> {
    let operator_token = match (
        &cli.operator_token_file,
        std::env::var("FLOTILLA_BOUNTY_OPERATOR_TOKEN"),
    ) {
        (Some(path), _) => read_secret(path)?.to_string(),
        (None, Ok(token)) => token,
        (None, Err(_)) => {
            return Err("set FLOTILLA_BOUNTY_OPERATOR_TOKEN or pass --operator-token-file".into())
        }
    };
    let mut runner = IsolatedProcessVerifier::new(
        Duration::from_secs(cli.verifier_timeout_secs),
        cli.verifier_max_output_bytes,
        cli.launcher.clone(),
    )
    .map_err(|e| e.to_string())?;
    for digest in runner
        .install_dir(&cli.verifiers)
        .map_err(|e| e.to_string())?
    {
        tracing::info!(verifier = %format_hex(&digest), "verifier installed");
    }
    let mut config = BountyConfig::new(cli.chain_id, cli.vault, cli.bundles.clone());
    config.fee_bps = cli.fee_bps;
    config.fee_address = cli.fee_address.unwrap_or([0; 20]);
    config.holdback_bps = cli.holdback_bps;
    config.holdback_window_secs = cli.holdback_window_secs;
    config.skill_issuer = cli.skill_issuer;
    config.lease_secs = cli.lease_secs;
    config.max_active_leases = cli.max_active_leases;
    config.max_concurrent_verifications = cli.max_concurrent_verifications;
    config.signature_ttl_secs = cli.signature_ttl_secs;
    let parts = ServiceParts {
        coordinator: load_key(&cli.coordinator_key)?,
        attestor: cli.attestor_key.as_deref().map(load_key).transpose()?,
        operator_token,
        runner: Arc::new(runner),
        clock: Arc::new(SystemClock),
    };
    let svc = Arc::new(BountyService::open(config, &cli.db, parts).map_err(|e| e.to_string())?);
    tracing::info!(
        coordinator = %format_hex(&svc.coordinator_address()),
        listen = %cli.listen,
        "flotilla-bounty listening"
    );
    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .map_err(|e| e.to_string())?;
    axum::serve(listener, flotilla_bounty::http::router(svc))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }
}
