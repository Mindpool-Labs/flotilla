//! `flotilla-chain`: settle Flotilla epochs on an EVM chain and watch the settlement contract.
//!
//! | command | key | what it does |
//! |---|---|---|
//! | `anchor` | coordinator | verifies an epoch bundle, then writes its receipt root |
//! | `post-root` | coordinator | verifies the bundles through an epoch and every on-chain anchor, then posts the payout root |
//! | `activate` | any | promotes a matured pending root |
//! | `claim` | any | claims an account's unpaid amount with its published proof |
//! | `veto` | guardian | vetoes the pending root if it is the expected epoch and root |
//! | `watch` | none | rebuilds every posted root from the bundles under a trusted pricing policy and reports differences |
//! | `verify-receipt` | none | checks one receipt against the bundle, the contract's coordinator and the on-chain anchor |
//! | `fund-campaign` | sponsor | funds a bounty campaign, optionally approving the token first |
//!
//! `--lane inference` (the default) addresses a `FlotillaSettlement` contract and
//! `--lane bounty` a `FlotillaBountySettlement` vault. Every command first checks that the
//! contract's EIP-712 domain separator is the lane's, so a command never acts on the other lane.
//!
//! A pricing policy is a JSON file read by `PricingPolicy::from_file`; a bounty policy is a JSON
//! file read by `BountyPolicy::from_file`. `watch` requires the policy of its lane; `anchor`,
//! `post-root` and `verify-receipt` enforce one when it is given.
//!
//! Every report is JSON on standard output. Logs go to standard error.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use alloy::primitives::U256;
use clap::{Args, Parser, Subcommand};
use flotilla_chain::bounty_bundle::{check_epoch_claims, read_bounty_manifest};
use flotilla_chain::bundle::{read_manifest, read_payout_proofs, DEFAULT_MAX_PROOFS_BYTES};
use flotilla_chain::{
    check_bounty_publication, ensure_lane, find_bounty_receipt, find_receipt, load_signer,
    recompute_bounty, verify_bundle, BountyParams, BountyPolicy, BountyWatchConfig, BountyWatcher,
    ChainError, Lane, PricingPolicy, SettlementClient, VerifyParams, WatchConfig, WatchError,
    WatchReport, Watcher, DEFAULT_CHUNK_SIZE,
};
use flotilla_protocol::bounty::campaign_hash;
use flotilla_protocol::ledger::{verify_payout_proof, PayoutLeaf, PayoutProof};
use flotilla_protocol::settlement_core::keccak256;
use flotilla_protocol::{format_hex, parse_hex_fixed, Address, Bytes32};
use serde_json::json;

/// The exit code when a watch run recommends a veto.
const EXIT_VETO_RECOMMENDED: u8 = 2;

/// The exit code when a receipt does not verify on chain.
const EXIT_NOT_VERIFIED: u8 = 3;

#[derive(Parser)]
#[command(
    name = "flotilla-chain",
    version,
    about = "Settle Flotilla epochs on an EVM chain and watch the settlement contract"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct ChainArgs {
    /// The JSON-RPC endpoint URL.
    #[arg(long)]
    rpc_url: String,
    /// The chain id the endpoint must serve.
    #[arg(long)]
    chain_id: u64,
    /// The settlement contract address.
    #[arg(long, value_parser = parse_address)]
    contract: Address,
    /// The settlement lane of the contract.
    #[arg(long, value_enum, default_value_t = Lane::Inference)]
    lane: Lane,
}

#[derive(Args, Clone)]
struct KeyArgs {
    /// The private key file: 64 hex digits, mode 0600, not a symbolic link.
    #[arg(long)]
    key: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Verify an epoch bundle, then anchor its receipt root under the coordinator key.
    Anchor {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// The directory that holds one bundle directory per epoch.
        #[arg(long)]
        bundles: PathBuf,
        /// The epoch to anchor.
        #[arg(long)]
        epoch: u64,
        /// Where the bundle is published.
        #[arg(long, default_value = "")]
        bundle_uri: String,
        /// A pricing policy file every receipt's amounts must follow.
        #[arg(long, conflicts_with = "bounty_policy")]
        pricing: Option<PathBuf>,
        /// A bounty policy file every bounty manifest and receipt must follow.
        #[arg(long)]
        bounty_policy: Option<PathBuf>,
    },
    /// Verify the bundles through an epoch, then post its cumulative payout root.
    PostRoot {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// The directory that holds one bundle directory per epoch.
        #[arg(long)]
        bundles: PathBuf,
        /// The epoch to post.
        #[arg(long)]
        epoch: u64,
        /// A pricing policy file every receipt's amounts must follow.
        #[arg(long, conflicts_with = "bounty_policy")]
        pricing: Option<PathBuf>,
        /// A bounty policy file every bounty manifest and receipt must follow.
        #[arg(long)]
        bounty_policy: Option<PathBuf>,
    },
    /// Promote a matured pending root to the active root.
    Activate {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
    },
    /// Claim an account's unpaid amount with its published payout proof.
    Claim {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// The directory that holds one bundle directory per epoch.
        #[arg(long)]
        bundles: PathBuf,
        /// The epoch of the active root.
        #[arg(long)]
        epoch: u64,
        /// The account to claim for. The default is the key's account.
        #[arg(long, value_parser = parse_address)]
        account: Option<Address>,
    },
    /// Veto the pending root with the guardian key, only if it is the expected epoch and root.
    Veto {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// The epoch of the pending root the guardian checked.
        #[arg(long)]
        expected_epoch: u64,
        /// The pending root the guardian checked.
        #[arg(long, value_parser = parse_word)]
        expected_root: Bytes32,
    },
    /// Rebuild every posted root from the published bundles and report differences.
    Watch {
        #[command(flatten)]
        chain: ChainArgs,
        /// The directory that holds one bundle directory per epoch.
        #[arg(long)]
        bundles: PathBuf,
        /// The checkpoint file.
        #[arg(long)]
        checkpoint: PathBuf,
        /// The coordinator whose bundles are published.
        #[arg(long, value_parser = parse_address)]
        coordinator: Address,
        /// The first block to scan, normally the contract's deployment block.
        #[arg(long)]
        scan_from_block: u64,
        /// The number of blocks per log request.
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u64,
        /// The fee address every manifest must name.
        #[arg(long, value_parser = parse_address)]
        fee_address: Option<Address>,
        /// The trusted pricing policy file every receipt's amounts must follow.
        #[arg(
            long,
            required_unless_present = "bounty_policy",
            conflicts_with = "bounty_policy"
        )]
        pricing: Option<PathBuf>,
        /// The trusted bounty policy file, for `--lane bounty`.
        #[arg(long)]
        bounty_policy: Option<PathBuf>,
        /// Run once and exit. The exit code is 2 when a veto is recommended.
        #[arg(long)]
        once: bool,
        /// The seconds between runs.
        #[arg(long, default_value_t = 60)]
        interval_secs: u64,
    },
    /// Check one receipt against its bundle and ask the contract whether it is anchored.
    VerifyReceipt {
        #[command(flatten)]
        chain: ChainArgs,
        /// The directory that holds one bundle directory per epoch.
        #[arg(long)]
        bundles: PathBuf,
        /// The epoch of the receipt.
        #[arg(long)]
        epoch: u64,
        /// The job hash of an inference receipt.
        #[arg(long, value_parser = parse_word, required_unless_present = "task_hash", conflicts_with = "task_hash")]
        job_hash: Option<Bytes32>,
        /// The task hash of a bounty receipt.
        #[arg(long, value_parser = parse_word)]
        task_hash: Option<Bytes32>,
        /// The coordinator the receipt must name. The default is the contract's coordinator.
        #[arg(long, value_parser = parse_address)]
        coordinator: Option<Address>,
        /// A pricing policy file every receipt's amounts must follow.
        #[arg(long, conflicts_with = "bounty_policy")]
        pricing: Option<PathBuf>,
        /// A bounty policy file every bounty manifest and receipt must follow.
        #[arg(long)]
        bounty_policy: Option<PathBuf>,
    },
    /// Fund a bounty campaign under the key's account, with `--lane bounty`.
    FundCampaign {
        #[command(flatten)]
        chain: ChainArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// The campaign identifier. The vault derives the campaign hash from the key's account
        /// and the identifier's Keccak-256 digest.
        #[arg(long)]
        campaign_id: String,
        /// The amount, in token base units (micro-USD).
        #[arg(long)]
        amount: u128,
        /// Approve the vault to spend exactly the amount first.
        #[arg(long)]
        approve: bool,
    },
}

fn parse_address(text: &str) -> Result<Address, String> {
    parse_hex_fixed::<20>(text).map_err(|e| e.to_string())
}

fn parse_word(text: &str) -> Result<Bytes32, String> {
    parse_hex_fixed::<32>(text).map_err(|e| e.to_string())
}

fn print(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("a JSON value serializes")
    );
}

fn signing_client(chain: &ChainArgs, key: &KeyArgs) -> Result<SettlementClient, String> {
    let signer = load_signer(&key.key).map_err(|e| e.to_string())?;
    SettlementClient::with_signer(&chain.rpc_url, chain.contract, chain.chain_id, signer)
        .map_err(|e| e.to_string())
}

fn read_client(chain: &ChainArgs) -> Result<SettlementClient, String> {
    SettlementClient::read_only(&chain.rpc_url, chain.contract, chain.chain_id)
        .map_err(|e| e.to_string())
}

fn signer_address(client: &SettlementClient) -> Address {
    client
        .signer_address()
        .expect("a signing client has a signer")
}

/// Fails unless the contract is the lane the command was given.
async fn check_lane(client: &SettlementClient, lane: Lane) -> Result<(), String> {
    ensure_lane(client, lane).await.map_err(|e| e.to_string())
}

/// Fails unless the policy options suit the lane.
fn check_policies(lane: Lane, pricing: Option<&Path>, bounty: Option<&Path>) -> Result<(), String> {
    match (lane, pricing, bounty) {
        (Lane::Inference, _, Some(_)) => {
            Err("--bounty-policy applies to --lane bounty only".into())
        }
        (Lane::Bounty, Some(_), _) => Err("--pricing applies to --lane inference only".into()),
        _ => Ok(()),
    }
}

/// The bounty bundle parameters for `coordinator`, pinned to the policy at `policy`. Every
/// bounty command approves an anchor, a payout or a receipt, so the policy is required.
fn bounty_params_for(
    chain: &ChainArgs,
    coordinator: Address,
    policy: Option<&Path>,
) -> Result<BountyParams, String> {
    let path = policy.ok_or("--lane bounty requires --bounty-policy")?;
    let policy = BountyPolicy::from_file(path).map_err(|e| e.to_string())?;
    Ok(BountyParams::pinned(
        chain.chain_id,
        chain.contract,
        coordinator,
        policy,
    ))
}

/// One watcher run, for either lane.
trait RunOnce {
    async fn run_once(&mut self) -> Result<WatchReport, WatchError>;
}

impl RunOnce for Watcher<SettlementClient> {
    async fn run_once(&mut self) -> Result<WatchReport, WatchError> {
        Watcher::run_once(self).await
    }
}

impl RunOnce for BountyWatcher<SettlementClient> {
    async fn run_once(&mut self) -> Result<WatchReport, WatchError> {
        BountyWatcher::run_once(self).await
    }
}

/// Runs `watcher` once, or forever with `interval_secs` between runs.
async fn watch(
    watcher: &mut impl RunOnce,
    once: bool,
    interval_secs: u64,
) -> Result<ExitCode, String> {
    loop {
        match watcher.run_once().await {
            Ok(report) => {
                print(&serde_json::to_value(&report).expect("a report serializes"));
                if report.veto_recommended() {
                    tracing::warn!("a finding warrants a veto of the pending root");
                }
                if once {
                    return Ok(if report.veto_recommended() {
                        ExitCode::from(EXIT_VETO_RECOMMENDED)
                    } else {
                        ExitCode::SUCCESS
                    });
                }
            }
            Err(e) if !once && is_transient(&e) => {
                tracing::warn!(error = %e, "watch run failed; retrying");
            }
            Err(e) => return Err(e.to_string()),
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

fn load_pricing(path: Option<&Path>) -> Result<Option<PricingPolicy>, String> {
    path.map(PricingPolicy::from_file)
        .transpose()
        .map_err(|e| e.to_string())
}

/// The bundle parameters for `coordinator`, with the pricing policy at `pricing` if given.
fn params_for(
    chain: &ChainArgs,
    coordinator: Address,
    pricing: Option<&Path>,
) -> Result<VerifyParams, String> {
    let mut params = VerifyParams::new(chain.chain_id, chain.contract, coordinator);
    params.pricing = load_pricing(pricing)?;
    Ok(params)
}

async fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Anchor {
            chain,
            key,
            bundles,
            epoch,
            bundle_uri,
            pricing,
            bounty_policy,
        } => {
            check_policies(chain.lane, pricing.as_deref(), bounty_policy.as_deref())?;
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            if chain.lane == Lane::Bounty {
                let params =
                    bounty_params_for(&chain, signer_address(&client), bounty_policy.as_deref())?;
                let rebuilt = recompute_bounty(&client, &bundles, epoch, &params)
                    .await
                    .map_err(|e| e.to_string())?;
                rebuilt.require_anchorable().map_err(|e| e.to_string())?;
                let target = rebuilt.target();
                let manifest = read_bounty_manifest(&bundles, epoch).map_err(|e| e.to_string())?;
                check_epoch_claims(target, &manifest).map_err(|e| e.to_string())?;
                let tx = client
                    .anchor_epoch(epoch, target.receipt_root, target.leaf_count, &bundle_uri)
                    .await
                    .map_err(|e| e.to_string())?;
                print(&json!({
                    "command": "anchor",
                    "lane": "bounty",
                    "epoch": epoch,
                    "receipt_root": format_hex(&target.receipt_root),
                    "receipt_count": target.leaf_count,
                    "transaction": tx,
                }));
                return Ok(ExitCode::SUCCESS);
            }
            let params = params_for(&chain, signer_address(&client), pricing.as_deref())?;
            let rebuilt = verify_bundle(&bundles, epoch, &params).map_err(|e| e.to_string())?;
            let target = rebuilt.target();
            let tx = client
                .anchor_epoch(
                    epoch,
                    target.receipt_root,
                    target.receipt_count,
                    &bundle_uri,
                )
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({
                "command": "anchor",
                "epoch": epoch,
                "receipt_root": format_hex(&target.receipt_root),
                "receipt_count": target.receipt_count,
                "transaction": tx,
            }));
        }
        Command::PostRoot {
            chain,
            key,
            bundles,
            epoch,
            pricing,
            bounty_policy,
        } => {
            check_policies(chain.lane, pricing.as_deref(), bounty_policy.as_deref())?;
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            let coordinator = signer_address(&client);
            if chain.lane == Lane::Bounty {
                let params = bounty_params_for(&chain, coordinator, bounty_policy.as_deref())?;
                let rebuilt = recompute_bounty(&client, &bundles, epoch, &params)
                    .await
                    .map_err(|e| e.to_string())?;
                // An anchor is immutable, and the payout depends on every anchor time.
                let payout = rebuilt.require_anchored().map_err(|e| e.to_string())?;
                check_bounty_publication(&bundles, &rebuilt, &params).map_err(|e| e.to_string())?;
                let tx = client
                    .post_payout_root(
                        epoch,
                        payout.root(),
                        payout.leaf_count(),
                        U256::from(payout.total()),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                print(&json!({
                    "command": "post-root",
                    "lane": "bounty",
                    "epoch": epoch,
                    "root": format_hex(&payout.root()),
                    "leaf_count": payout.leaf_count(),
                    "total": payout.total().to_string(),
                    "transaction": tx,
                }));
                return Ok(ExitCode::SUCCESS);
            }
            let params = params_for(&chain, coordinator, pricing.as_deref())?;
            let rebuilt = verify_bundle(&bundles, epoch, &params).map_err(|e| e.to_string())?;
            // An anchor is immutable, so a root over receipts that disagree with any anchor
            // could never be proven; refuse to post it.
            for summary in &rebuilt.epochs {
                let anchor = client
                    .get_epoch_anchor(coordinator, summary.epoch)
                    .await
                    .map_err(|e| e.to_string())?;
                if !anchor.is_anchored()
                    || anchor.receipt_root != summary.receipt_root
                    || anchor.receipt_count != summary.receipt_count
                {
                    return Err(format!(
                        "epoch {} rebuilds to receipt root {} with {} receipts, but the on-chain anchor is {} with {} receipts{}",
                        summary.epoch,
                        format_hex(&summary.receipt_root),
                        summary.receipt_count,
                        format_hex(&anchor.receipt_root),
                        anchor.receipt_count,
                        if anchor.is_anchored() { "" } else { " (not anchored)" },
                    ));
                }
            }
            let tx = client
                .post_payout_root(
                    epoch,
                    rebuilt.payout.root(),
                    rebuilt.payout.leaf_count(),
                    U256::from(rebuilt.payout.total()),
                )
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({
                "command": "post-root",
                "epoch": epoch,
                "root": format_hex(&rebuilt.payout.root()),
                "leaf_count": rebuilt.payout.leaf_count(),
                "total": rebuilt.payout.total().to_string(),
                "transaction": tx,
            }));
        }
        Command::Activate { chain, key } => {
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            let tx = client
                .activate_pending_root()
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({ "command": "activate", "transaction": tx }));
        }
        Command::Claim {
            chain,
            key,
            bundles,
            epoch,
            account,
        } => {
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            let account = account.unwrap_or_else(|| signer_address(&client));
            let proofs = read_payout_proofs(&bundles, epoch, DEFAULT_MAX_PROOFS_BYTES)
                .map_err(|e| e.to_string())?;
            let entry = proofs
                .proofs
                .iter()
                .find(|p| p.account == account)
                .ok_or_else(|| {
                    format!(
                        "epoch {epoch} has no payout proof for {}",
                        format_hex(&account)
                    )
                })?;
            let proof = PayoutProof {
                index: entry.index,
                leaf: PayoutLeaf {
                    account,
                    cumulative_amount: entry.cumulative_amount,
                },
                siblings: entry.siblings.clone(),
            };
            if !verify_payout_proof(&proofs.root, proofs.leaf_count, &proof) {
                return Err("the published proof does not verify against its own root".into());
            }
            let active = client.get_active_root().await.map_err(|e| e.to_string())?;
            let is_active = active.has_active_root
                && active.root == proofs.root
                && active.leaf_count == proofs.leaf_count;
            if !is_active {
                // The contract activates a matured pending root at the start of a claim.
                let pending = client.get_pending_root().await.map_err(|e| e.to_string())?;
                let matures_now = pending.exists
                    && pending.root == proofs.root
                    && pending.leaf_count == proofs.leaf_count
                    && client
                        .latest_block()
                        .await
                        .map_err(|e| e.to_string())?
                        .timestamp
                        >= client
                            .effective_claimable_at()
                            .await
                            .map_err(|e| e.to_string())?;
                if !matures_now {
                    return Err(format!(
                        "the active root is {} with {} leaves, and no matured pending root matches the proof for {} with {} leaves",
                        format_hex(&active.root),
                        active.leaf_count,
                        format_hex(&proofs.root),
                        proofs.leaf_count
                    ));
                }
            }
            let tx = client
                .claim(
                    entry.index,
                    account,
                    U256::from(entry.cumulative_amount),
                    &entry.siblings,
                )
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({
                "command": "claim",
                "account": format_hex(&account),
                "cumulative_amount": entry.cumulative_amount.to_string(),
                "transaction": tx,
            }));
        }
        Command::Veto {
            chain,
            key,
            expected_epoch,
            expected_root,
        } => {
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            let tx = client
                .veto_pending_root_for(expected_epoch, expected_root)
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({
                "command": "veto",
                "epoch": expected_epoch,
                "root": format_hex(&expected_root),
                "transaction": tx,
            }));
        }
        Command::Watch {
            chain,
            bundles,
            checkpoint,
            coordinator,
            scan_from_block,
            chunk_size,
            fee_address,
            pricing,
            bounty_policy,
            once,
            interval_secs,
        } => {
            check_policies(chain.lane, pricing.as_deref(), bounty_policy.as_deref())?;
            let client = read_client(&chain)?;
            check_lane(&client, chain.lane).await?;
            if chain.lane == Lane::Bounty {
                let policy = bounty_policy
                    .as_deref()
                    .ok_or("--lane bounty requires --bounty-policy")?;
                let policy = BountyPolicy::from_file(policy).map_err(|e| e.to_string())?;
                if fee_address.is_some_and(|a| a != policy.fee_address) {
                    return Err("--fee-address differs from the bounty policy's fee address".into());
                }
                let mut config = BountyWatchConfig::new(
                    chain.chain_id,
                    chain.contract,
                    coordinator,
                    policy,
                    bundles,
                    checkpoint,
                    scan_from_block,
                );
                config.chunk_size = chunk_size;
                let mut watcher = BountyWatcher::open(client, config).map_err(|e| e.to_string())?;
                return watch(&mut watcher, once, interval_secs).await;
            }
            let pricing = pricing.ok_or("--lane inference requires --pricing")?;
            let pricing = PricingPolicy::from_file(&pricing).map_err(|e| e.to_string())?;
            let mut config = WatchConfig::new(
                chain.chain_id,
                chain.contract,
                coordinator,
                pricing,
                bundles,
                checkpoint,
                scan_from_block,
            );
            config.chunk_size = chunk_size;
            config.fee_address = fee_address;
            let mut watcher = Watcher::open(client, config).map_err(|e| e.to_string())?;
            return watch(&mut watcher, once, interval_secs).await;
        }
        Command::VerifyReceipt {
            chain,
            bundles,
            epoch,
            job_hash,
            task_hash,
            coordinator,
            pricing,
            bounty_policy,
        } => {
            check_policies(chain.lane, pricing.as_deref(), bounty_policy.as_deref())?;
            let client = read_client(&chain)?;
            check_lane(&client, chain.lane).await?;
            let coordinator = match coordinator {
                Some(c) => c,
                None => client.get_coordinator().await.map_err(|e| e.to_string())?,
            };
            if chain.lane == Lane::Bounty {
                let task_hash = task_hash.ok_or("--lane bounty requires --task-hash")?;
                let params = bounty_params_for(&chain, coordinator, bounty_policy.as_deref())?;
                let found = find_bounty_receipt(&client, &bundles, epoch, task_hash, &params)
                    .await
                    .map_err(|e| e.to_string())?;
                let anchor = client
                    .get_epoch_anchor(coordinator, epoch)
                    .await
                    .map_err(|e| e.to_string())?;
                let verified = client
                    .verify_anchored_bounty_receipt(
                        &found.line.receipt,
                        found.index,
                        &found.siblings,
                        &found.line.contributor_signature,
                        &found.line.coordinator_signature,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                print(&json!({
                    "command": "verify-receipt",
                    "lane": "bounty",
                    "coordinator": format_hex(&coordinator),
                    "epoch": epoch,
                    "task_hash": format_hex(&task_hash),
                    "index": found.index,
                    "receipt_root": format_hex(&found.receipt_root),
                    "receipt_count": found.leaf_count,
                    "anchor": anchor,
                    "anchor_matches_bundle": anchor.is_anchored()
                        && anchor.receipt_root == found.receipt_root
                        && anchor.receipt_count == found.leaf_count,
                    "verified_on_chain": verified,
                }));
                return Ok(if verified {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(EXIT_NOT_VERIFIED)
                });
            }
            let job_hash = job_hash.ok_or("--lane inference requires --job-hash")?;
            let manifest = read_manifest(&bundles, epoch).map_err(|e| e.to_string())?;
            if manifest.coordinator != coordinator {
                return Err(format!(
                    "the epoch {epoch} bundle names coordinator {}, not {}",
                    format_hex(&manifest.coordinator),
                    format_hex(&coordinator)
                ));
            }
            // The parameters bind the manifest and every receipt line to `coordinator`.
            let params = params_for(&chain, coordinator, pricing.as_deref())?;
            let found =
                find_receipt(&bundles, epoch, job_hash, &params).map_err(|e| e.to_string())?;
            let anchor = client
                .get_epoch_anchor(coordinator, epoch)
                .await
                .map_err(|e| e.to_string())?;
            let verified = client
                .verify_anchored_receipt(
                    &found.line.receipt,
                    found.index,
                    &found.siblings,
                    &found.line.provider_signature,
                    &found.line.coordinator_signature,
                )
                .await
                .map_err(|e| e.to_string())?;
            print(&json!({
                "command": "verify-receipt",
                "coordinator": format_hex(&coordinator),
                "epoch": epoch,
                "job_hash": format_hex(&job_hash),
                "index": found.index,
                "receipt_root": format_hex(&found.receipt_root),
                "receipt_count": found.receipt_count,
                "anchor": anchor,
                "anchor_matches_bundle": anchor.is_anchored()
                    && anchor.receipt_root == found.receipt_root
                    && anchor.receipt_count == found.receipt_count,
                "verified_on_chain": verified,
            }));
            if !verified {
                return Ok(ExitCode::from(EXIT_NOT_VERIFIED));
            }
        }
        Command::FundCampaign {
            chain,
            key,
            campaign_id,
            amount,
            approve,
        } => {
            if chain.lane != Lane::Bounty {
                return Err("fund-campaign requires --lane bounty".into());
            }
            if campaign_id.is_empty() || amount == 0 {
                return Err("the campaign identifier and the amount must not be empty".into());
            }
            let client = signing_client(&chain, &key)?;
            check_lane(&client, chain.lane).await?;
            let sponsor = signer_address(&client);
            let amount = U256::from(amount);
            let approval = if approve {
                Some(
                    client
                        .approve_usdc(chain.contract, amount)
                        .await
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let outcome = client
                .fund_campaign(keccak256(campaign_id.as_bytes()), amount)
                .await
                .map_err(|e| e.to_string())?;
            let expected = campaign_hash(&sponsor, &campaign_id);
            if outcome.funded.campaign_hash != expected || outcome.funded.sponsor != sponsor {
                return Err(format!(
                    "the vault funded campaign {}, not {}",
                    format_hex(&outcome.funded.campaign_hash),
                    format_hex(&expected)
                ));
            }
            print(&json!({
                "command": "fund-campaign",
                "lane": "bounty",
                "campaign_id": campaign_id,
                "campaign_hash": format_hex(&expected),
                "approval": approval,
                "funded": outcome,
            }));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether a watch error may clear on a later run.
fn is_transient(error: &WatchError) -> bool {
    matches!(
        error,
        WatchError::Chain(
            ChainError::Transport(_) | ChainError::Contract(_) | ChainError::Backend(_)
        )
    )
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
    let cli = Cli::parse();
    match run(cli.command).await {
        Ok(code) => code,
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
        let names: Vec<String> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        assert_eq!(
            names,
            [
                "anchor",
                "post-root",
                "activate",
                "claim",
                "veto",
                "watch",
                "verify-receipt",
                "fund-campaign"
            ]
        );
    }

    #[test]
    fn watch_arguments_parse_with_defaults() {
        let cli = Cli::try_parse_from([
            "flotilla-chain",
            "watch",
            "--rpc-url",
            "http://127.0.0.1:8545",
            "--chain-id",
            "31337",
            "--contract",
            &format_hex(&[0x5e; 20]),
            "--bundles",
            "b",
            "--checkpoint",
            "c.json",
            "--coordinator",
            &format_hex(&[0xcc; 20]),
            "--scan-from-block",
            "0",
            "--pricing",
            "pricing.json",
            "--once",
        ])
        .unwrap();
        match cli.command {
            Command::Watch {
                chunk_size,
                once,
                interval_secs,
                coordinator,
                pricing,
                ..
            } => {
                assert_eq!(chunk_size, DEFAULT_CHUNK_SIZE);
                assert!(once);
                assert_eq!(interval_secs, 60);
                assert_eq!(coordinator, [0xcc; 20]);
                assert_eq!(pricing, Some(PathBuf::from("pricing.json")));
            }
            _ => panic!("not watch"),
        }
        // A watcher without a pricing policy is refused.
        assert!(Cli::try_parse_from([
            "flotilla-chain",
            "watch",
            "--rpc-url",
            "http://127.0.0.1:8545",
            "--chain-id",
            "31337",
            "--contract",
            &format_hex(&[0x5e; 20]),
            "--bundles",
            "b",
            "--checkpoint",
            "c.json",
            "--coordinator",
            &format_hex(&[0xcc; 20]),
            "--scan-from-block",
            "0",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "flotilla-chain",
            "veto",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            "0x1234",
            "--key",
            "k"
        ])
        .is_err());
    }

    #[test]
    fn a_veto_names_the_root_it_is_for() {
        let base = [
            "flotilla-chain",
            "veto",
            "--rpc-url",
            "http://127.0.0.1:8545",
            "--chain-id",
            "31337",
            "--contract",
            "0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
            "--key",
            "k",
        ];
        assert!(Cli::try_parse_from(base).is_err());
        let root = format_hex(&[0x66; 32]);
        let mut args = base.to_vec();
        args.extend(["--expected-epoch", "3", "--expected-root", &root]);
        match Cli::try_parse_from(args).unwrap().command {
            Command::Veto {
                expected_epoch,
                expected_root,
                ..
            } => assert_eq!((expected_epoch, expected_root), (3, [0x66; 32])),
            _ => panic!("not veto"),
        }
    }

    #[test]
    fn verify_receipt_and_post_root_take_optional_bindings() {
        let contract = format_hex(&[0x5e; 20]);
        let job = format_hex(&[0x11; 32]);
        let coordinator = format_hex(&[0xcc; 20]);
        let cli = Cli::try_parse_from([
            "flotilla-chain",
            "verify-receipt",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            &contract,
            "--bundles",
            "b",
            "--epoch",
            "0",
            "--job-hash",
            &job,
            "--coordinator",
            &coordinator,
            "--pricing",
            "p.json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::VerifyReceipt { coordinator: Some(c), pricing: Some(_), .. } if c == [0xcc; 20]
        ));
        let cli = Cli::try_parse_from([
            "flotilla-chain",
            "post-root",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            &contract,
            "--key",
            "k",
            "--bundles",
            "b",
            "--epoch",
            "0",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::PostRoot { pricing: None, .. }
        ));
    }

    #[test]
    fn the_bounty_lane_parses_and_keeps_inference_as_the_default() {
        let contract = format_hex(&[0x5e; 20]);
        let coordinator = format_hex(&[0xcc; 20]);
        let base = [
            "flotilla-chain",
            "watch",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            &contract,
            "--bundles",
            "b",
            "--checkpoint",
            "c.json",
            "--coordinator",
            &coordinator,
            "--scan-from-block",
            "0",
        ];
        let mut args = base.to_vec();
        args.extend(["--lane", "bounty", "--bounty-policy", "bounty.json"]);
        match Cli::try_parse_from(args).unwrap().command {
            Command::Watch {
                chain,
                pricing,
                bounty_policy,
                ..
            } => {
                assert_eq!(chain.lane, Lane::Bounty);
                assert_eq!(pricing, None);
                assert_eq!(bounty_policy, Some(PathBuf::from("bounty.json")));
            }
            _ => panic!("not watch"),
        }
        let mut args = base.to_vec();
        args.extend(["--pricing", "p.json"]);
        match Cli::try_parse_from(args).unwrap().command {
            Command::Watch { chain, .. } => assert_eq!(chain.lane, Lane::Inference),
            _ => panic!("not watch"),
        }
        let mut both = base.to_vec();
        both.extend(["--pricing", "p.json", "--bounty-policy", "b.json"]);
        assert!(Cli::try_parse_from(both).is_err());
        let mut unknown = base.to_vec();
        unknown.extend(["--lane", "other", "--pricing", "p.json"]);
        assert!(Cli::try_parse_from(unknown).is_err());

        let task = format_hex(&[0x22; 32]);
        let cli = Cli::try_parse_from([
            "flotilla-chain",
            "verify-receipt",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            &contract,
            "--lane",
            "bounty",
            "--bundles",
            "b",
            "--epoch",
            "0",
            "--task-hash",
            &task,
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::VerifyReceipt { job_hash: None, task_hash: Some(t), .. } if t == [0x22; 32]
        ));
        assert!(check_policies(Lane::Inference, None, Some(Path::new("b.json"))).is_err());
        assert!(check_policies(Lane::Bounty, Some(Path::new("p.json")), None).is_err());
        assert!(check_policies(Lane::Bounty, None, Some(Path::new("b.json"))).is_ok());
    }

    #[test]
    fn fund_campaign_names_the_campaign_and_amount() {
        let cli = Cli::try_parse_from([
            "flotilla-chain",
            "fund-campaign",
            "--rpc-url",
            "u",
            "--chain-id",
            "1",
            "--contract",
            &format_hex(&[0x5e; 20]),
            "--lane",
            "bounty",
            "--key",
            "k",
            "--campaign-id",
            "c1",
            "--amount",
            "5000000",
            "--approve",
        ])
        .unwrap();
        match cli.command {
            Command::FundCampaign {
                campaign_id,
                amount,
                approve,
                ..
            } => assert_eq!(
                (campaign_id.as_str(), amount, approve),
                ("c1", 5_000_000, true)
            ),
            _ => panic!("not fund-campaign"),
        }
    }
}
