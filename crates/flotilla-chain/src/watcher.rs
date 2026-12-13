//! The independent guardian watcher.
//!
//! The watcher holds no key. It reads the current pending root and finalized
//! `PayoutRootPosted` logs, rebuilds each posted root from the published receipt bundles under
//! a trusted [`PricingPolicy`], and reports every difference as a typed [`WatchFinding`]. A
//! guardian acts on the report with a separate, signing `veto` command.
//!
//! ```text
//!   1. pending root ──► rebuild ──► findings + veto window
//!         └── read again: a root or coordinator that changed meanwhile is read once more
//!   2. checkpoint ──► next block ──► finalized head
//!                       │  chunk_size blocks per request
//!                       ▼
//!      logs ──► removed? in range? canonical block hash? ──► rebuild from bundles ──► findings
//!   3. checkpoint block and finalized block still canonical? ──► checkpoint written once
//! ```
//!
//! The pending root is checked first, so a long catch-up scan never delays a veto. The
//! checkpoint advances to the finalized head only after every chunk and the pending root are
//! checked. A run that fails at any step leaves the checkpoint where it was, and the next run
//! scans the same blocks again, so no finding is lost.
//!
//! The checkpoint is a JSON file bound to the chain, the contract, the expected coordinator and
//! the first scanned block. A checkpoint made under another binding is refused, not reused.
//! An exclusive lock on a sibling `.lock` file keeps two watchers off one checkpoint. Each
//! write goes to a new `0600` temporary file that is flushed and then renamed into place.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use alloy::primitives::U256;
use flotilla_protocol::eip712::Eip712Domain;
use flotilla_protocol::{format_hex, Address, Bytes32};
use serde::{Deserialize, Serialize};

use crate::bundle::{check_publication, recompute, PricingPolicy, VerifyParams};
use crate::client::{
    verify_chunk_logs, BlockRef, ChainError, PendingRootView, PostedRootLog, SettlementChain,
};

/// The default number of blocks per log request.
pub const DEFAULT_CHUNK_SIZE: u64 = 1000;

/// The checkpoint format version.
pub const CHECKPOINT_VERSION: u32 = 1;

/// The longest checkpoint file the watcher reads, in bytes.
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;

/// What the watcher watches and where it keeps its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchConfig {
    /// The chain the contract is on.
    pub chain_id: u64,
    /// The settlement contract.
    pub settlement_contract: Address,
    /// The coordinator whose bundles are published.
    pub expected_coordinator: Address,
    /// The fee address every manifest must name, if pinned.
    pub fee_address: Option<Address>,
    /// The trusted rates every receipt's amounts must follow exactly.
    pub pricing: PricingPolicy,
    /// The directory that holds one bundle directory per epoch.
    pub bundles_root: PathBuf,
    /// The checkpoint file.
    pub checkpoint_path: PathBuf,
    /// The first block to scan.
    pub scan_from_block: u64,
    /// The number of blocks per log request.
    pub chunk_size: u64,
}

impl WatchConfig {
    /// A configuration with no pinned fee address and the default chunk size.
    pub fn new(
        chain_id: u64,
        settlement_contract: Address,
        expected_coordinator: Address,
        pricing: PricingPolicy,
        bundles_root: PathBuf,
        checkpoint_path: PathBuf,
        scan_from_block: u64,
    ) -> Self {
        Self {
            chain_id,
            settlement_contract,
            expected_coordinator,
            fee_address: None,
            pricing,
            bundles_root,
            checkpoint_path,
            scan_from_block,
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    /// What this configuration's checkpoint is bound to.
    pub fn checkpoint_binding(&self) -> CheckpointBinding {
        CheckpointBinding {
            chain_id: self.chain_id,
            settlement_contract: self.settlement_contract,
            expected_coordinator: self.expected_coordinator,
            scan_from_block: self.scan_from_block,
            checkpoint_path: self.checkpoint_path.clone(),
            lane: None,
            policy_digest: None,
        }
    }

    /// The bundle verification parameters of this configuration.
    pub fn verify_params(&self) -> VerifyParams {
        let mut params = VerifyParams::new(
            self.chain_id,
            self.settlement_contract,
            self.expected_coordinator,
        );
        params.fee_address = self.fee_address;
        params.pricing = Some(self.pricing.clone());
        params
    }
}

/// What a checkpoint is bound to, and where it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointBinding {
    /// The chain.
    pub chain_id: u64,
    /// The settlement contract.
    pub settlement_contract: Address,
    /// The expected coordinator.
    pub expected_coordinator: Address,
    /// The first block to scan.
    pub scan_from_block: u64,
    /// The checkpoint file.
    pub checkpoint_path: PathBuf,
    /// The lane, for a lane other than inference.
    pub lane: Option<String>,
    /// The canonical digest of the pinned policy, for a lane that pins one in the binding.
    pub policy_digest: Option<Bytes32>,
}

/// The watcher's persisted progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The format version, [`CHECKPOINT_VERSION`].
    pub version: u32,
    /// The chain.
    pub chain_id: u64,
    /// The settlement contract.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub settlement_contract: Address,
    /// The expected coordinator.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub expected_coordinator: Address,
    /// The first block scanned.
    pub scan_from_block: u64,
    /// The last block scanned, or `None` before the first chunk.
    pub last_block_number: Option<u64>,
    /// The hash of the last block scanned.
    #[serde(with = "crate::util::opt_word")]
    pub last_block_hash: Option<Bytes32>,
    /// The lane, absent for inference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    /// The canonical digest of the pinned policy, absent when the binding names none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::util::opt_word"
    )]
    pub policy_digest: Option<Bytes32>,
}

impl Checkpoint {
    /// The checkpoint of a watcher that has scanned nothing.
    pub fn fresh(config: &WatchConfig) -> Self {
        Self::for_binding(&config.checkpoint_binding())
    }

    /// The checkpoint of a watcher with `binding` that has scanned nothing.
    pub fn for_binding(binding: &CheckpointBinding) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            chain_id: binding.chain_id,
            settlement_contract: binding.settlement_contract,
            expected_coordinator: binding.expected_coordinator,
            scan_from_block: binding.scan_from_block,
            last_block_number: None,
            last_block_hash: None,
            lane: binding.lane.clone(),
            policy_digest: binding.policy_digest,
        }
    }

    /// The next block to scan.
    pub fn next_block(&self) -> u64 {
        match self.last_block_number {
            Some(n) => n + 1,
            None => self.scan_from_block,
        }
    }

    fn check_binding(&self, config: &CheckpointBinding) -> Result<(), WatchError> {
        let field = if self.version != CHECKPOINT_VERSION {
            Some("version")
        } else if self.chain_id != config.chain_id {
            Some("chain_id")
        } else if self.settlement_contract != config.settlement_contract {
            Some("settlement_contract")
        } else if self.expected_coordinator != config.expected_coordinator {
            Some("expected_coordinator")
        } else if self.scan_from_block != config.scan_from_block {
            Some("scan_from_block")
        } else if self.lane != config.lane {
            Some("lane")
        } else if self.policy_digest != config.policy_digest {
            Some("policy_digest")
        } else {
            None
        };
        if let Some(field) = field {
            return Err(WatchError::CheckpointBinding { field });
        }
        let consistent = match (self.last_block_number, self.last_block_hash) {
            (None, None) => true,
            (Some(n), Some(_)) => n >= self.scan_from_block,
            _ => false,
        };
        if !consistent {
            return Err(WatchError::CheckpointFormat {
                path: config.checkpoint_path.clone(),
                message:
                    "the last block number and hash must both be set, at or after the first block"
                        .into(),
            });
        }
        Ok(())
    }
}

/// A watcher that cannot start or cannot finish a run.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    /// A chain read failed or returned inconsistent data.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// The configuration is not usable.
    #[error("invalid watcher configuration: {0}")]
    InvalidConfig(String),
    /// The pending root or the coordinator changed while the pending root was rebuilt, twice.
    #[error("the pending root or the coordinator changed while the pending root was checked")]
    PendingRootChanged,
    /// The checkpoint or its lock could not be read or written.
    #[error("checkpoint {path}: {source}")]
    CheckpointIo {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// Another watcher holds the checkpoint lock.
    #[error("checkpoint {0} is locked by another watcher")]
    CheckpointLocked(PathBuf),
    /// The checkpoint path is a symbolic link or not a regular file.
    #[error("checkpoint {0} must be a regular file, not a symbolic link or other file type")]
    CheckpointNotRegularFile(PathBuf),
    /// The checkpoint does not parse or is not consistent.
    #[error("checkpoint {path} is malformed: {message}")]
    CheckpointFormat {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// The checkpoint was made under another binding.
    #[error("the checkpoint was made for another {field}; use a new checkpoint path")]
    CheckpointBinding {
        /// The field that differs.
        field: &'static str,
    },
    /// The block the checkpoint ends at is no longer canonical.
    #[error("checkpoint block {block} has hash {}, but the canonical hash is {}", format_hex(.stored), .canonical.as_ref().map(format_hex).unwrap_or_else(|| "absent".into()))]
    CheckpointReorg {
        /// The block number.
        block: u64,
        /// The hash the checkpoint holds.
        stored: Bytes32,
        /// The canonical hash, if the block exists.
        canonical: Option<Bytes32>,
    },
    /// The checkpoint is past the finalized head.
    #[error("checkpoint block {last} is past the finalized block {finalized}")]
    CheckpointAhead {
        /// The last scanned block.
        last: u64,
        /// The finalized block.
        finalized: u64,
    },
    /// The endpoint or the chain backend serves another chain.
    #[error("the chain backend serves chain {actual}, but the watcher is configured for chain {expected}")]
    ChainIdMismatch {
        /// The configured chain.
        expected: u64,
        /// The chain served.
        actual: u64,
    },
    /// The chain backend reads another contract.
    #[error("the chain backend reads another settlement contract than the configured one")]
    ContractMismatch,
    /// The contract's EIP-712 domain is not the Flotilla domain for this chain and address.
    #[error("the contract domain separator is {}, but {} is required", format_hex(.onchain), format_hex(.expected))]
    DomainMismatch {
        /// The separator the contract reports.
        onchain: Bytes32,
        /// The separator of the configured domain.
        expected: Bytes32,
    },
}

/// One difference between a posted root and what the published bundles prove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchFinding {
    /// A bundle file for an epoch the root covers is not published.
    MissingBundle {
        /// The epoch of the posted root.
        epoch: u64,
        /// What is missing.
        detail: String,
    },
    /// The published receipts cannot be replayed: a bad signature, order, binding or schema.
    InvalidBundle {
        /// The epoch of the posted root.
        epoch: u64,
        /// What is wrong.
        detail: String,
    },
    /// The root was posted by, or is accepted from, another coordinator.
    UnexpectedCoordinator {
        /// The epoch of the posted root.
        epoch: u64,
        /// The coordinator found.
        #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
        coordinator: Address,
    },
    /// An epoch's on-chain anchor is not the receipt root rebuilt from its bundle.
    ReceiptRootMismatch {
        /// The epoch of the posted root.
        epoch: u64,
        /// The epoch whose anchor differs.
        anchored_epoch: u64,
        /// The anchored root, or zero when the epoch is not anchored.
        #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
        anchored_root: Bytes32,
        /// The anchored count.
        anchored_count: u64,
        /// The rebuilt root.
        #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
        computed_root: Bytes32,
        /// The rebuilt count.
        computed_count: u64,
    },
    /// The posted payout root or leaf count is not the rebuilt one.
    PayoutRootMismatch {
        /// The epoch of the posted root.
        epoch: u64,
        /// The posted root.
        #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
        posted_root: Bytes32,
        /// The posted leaf count.
        posted_leaf_count: u64,
        /// The rebuilt root.
        #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
        computed_root: Bytes32,
        /// The rebuilt leaf count.
        computed_leaf_count: u64,
    },
    /// The posted cumulative total is not the rebuilt one.
    PayoutTotalMismatch {
        /// The epoch of the posted root.
        epoch: u64,
        /// The posted total.
        #[serde(with = "crate::util::u256_dec")]
        posted_total: U256,
        /// The rebuilt total.
        #[serde(with = "crate::util::u256_dec")]
        computed_total: U256,
    },
    /// The posted root is correct, but a published manifest claim or payout proof is not.
    PublicationMismatch {
        /// The epoch of the posted root.
        epoch: u64,
        /// What disagrees.
        detail: String,
    },
}

impl WatchFinding {
    /// The epoch of the posted root the finding is about.
    pub fn epoch(&self) -> u64 {
        match self {
            WatchFinding::MissingBundle { epoch, .. }
            | WatchFinding::InvalidBundle { epoch, .. }
            | WatchFinding::UnexpectedCoordinator { epoch, .. }
            | WatchFinding::ReceiptRootMismatch { epoch, .. }
            | WatchFinding::PayoutRootMismatch { epoch, .. }
            | WatchFinding::PayoutTotalMismatch { epoch, .. }
            | WatchFinding::PublicationMismatch { epoch, .. } => *epoch,
        }
    }

    /// Whether the finding means the posted root is wrong or cannot be checked, and so
    /// warrants a veto. A publication mismatch alone does not: the root itself is proven.
    pub fn warrants_veto(&self) -> bool {
        !matches!(self, WatchFinding::PublicationMismatch { .. })
    }
}

/// Whether the pending root can still be vetoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VetoWindow {
    /// Whether the latest block is before the effective claimable time.
    pub eligible: bool,
    /// The timestamp of the latest block.
    pub chain_time: u64,
    /// When the pending root becomes claimable, with time spent paused added.
    pub effective_claimable_at: u64,
    /// The seconds left in the window, as of the latest block.
    pub seconds_remaining: u64,
}

impl VetoWindow {
    /// The window at `chain_time` for a root claimable at `effective_claimable_at`.
    pub fn at(chain_time: u64, effective_claimable_at: u64) -> Self {
        Self {
            eligible: chain_time < effective_claimable_at,
            chain_time,
            effective_claimable_at,
            seconds_remaining: effective_claimable_at.saturating_sub(chain_time),
        }
    }
}

/// The findings for one posted root log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PostedRootReport {
    /// The checked log.
    pub log: PostedRootLog,
    /// The findings; empty when the root is proven.
    pub findings: Vec<WatchFinding>,
}

/// The findings for the current pending root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingRootReport {
    /// The pending root.
    pub pending: PendingRootView,
    /// The findings; empty when the root is proven.
    pub findings: Vec<WatchFinding>,
    /// Whether a veto can still land.
    pub veto: VetoWindow,
}

impl PendingRootReport {
    /// Whether a finding warrants a veto and the window is still open.
    pub fn veto_recommended(&self) -> bool {
        self.veto.eligible && self.findings.iter().any(WatchFinding::warrants_veto)
    }
}

/// The result of one watcher run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchReport {
    /// The finalized head the run scanned to.
    pub finalized: BlockRef,
    /// The first block scanned in this run, if any.
    pub scanned_from: Option<u64>,
    /// The last block scanned in this run, if any.
    pub scanned_to: Option<u64>,
    /// The posted roots found in the scanned range.
    pub posted: Vec<PostedRootReport>,
    /// The current pending root, if one exists.
    pub pending: Option<PendingRootReport>,
}

impl WatchReport {
    /// Whether the pending root should be vetoed now.
    pub fn veto_recommended(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(PendingRootReport::veto_recommended)
    }

    /// Whether any posted or pending root has a finding.
    pub fn has_findings(&self) -> bool {
        self.posted.iter().any(|p| !p.findings.is_empty())
            || self
                .pending
                .as_ref()
                .is_some_and(|p| !p.findings.is_empty())
    }
}

/// An exclusive lock on a checkpoint, held for the watcher's lifetime.
#[derive(Debug)]
pub(crate) struct CheckpointLock {
    _file: fs::File,
}

fn lock_path(checkpoint: &Path) -> PathBuf {
    let mut name = checkpoint.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn tmp_path(checkpoint: &Path) -> PathBuf {
    let mut name = checkpoint.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> WatchError + '_ {
    move |source| WatchError::CheckpointIo {
        path: path.to_path_buf(),
        source,
    }
}

/// Fails if `path` exists and is not a regular file. Returns whether it exists.
fn regular_or_absent(path: &Path) -> Result<bool, WatchError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(WatchError::CheckpointNotRegularFile(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_at(path)(e)),
    }
}

fn private_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

impl CheckpointLock {
    pub(crate) fn acquire(checkpoint: &Path) -> Result<Self, WatchError> {
        let path = lock_path(checkpoint);
        regular_or_absent(&path)?;
        let file = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_at(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(WatchError::CheckpointLocked(path)),
            Err(fs::TryLockError::Error(e)) => Err(io_at(&path)(e)),
        }
    }
}

/// Reads the checkpoint at the configured path, or a fresh one if none exists.
pub fn load_checkpoint(config: &WatchConfig) -> Result<Checkpoint, WatchError> {
    load_bound_checkpoint(&config.checkpoint_binding())
}

/// Reads the checkpoint of `config`, or a fresh one if none exists.
pub fn load_bound_checkpoint(config: &CheckpointBinding) -> Result<Checkpoint, WatchError> {
    let path = &config.checkpoint_path;
    if !regular_or_absent(path)? {
        return Ok(Checkpoint::for_binding(config));
    }
    let file = fs::File::open(path).map_err(io_at(path))?;
    let mut bytes = Vec::new();
    file.take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_at(path))?;
    if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
        return Err(WatchError::CheckpointFormat {
            path: path.clone(),
            message: "the file is too long".into(),
        });
    }
    let checkpoint: Checkpoint =
        serde_json::from_slice(&bytes).map_err(|e| WatchError::CheckpointFormat {
            path: path.clone(),
            message: e.to_string(),
        })?;
    checkpoint.check_binding(config)?;
    Ok(checkpoint)
}

/// Writes `checkpoint` to `path` atomically: a new private file, flushed, then renamed.
pub fn store_checkpoint(path: &Path, checkpoint: &Checkpoint) -> Result<(), WatchError> {
    regular_or_absent(path)?;
    let tmp = tmp_path(path);
    // The caller holds the lock, so a leftover temporary file is from an interrupted write.
    // Removing a symbolic link removes the link, never its target.
    match fs::symlink_metadata(&tmp) {
        Ok(_) => fs::remove_file(&tmp).map_err(io_at(&tmp))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_at(&tmp)(e)),
    }
    let mut bytes = serde_json::to_vec_pretty(checkpoint).expect("a checkpoint serializes");
    bytes.push(b'\n');
    let written = (|| {
        let mut file = private_options().write(true).create_new(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        sync_parent(path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io_at(path)(e));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// The key of a root evaluation, so one run rebuilds each distinct claim once.
pub(crate) type ClaimKey = (u64, Address, Bytes32, u64, U256);

/// The guardian watcher over one chain backend.
#[derive(Debug)]
pub struct Watcher<C> {
    chain: C,
    config: WatchConfig,
    checkpoint: Checkpoint,
    _lock: CheckpointLock,
}

impl<C: SettlementChain> Watcher<C> {
    /// Locks and loads the checkpoint, refusing one made under another binding.
    pub fn open(chain: C, config: WatchConfig) -> Result<Self, WatchError> {
        if config.chunk_size == 0 {
            return Err(WatchError::InvalidConfig(
                "the chunk size must be at least one block".into(),
            ));
        }
        config
            .pricing
            .validate()
            .map_err(|e| WatchError::InvalidConfig(e.to_string()))?;
        let lock = CheckpointLock::acquire(&config.checkpoint_path)?;
        let checkpoint = load_checkpoint(&config)?;
        Ok(Self {
            chain,
            config,
            checkpoint,
            _lock: lock,
        })
    }

    /// The current checkpoint.
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The chain backend.
    pub fn chain(&self) -> &C {
        &self.chain
    }

    /// The configuration.
    pub fn config(&self) -> &WatchConfig {
        &self.config
    }

    async fn check_binding(&self) -> Result<(), WatchError> {
        let expected = Eip712Domain {
            chain_id: self.config.chain_id,
            verifying_contract: self.config.settlement_contract,
        }
        .domain_separator();
        check_chain_binding(
            &self.chain,
            self.config.chain_id,
            self.config.settlement_contract,
            expected,
        )
        .await
    }

    /// Checks the pending root, then scans every finalized block after the checkpoint.
    ///
    /// The checkpoint advances to the finalized head once, after every chunk and the pending
    /// root are checked and the checkpoint block and the finalized block are still canonical.
    /// A run that fails leaves the checkpoint unchanged, so the next run scans the same blocks.
    pub async fn run_once(&mut self) -> Result<WatchReport, WatchError> {
        self.check_binding().await?;
        let this = &*self;
        let (report, next) = scan_once(
            &this.chain,
            this.config.chunk_size,
            &this.config.checkpoint_path,
            &this.checkpoint,
            |(epoch, coordinator, root, leaf_count, total)| {
                this.evaluate(epoch, coordinator, root, leaf_count, total)
            },
        )
        .await?;
        if let Some(next) = next {
            self.checkpoint = next;
        }
        Ok(report)
    }

    /// Rebuilds the claim `(epoch, root, leaf_count, total)` posted by `coordinator` from the
    /// published bundles and the on-chain anchors, and returns every difference.
    pub async fn evaluate(
        &self,
        epoch: u64,
        coordinator: Address,
        root: Bytes32,
        leaf_count: u64,
        total: U256,
    ) -> Result<Vec<WatchFinding>, WatchError> {
        if coordinator != self.config.expected_coordinator {
            return Ok(vec![WatchFinding::UnexpectedCoordinator {
                epoch,
                coordinator,
            }]);
        }
        let params = self.config.verify_params();
        let rebuilt = match recompute(&self.config.bundles_root, epoch, &params) {
            Ok(r) => r,
            Err(e) if e.is_missing() => {
                return Ok(vec![WatchFinding::MissingBundle {
                    epoch,
                    detail: e.to_string(),
                }])
            }
            Err(e) => {
                return Ok(vec![WatchFinding::InvalidBundle {
                    epoch,
                    detail: e.to_string(),
                }])
            }
        };

        let mut findings = Vec::new();
        for summary in &rebuilt.epochs {
            let anchor = self
                .chain
                .epoch_anchor(self.config.expected_coordinator, summary.epoch)
                .await?;
            if !anchor.is_anchored()
                || anchor.receipt_root != summary.receipt_root
                || anchor.receipt_count != summary.receipt_count
            {
                findings.push(WatchFinding::ReceiptRootMismatch {
                    epoch,
                    anchored_epoch: summary.epoch,
                    anchored_root: anchor.receipt_root,
                    anchored_count: anchor.receipt_count,
                    computed_root: summary.receipt_root,
                    computed_count: summary.receipt_count,
                });
            }
        }
        if rebuilt.payout.root() != root || rebuilt.payout.leaf_count() != leaf_count {
            findings.push(WatchFinding::PayoutRootMismatch {
                epoch,
                posted_root: root,
                posted_leaf_count: leaf_count,
                computed_root: rebuilt.payout.root(),
                computed_leaf_count: rebuilt.payout.leaf_count(),
            });
        }
        let computed_total = U256::from(rebuilt.payout.total());
        if computed_total != total {
            findings.push(WatchFinding::PayoutTotalMismatch {
                epoch,
                posted_total: total,
                computed_total,
            });
        }
        match check_publication(&self.config.bundles_root, &rebuilt, &params) {
            Ok(()) => {}
            Err(e) if e.is_missing() => findings.push(WatchFinding::MissingBundle {
                epoch,
                detail: e.to_string(),
            }),
            Err(e) => findings.push(WatchFinding::PublicationMismatch {
                epoch,
                detail: e.to_string(),
            }),
        }
        Ok(findings)
    }
}

/// One watcher run over `chain` from `checkpoint`, with `evaluate` rebuilding each claim.
///
/// The pending root is checked first. Each distinct claim is rebuilt once per run. The new
/// checkpoint is written, and returned, only after every chunk and the pending root are checked
/// and the checkpoint block and the finalized block are still canonical.
pub(crate) async fn scan_once<C, E, F>(
    chain: &C,
    chunk_size: u64,
    checkpoint_path: &Path,
    checkpoint: &Checkpoint,
    mut evaluate: E,
) -> Result<(WatchReport, Option<Checkpoint>), WatchError>
where
    C: SettlementChain,
    E: FnMut(ClaimKey) -> F,
    F: std::future::Future<Output = Result<Vec<WatchFinding>, WatchError>>,
{
    let finalized = chain.finalized_block().await?;
    let previous = match (checkpoint.last_block_number, checkpoint.last_block_hash) {
        (Some(last), Some(stored)) => {
            if last > finalized.number {
                return Err(WatchError::CheckpointAhead {
                    last,
                    finalized: finalized.number,
                });
            }
            ensure_canonical(chain, last, stored).await?;
            Some((last, stored))
        }
        _ => None,
    };

    let mut cache: HashMap<ClaimKey, Vec<WatchFinding>> = HashMap::new();
    let pending = check_pending(chain, &mut cache, &mut evaluate).await?;

    let mut posted = Vec::new();
    let start = checkpoint.next_block();
    let scanned = start <= finalized.number;
    let mut stored = None;
    if scanned {
        let mut from = start;
        loop {
            let to = from.saturating_add(chunk_size - 1).min(finalized.number);
            let raw = chain.posted_root_logs(from, to).await?;
            let logs = verify_chunk_logs(chain, from, to, raw).await?;
            for log in logs {
                let key = (
                    log.epoch,
                    log.coordinator,
                    log.root,
                    log.leaf_count,
                    log.total,
                );
                let findings = evaluate_cached(&mut cache, &mut evaluate, key).await?;
                posted.push(PostedRootReport { log, findings });
            }
            if to == finalized.number {
                break;
            }
            from = to + 1;
        }

        if let Some((last, hash)) = previous {
            ensure_canonical(chain, last, hash).await?;
        }
        ensure_canonical(chain, finalized.number, finalized.hash).await?;
        let mut next = checkpoint.clone();
        next.last_block_number = Some(finalized.number);
        next.last_block_hash = Some(finalized.hash);
        store_checkpoint(checkpoint_path, &next)?;
        stored = Some(next);
    }

    Ok((
        WatchReport {
            finalized,
            scanned_from: scanned.then_some(start),
            scanned_to: scanned.then_some(finalized.number),
            posted,
            pending,
        },
        stored,
    ))
}

/// Fails with [`WatchError::CheckpointReorg`] unless block `number` has hash `expected`.
async fn ensure_canonical<C: SettlementChain>(
    chain: &C,
    number: u64,
    expected: Bytes32,
) -> Result<(), WatchError> {
    let canonical = chain.block_by_number(number).await?.map(|b| b.hash);
    if canonical != Some(expected) {
        return Err(WatchError::CheckpointReorg {
            block: number,
            stored: expected,
            canonical,
        });
    }
    Ok(())
}

/// Rebuilds the pending root, then reads the root and the coordinator again. When either
/// changed meanwhile, the check runs once more; a second change is an error, so findings
/// and a veto window are never paired with another root than the one they are about.
async fn check_pending<C, E, F>(
    chain: &C,
    cache: &mut HashMap<ClaimKey, Vec<WatchFinding>>,
    evaluate: &mut E,
) -> Result<Option<PendingRootReport>, WatchError>
where
    C: SettlementChain,
    E: FnMut(ClaimKey) -> F,
    F: std::future::Future<Output = Result<Vec<WatchFinding>, WatchError>>,
{
    for _ in 0..2 {
        let before = chain.pending_root().await?;
        if !before.exists {
            return Ok(None);
        }
        let coordinator = chain.coordinator().await?;
        let effective = chain.effective_claimable_at().await?;
        let latest = chain.latest_block().await?;
        let key = (
            before.epoch,
            coordinator,
            before.root,
            before.leaf_count,
            before.total,
        );
        let findings = evaluate_cached(cache, evaluate, key).await?;
        let after = chain.pending_root().await?;
        let coordinator_after = chain.coordinator().await?;
        if after == before && coordinator_after == coordinator {
            return Ok(Some(PendingRootReport {
                pending: before,
                findings,
                veto: VetoWindow::at(latest.timestamp, effective),
            }));
        }
    }
    Err(WatchError::PendingRootChanged)
}

async fn evaluate_cached<E, F>(
    cache: &mut HashMap<ClaimKey, Vec<WatchFinding>>,
    evaluate: &mut E,
    key: ClaimKey,
) -> Result<Vec<WatchFinding>, WatchError>
where
    E: FnMut(ClaimKey) -> F,
    F: std::future::Future<Output = Result<Vec<WatchFinding>, WatchError>>,
{
    if let Some(found) = cache.get(&key) {
        return Ok(found.clone());
    }
    let found = evaluate(key).await?;
    cache.insert(key, found.clone());
    Ok(found)
}

/// Fails unless `chain` serves `chain_id` at `contract` and the contract's domain separator is
/// `expected`.
pub(crate) async fn check_chain_binding<C: SettlementChain>(
    chain: &C,
    chain_id: u64,
    contract: Address,
    expected: Bytes32,
) -> Result<(), WatchError> {
    let actual = chain.chain_id().await?;
    if actual != chain_id {
        return Err(WatchError::ChainIdMismatch {
            expected: chain_id,
            actual,
        });
    }
    if chain.expected_chain_id() != chain_id {
        return Err(WatchError::ChainIdMismatch {
            expected: chain_id,
            actual: chain.expected_chain_id(),
        });
    }
    if chain.settlement_contract() != contract {
        return Err(WatchError::ContractMismatch);
    }
    let onchain = chain.domain_separator().await?;
    if onchain != expected {
        return Err(WatchError::DomainMismatch { onchain, expected });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{epoch_dir, MANIFEST_FILE, PROOFS_FILE, RECEIPTS_FILE};
    use crate::testutil::{block_hash, fixture_pricing, Fixture, MockChain, CHAIN_ID, CONTRACT};
    use std::sync::Arc;

    struct Setup {
        fixture: Fixture,
        chain: Arc<MockChain>,
        state: tempfile::TempDir,
    }

    impl Setup {
        /// Two honest epochs, posted at blocks 10 and 15, on a chain finalized at block 30.
        fn honest() -> Self {
            let mut fixture = Fixture::new([0xfe; 20]);
            fixture.add_epoch(&[(0, 100, 10), (1, 60, 6)]);
            fixture.add_epoch(&[(1, 50, 5), (2, 30, 3)]);
            let chain = Arc::new(MockChain::new(CHAIN_ID, CONTRACT, 30));
            chain.publish(&fixture, 2, 10);
            Self {
                fixture,
                chain,
                state: tempfile::tempdir().unwrap(),
            }
        }

        fn config(&self) -> WatchConfig {
            let mut c = WatchConfig::new(
                CHAIN_ID,
                CONTRACT,
                self.fixture.coordinator(),
                fixture_pricing(),
                self.fixture.root().to_path_buf(),
                self.checkpoint_path(),
                0,
            );
            c.chunk_size = 7;
            c
        }

        fn checkpoint_path(&self) -> PathBuf {
            self.state.path().join("watch.json")
        }

        fn open(&self) -> Watcher<Arc<MockChain>> {
            Watcher::open(self.chain.clone(), self.config()).unwrap()
        }

        fn stored(&self) -> Checkpoint {
            serde_json::from_slice(&fs::read(self.checkpoint_path()).unwrap()).unwrap()
        }
    }

    fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }

    fn edit_first_line(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let text = fs::read_to_string(path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        edit(&mut value);
        lines[0] = serde_json::to_string(&value).unwrap();
        fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
    }

    #[tokio::test]
    async fn an_honest_history_has_no_findings_and_the_checkpoint_advances() {
        let s = Setup::honest();
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        assert_eq!(report.posted.len(), 2);
        assert!(report.posted.iter().all(|p| p.findings.is_empty()));
        let pending = report.pending.as_ref().unwrap();
        assert!(pending.findings.is_empty());
        assert!(pending.veto.eligible);
        assert!(!report.veto_recommended());
        assert!(!report.has_findings());
        assert_eq!(
            (report.scanned_from, report.scanned_to),
            (Some(0), Some(30))
        );
        assert_eq!(
            s.chain.log_ranges(),
            vec![(0, 6), (7, 13), (14, 20), (21, 27), (28, 30)]
        );

        let stored = s.stored();
        assert_eq!(stored, *w.checkpoint());
        assert_eq!(stored.last_block_number, Some(30));
        assert_eq!(stored.last_block_hash, Some(block_hash(30, 0)));
        assert_eq!(stored.version, CHECKPOINT_VERSION);

        // Nothing new is finalized: no log request, the pending root is still checked.
        let again = w.run_once().await.unwrap();
        assert!(again.posted.is_empty());
        assert_eq!(again.scanned_from, None);
        assert!(again.pending.is_some());
        assert_eq!(s.chain.log_ranges().len(), 5);

        s.chain.grow(35);
        let third = w.run_once().await.unwrap();
        assert_eq!((third.scanned_from, third.scanned_to), (Some(31), Some(35)));
        assert_eq!(s.chain.log_ranges().last(), Some(&(31, 35)));
    }

    #[tokio::test]
    async fn a_failed_chunk_leaves_the_checkpoint_unchanged_and_no_finding_is_lost() {
        let s = Setup::honest();
        s.chain.with(|st| st.fail_logs_from = Some(14));
        {
            let mut w = s.open();
            assert!(matches!(
                w.run_once().await,
                Err(WatchError::Chain(ChainError::Backend(_)))
            ));
            // Epoch 0 was posted at block 10, in a chunk that completed before the failure;
            // the checkpoint still does not move past it.
            assert_eq!(w.checkpoint().last_block_number, None);
        }
        assert!(!fs::exists(s.checkpoint_path()).unwrap());

        s.chain.with(|st| {
            st.fail_logs_from = None;
            st.log_ranges.clear();
        });
        let mut w = s.open();
        assert_eq!(w.checkpoint().next_block(), 0);
        let report = w.run_once().await.unwrap();
        assert_eq!(
            report
                .posted
                .iter()
                .map(|p| p.log.epoch)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(report.posted.iter().all(|p| p.findings.is_empty()));
        assert_eq!(
            s.chain.log_ranges(),
            vec![(0, 6), (7, 13), (14, 20), (21, 27), (28, 30)]
        );
        assert_eq!(s.stored().last_block_number, Some(30));
        assert!(!fs::exists(tmp_path(&s.checkpoint_path())).unwrap());
    }

    #[tokio::test]
    async fn a_failure_after_a_checkpoint_rescans_from_that_checkpoint() {
        let s = Setup::honest();
        let mut w = s.open();
        w.run_once().await.unwrap();
        assert_eq!(s.stored().last_block_number, Some(30));

        // A tampered root lands at block 33, in the first new chunk; a later chunk fails.
        s.chain.grow(50);
        s.chain.post_log(33, [0x66; 32], 1, 3, 1);
        s.chain.with(|st| st.fail_logs_from = Some(38));
        assert!(w.run_once().await.is_err());
        assert_eq!(s.stored().last_block_number, Some(30));
        assert_eq!(w.checkpoint().last_block_number, Some(30));

        s.chain.with(|st| st.fail_logs_from = None);
        let report = w.run_once().await.unwrap();
        assert_eq!(
            (report.scanned_from, report.scanned_to),
            (Some(31), Some(50))
        );
        assert_eq!(report.posted.len(), 1);
        assert!(report.posted[0]
            .findings
            .iter()
            .any(|f| matches!(f, WatchFinding::PayoutRootMismatch { .. })));
        assert_eq!(s.stored().last_block_number, Some(50));
    }

    #[tokio::test]
    async fn a_reorganization_during_the_scan_stops_the_checkpoint_from_moving() {
        // The finalized block changes while the logs are read.
        let s = Setup::honest();
        s.chain
            .with(|st| st.reorg_on_logs = Some((30, block_hash(30, 1))));
        let mut w = s.open();
        match w.run_once().await {
            Err(WatchError::CheckpointReorg {
                block: 30,
                stored,
                canonical,
            }) => {
                assert_eq!(stored, block_hash(30, 0));
                assert_eq!(canonical, Some(block_hash(30, 1)));
            }
            other => panic!("{other:?}"),
        }
        assert!(!fs::exists(s.checkpoint_path()).unwrap());
        drop(w);

        // The block of an earlier checkpoint changes while the new blocks are read.
        let s = Setup::honest();
        let mut w = s.open();
        w.run_once().await.unwrap();
        s.chain.grow(40);
        s.chain
            .with(|st| st.reorg_on_logs = Some((30, block_hash(30, 1))));
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::CheckpointReorg { block: 30, .. })
        ));
        assert_eq!(s.stored().last_block_number, Some(30));
        assert_eq!(w.checkpoint().last_block_number, Some(30));
    }

    #[tokio::test]
    async fn the_pending_root_is_checked_before_the_scan() {
        let s = Setup::honest();
        // The scripted root equals the current one; reading the pending root consumes it.
        s.chain.with(|st| {
            st.fail_logs_from = Some(0);
            st.pending_script = [st.pending].into_iter().collect();
        });
        let mut w = s.open();
        // The scan fails at its first chunk, after the pending root was read.
        assert!(w.run_once().await.is_err());
        assert_eq!(s.chain.log_ranges(), vec![(0, 6)]);
        assert!(s.chain.with(|st| st.pending_script.is_empty()));
    }

    #[tokio::test]
    async fn a_pending_root_that_changes_during_the_check_is_read_again_or_refused() {
        let s = Setup::honest();
        let honest = s.chain.with(|st| st.pending);
        let tampered = PendingRootView {
            root: [0x66; 32],
            ..honest
        };
        // The root changes once, after the first read: the second pass reports the new root.
        s.chain
            .with(|st| st.pending_script = [tampered].into_iter().collect());
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let pending = report.pending.as_ref().unwrap();
        assert_eq!(pending.pending, tampered);
        assert!(matches!(
            pending.findings[..],
            [WatchFinding::PayoutRootMismatch { posted_root, .. }] if posted_root == [0x66; 32]
        ));
        drop(w);

        // The root keeps changing: no report pairs findings with the wrong root.
        let s = Setup::honest();
        s.chain.with(|st| {
            st.pending_script = (0..8u8)
                .map(|i| PendingRootView {
                    root: [i + 1; 32],
                    ..honest
                })
                .collect()
        });
        let mut w = s.open();
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::PendingRootChanged)
        ));
        assert!(!fs::exists(s.checkpoint_path()).unwrap());
        drop(w);

        // The coordinator keeps changing.
        let s = Setup::honest();
        let coordinator = s.fixture.coordinator();
        s.chain.with(|st| {
            st.coordinator_script = [[0xdd; 20], coordinator, [0xdd; 20], coordinator]
                .into_iter()
                .collect()
        });
        let mut w = s.open();
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::PendingRootChanged)
        ));
    }

    #[tokio::test]
    async fn an_inflated_amount_on_a_valid_receipt_is_an_invalid_bundle() {
        let s = Setup::honest();
        // The coordinator inflates one amount, splits it at the policy's rates, and posts the
        // root of the inflated bundle as the pending root.
        edit_first_line(&epoch_dir(s.fixture.root(), 1).join(RECEIPTS_FILE), |v| {
            let amount = v["amount_micro_usd"].as_u64().unwrap() * 2;
            let fee = amount / 10;
            let holdback = (amount - fee) / 10;
            v["amount_micro_usd"] = amount.into();
            v["fee_micro_usd"] = fee.into();
            v["holdback_micro_usd"] = holdback.into();
            v["available_micro_usd"] = (amount - fee - holdback).into();
        });
        let inflated = crate::bundle::recompute(
            s.fixture.root(),
            1,
            &VerifyParams::new(CHAIN_ID, CONTRACT, s.fixture.coordinator()),
        )
        .unwrap();
        s.chain.with(|st| {
            st.pending.root = inflated.payout.root();
            st.pending.leaf_count = inflated.payout.leaf_count();
            st.pending.total = U256::from(inflated.payout.total());
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert!(
            matches!(
                &findings[..],
                [WatchFinding::InvalidBundle { epoch: 1, detail }]
                    if detail.contains("pricing policy")
            ),
            "{findings:?}"
        );
        assert!(findings[0].warrants_veto());
        assert!(report.veto_recommended());
        // Epoch 0 is untouched and still proven.
        assert!(report.posted[0].findings.is_empty());
    }

    #[tokio::test]
    async fn a_missing_payout_proof_file_recommends_a_veto() {
        let s = Setup::honest();
        fs::remove_file(epoch_dir(s.fixture.root(), 1).join(PROOFS_FILE)).unwrap();
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert!(
            matches!(
                &findings[..],
                [WatchFinding::MissingBundle { epoch: 1, detail }] if detail.contains(PROOFS_FILE)
            ),
            "{findings:?}"
        );
        assert!(findings[0].warrants_veto());
        assert!(report.veto_recommended());
    }

    #[tokio::test]
    async fn an_invalid_pricing_policy_is_refused_at_open() {
        let s = Setup::honest();
        let mut config = s.config();
        config.pricing.fee_bps = 10_001;
        assert!(matches!(
            Watcher::open(s.chain.clone(), config),
            Err(WatchError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn a_checkpoint_made_under_another_binding_is_refused() {
        let s = Setup::honest();
        s.open().run_once().await.unwrap();
        let base = s.config();
        let variants: Vec<(&str, WatchConfig)> = vec![
            (
                "chain_id",
                WatchConfig {
                    chain_id: 1,
                    ..base.clone()
                },
            ),
            (
                "settlement_contract",
                WatchConfig {
                    settlement_contract: [1; 20],
                    ..base.clone()
                },
            ),
            (
                "expected_coordinator",
                WatchConfig {
                    expected_coordinator: [2; 20],
                    ..base.clone()
                },
            ),
            (
                "scan_from_block",
                WatchConfig {
                    scan_from_block: 5,
                    ..base.clone()
                },
            ),
        ];
        for (field, config) in variants {
            match Watcher::open(s.chain.clone(), config) {
                Err(WatchError::CheckpointBinding { field: f }) => assert_eq!(f, field),
                other => panic!("{field}: {other:?}"),
            }
        }
        // The chunk size is not part of the binding.
        let resized = WatchConfig {
            chunk_size: 100,
            ..base.clone()
        };
        assert!(Watcher::open(s.chain.clone(), resized).is_ok());

        edit_json(&s.checkpoint_path(), |v| v["version"] = 2.into());
        assert!(matches!(
            Watcher::open(s.chain.clone(), base.clone()),
            Err(WatchError::CheckpointBinding { field: "version" })
        ));
        edit_json(&s.checkpoint_path(), |v| {
            v["version"] = 1.into();
            v["extra"] = 1.into();
        });
        assert!(matches!(
            Watcher::open(s.chain.clone(), base.clone()),
            Err(WatchError::CheckpointFormat { .. })
        ));
        edit_json(&s.checkpoint_path(), |v| {
            v.as_object_mut().unwrap().remove("extra");
            v["last_block_hash"] = serde_json::Value::Null;
        });
        assert!(matches!(
            Watcher::open(s.chain.clone(), base),
            Err(WatchError::CheckpointFormat { .. })
        ));
    }

    #[tokio::test]
    async fn one_watcher_at_a_time_holds_a_checkpoint() {
        let s = Setup::honest();
        let first = s.open();
        assert!(matches!(
            Watcher::open(s.chain.clone(), s.config()),
            Err(WatchError::CheckpointLocked(_))
        ));
        drop(first);
        assert!(Watcher::open(s.chain.clone(), s.config()).is_ok());
    }

    #[tokio::test]
    async fn symbolic_link_checkpoints_and_a_zero_chunk_size_are_refused() {
        let s = Setup::honest();
        let target = s.state.path().join("elsewhere.json");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, s.checkpoint_path()).unwrap();
        assert!(matches!(
            Watcher::open(s.chain.clone(), s.config()),
            Err(WatchError::CheckpointNotRegularFile(_))
        ));
        let zero = WatchConfig {
            chunk_size: 0,
            ..s.config()
        };
        assert!(matches!(
            Watcher::open(s.chain.clone(), zero),
            Err(WatchError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn a_reorganized_or_rolled_back_checkpoint_block_stops_the_watcher() {
        let s = Setup::honest();
        let mut w = s.open();
        w.run_once().await.unwrap();
        s.chain.with(|st| st.blocks[30].hash = block_hash(30, 1));
        match w.run_once().await {
            Err(WatchError::CheckpointReorg {
                block: 30,
                stored,
                canonical,
            }) => {
                assert_eq!(stored, block_hash(30, 0));
                assert_eq!(canonical, Some(block_hash(30, 1)));
            }
            other => panic!("{other:?}"),
        }
        s.chain.with(|st| {
            st.blocks[30].hash = block_hash(30, 0);
            st.finalized = 25;
        });
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::CheckpointAhead {
                last: 30,
                finalized: 25
            })
        ));
    }

    #[tokio::test]
    async fn removed_out_of_range_and_forked_logs_stop_the_scan() {
        let s = Setup::honest();
        let good = s.chain.make_log(3, [1; 32], 0, 1, 1);
        let cases = vec![
            PostedRootLog {
                removed: true,
                ..good.clone()
            },
            PostedRootLog {
                block_number: Some(29),
                block_hash: Some(block_hash(29, 0)),
                ..good.clone()
            },
            PostedRootLog {
                block_hash: Some(block_hash(3, 1)),
                ..good.clone()
            },
        ];
        for bad in cases {
            let _ = fs::remove_file(s.checkpoint_path());
            s.chain.with(|st| st.injected = vec![bad.clone()]);
            let mut w = s.open();
            let err = w.run_once().await.unwrap_err();
            assert!(
                matches!(
                    err,
                    WatchError::Chain(
                        ChainError::RemovedLog { .. }
                            | ChainError::LogOutOfRange { .. }
                            | ChainError::LogBlockHashMismatch { .. }
                    )
                ),
                "{err:?}"
            );
            // The first chunk failed, so no checkpoint was written.
            assert!(!fs::exists(s.checkpoint_path()).unwrap());
        }
    }

    #[tokio::test]
    async fn a_tampered_root_is_found_and_a_veto_is_recommended_while_the_window_is_open() {
        let s = Setup::honest();
        let honest = s.fixture.epoch(1);
        s.chain.with(|st| {
            st.logs.retain(|l| l.epoch != 1);
            st.pending.root = [0x66; 32];
        });
        s.chain
            .post_log(15, [0x66; 32], 1, honest.leaf_count, honest.total);
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        assert!(report.posted[0].findings.is_empty());
        assert_eq!(
            report.posted[1].findings,
            vec![WatchFinding::PayoutRootMismatch {
                epoch: 1,
                posted_root: [0x66; 32],
                posted_leaf_count: honest.leaf_count,
                computed_root: honest.payout_root,
                computed_leaf_count: honest.leaf_count,
            }]
        );
        let pending = report.pending.as_ref().unwrap();
        assert_eq!(pending.findings, report.posted[1].findings);
        assert!(report.veto_recommended());
        assert_eq!(pending.veto.chain_time, 1_000 + 12 * 30);
        assert_eq!(
            pending.veto.seconds_remaining,
            1_000 + 86_400 - (1_000 + 12 * 30)
        );

        // At the effective claimable time the veto can no longer land.
        s.chain
            .with(|st| st.latest_timestamp = Some(1_000 + 86_400));
        let late = w.run_once().await.unwrap();
        let pending = late.pending.unwrap();
        assert!(!pending.veto.eligible);
        assert_eq!(pending.veto.seconds_remaining, 0);
        assert!(!pending.veto_recommended());

        // A pause extends the window, and the veto is recommended again.
        s.chain
            .with(|st| st.effective_claimable_at = 1_000 + 86_400 + 600);
        assert!(w.run_once().await.unwrap().veto_recommended());
    }

    #[tokio::test]
    async fn a_wrong_leaf_count_or_total_is_found() {
        let s = Setup::honest();
        let honest = s.fixture.epoch(1);
        s.chain.with(|st| {
            st.pending.total = U256::from(honest.total + 1);
            st.pending.leaf_count = honest.leaf_count + 1;
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert_eq!(findings.len(), 2);
        assert!(matches!(
            findings[0],
            WatchFinding::PayoutRootMismatch { posted_leaf_count, computed_leaf_count, .. }
                if posted_leaf_count == honest.leaf_count + 1 && computed_leaf_count == honest.leaf_count
        ));
        assert_eq!(
            findings[1],
            WatchFinding::PayoutTotalMismatch {
                epoch: 1,
                posted_total: U256::from(honest.total + 1),
                computed_total: U256::from(honest.total),
            }
        );
        assert!(report.veto_recommended());
    }

    #[tokio::test]
    async fn missing_and_invalid_bundles_are_found() {
        let s = Setup::honest();
        s.chain.with(|st| st.pending.epoch = 5);
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert!(matches!(
            findings[..],
            [WatchFinding::MissingBundle { epoch: 5, .. }]
        ));
        assert!(report.veto_recommended());
        drop(w);

        let s = Setup::honest();
        edit_first_line(&epoch_dir(s.fixture.root(), 0).join(RECEIPTS_FILE), |v| {
            v["receipt"]["output_tokens"] =
                (v["receipt"]["output_tokens"].as_u64().unwrap() + 1).into()
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        for p in &report.posted {
            assert!(
                matches!(p.findings[..], [WatchFinding::InvalidBundle { .. }]),
                "{:?}",
                p.findings
            );
        }
        assert!(report.veto_recommended());
    }

    #[tokio::test]
    async fn a_root_from_another_coordinator_is_found() {
        let s = Setup::honest();
        s.chain.with(|st| {
            for l in &mut st.logs {
                l.coordinator = [0xdd; 20];
            }
            st.coordinator = [0xdd; 20];
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        for p in &report.posted {
            assert_eq!(
                p.findings,
                vec![WatchFinding::UnexpectedCoordinator {
                    epoch: p.log.epoch,
                    coordinator: [0xdd; 20]
                }]
            );
        }
        assert!(report.veto_recommended());
    }

    #[tokio::test]
    async fn an_anchor_that_differs_from_the_bundle_is_found() {
        let s = Setup::honest();
        let coordinator = s.fixture.coordinator();
        s.chain.with(|st| {
            st.anchors.get_mut(&(coordinator, 0)).unwrap().receipt_root = [0x44; 32];
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert_eq!(
            findings,
            &vec![WatchFinding::ReceiptRootMismatch {
                epoch: 1,
                anchored_epoch: 0,
                anchored_root: [0x44; 32],
                anchored_count: 2,
                computed_root: s.fixture.epoch(0).receipt_root,
                computed_count: 2,
            }]
        );
        assert!(report.veto_recommended());

        s.chain.with(|st| {
            st.anchors.remove(&(coordinator, 1));
        });
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert!(findings.iter().any(|f| matches!(
            f,
            WatchFinding::ReceiptRootMismatch {
                anchored_epoch: 1,
                anchored_count: 0,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn a_publication_mismatch_alone_does_not_recommend_a_veto() {
        let s = Setup::honest();
        edit_json(&epoch_dir(s.fixture.root(), 1).join(MANIFEST_FILE), |v| {
            v["cumulative_total"] = "1".into()
        });
        let mut w = s.open();
        let report = w.run_once().await.unwrap();
        let findings = &report.pending.as_ref().unwrap().findings;
        assert!(matches!(
            findings[..],
            [WatchFinding::PublicationMismatch { epoch: 1, .. }]
        ));
        assert!(!findings[0].warrants_veto());
        assert!(report.has_findings());
        assert!(!report.veto_recommended());
        // Epoch 0's root does not depend on epoch 1's manifest.
        assert!(report.posted[0].findings.is_empty());
    }

    #[tokio::test]
    async fn another_chain_contract_or_domain_is_refused() {
        let s = Setup::honest();
        let mut w = s.open();
        s.chain.with(|st| st.chain_id = 1);
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::ChainIdMismatch {
                expected: CHAIN_ID,
                actual: 1
            })
        ));
        s.chain.with(|st| {
            st.chain_id = CHAIN_ID;
            st.domain_separator = [0x12; 32];
        });
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::DomainMismatch { .. })
        ));
        s.chain.with(|st| st.contract = [0x01; 20]);
        assert!(matches!(
            w.run_once().await,
            Err(WatchError::ContractMismatch)
        ));
        assert!(!fs::exists(s.checkpoint_path()).unwrap());
    }

    #[test]
    fn findings_serialize_with_a_kind_tag_and_hex_words() {
        let f = WatchFinding::PayoutTotalMismatch {
            epoch: 3,
            posted_total: U256::from(37u64),
            computed_total: U256::from(36u64),
        };
        let json = serde_json::to_value(&f).unwrap();
        assert_eq!(json["kind"], "payout_total_mismatch");
        assert_eq!(json["posted_total"], "37");
        let f = WatchFinding::UnexpectedCoordinator {
            epoch: 0,
            coordinator: [0xab; 20],
        };
        assert_eq!(
            serde_json::to_value(&f).unwrap()["coordinator"],
            format_hex(&[0xab; 20])
        );
    }
}
