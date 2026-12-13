//! The independent guardian watcher for the bounty lane.
//!
//! The watcher holds no key. It pins the chain, the bounty vault, the coordinator and the
//! [`BountyPolicy`] (fee address, fee rate, holdback rate and holdback window) independently of
//! any manifest. It scans the vault the same way as the inference [`Watcher`](crate::Watcher):
//! the pending root first, then finalized `PayoutRootPosted` logs in chunks, with one
//! checkpoint bound to the chain, the vault, the coordinator, the first block, the lane and the
//! policy digest. Each claimed root is rebuilt by [`recompute_bounty`] from the published bundles,
//! the on-chain anchors, campaign sponsors and campaign funding.
//!
//! | rebuild result | finding |
//! |---|---|
//! | a bundle file is missing | `missing_bundle` |
//! | a record, binding, sponsor, forfeit deadline or solvency check fails | `invalid_bundle` |
//! | an epoch anchor is absent or differs from the rebuilt epoch root | `receipt_root_mismatch` |
//! | the posted root or leaf count differs | `payout_root_mismatch` |
//! | the posted total differs | `payout_total_mismatch` |
//! | only a manifest claim or a payout proof differs | `publication_mismatch` |

use std::path::PathBuf;

use alloy::primitives::U256;
use flotilla_protocol::{Address, Bytes32};

use crate::bounty_bundle::{
    check_bounty_publication, recompute_bounty, BountyBundleError, BountyParams, BountyPolicy, LANE,
};
use crate::client::BountyChain;
use crate::lane::Lane;
use crate::watcher::{
    check_chain_binding, load_bound_checkpoint, scan_once, Checkpoint, CheckpointBinding,
    CheckpointLock, WatchError, WatchFinding, WatchReport, DEFAULT_CHUNK_SIZE,
};

/// What the bounty watcher watches and where it keeps its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BountyWatchConfig {
    /// The chain the vault is on.
    pub chain_id: u64,
    /// The bounty vault.
    pub vault_contract: Address,
    /// The coordinator whose bundles are published.
    pub expected_coordinator: Address,
    /// The trusted rates every manifest and receipt must follow.
    pub policy: BountyPolicy,
    /// The directory that holds one bundle directory per epoch.
    pub bundles_root: PathBuf,
    /// The checkpoint file.
    pub checkpoint_path: PathBuf,
    /// The first block to scan.
    pub scan_from_block: u64,
    /// The number of blocks per log request.
    pub chunk_size: u64,
}

impl BountyWatchConfig {
    /// A configuration with the default chunk size.
    pub fn new(
        chain_id: u64,
        vault_contract: Address,
        expected_coordinator: Address,
        policy: BountyPolicy,
        bundles_root: PathBuf,
        checkpoint_path: PathBuf,
        scan_from_block: u64,
    ) -> Self {
        Self {
            chain_id,
            vault_contract,
            expected_coordinator,
            policy,
            bundles_root,
            checkpoint_path,
            scan_from_block,
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    /// What this configuration's checkpoint is bound to: the inference binding plus the
    /// bounty lane and the canonical digest of the pinned policy.
    pub fn checkpoint_binding(&self) -> CheckpointBinding {
        CheckpointBinding {
            chain_id: self.chain_id,
            settlement_contract: self.vault_contract,
            expected_coordinator: self.expected_coordinator,
            scan_from_block: self.scan_from_block,
            checkpoint_path: self.checkpoint_path.clone(),
            lane: Some(LANE.to_owned()),
            policy_digest: Some(self.policy.digest()),
        }
    }

    /// The bundle parameters, with the pinned policy.
    pub fn params(&self) -> BountyParams {
        BountyParams::pinned(
            self.chain_id,
            self.vault_contract,
            self.expected_coordinator,
            self.policy,
        )
    }
}

/// The bounty guardian watcher over one chain backend.
#[derive(Debug)]
pub struct BountyWatcher<C> {
    chain: C,
    config: BountyWatchConfig,
    checkpoint: Checkpoint,
    _lock: CheckpointLock,
}

impl<C: BountyChain> BountyWatcher<C> {
    /// Locks and loads the checkpoint, refusing one made under another binding.
    pub fn open(chain: C, config: BountyWatchConfig) -> Result<Self, WatchError> {
        if config.chunk_size == 0 {
            return Err(WatchError::InvalidConfig(
                "the chunk size must be at least one block".into(),
            ));
        }
        config
            .policy
            .validate()
            .map_err(|e| WatchError::InvalidConfig(e.to_string()))?;
        let lock = CheckpointLock::acquire(&config.checkpoint_path)?;
        let checkpoint = load_bound_checkpoint(&config.checkpoint_binding())?;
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
    pub fn config(&self) -> &BountyWatchConfig {
        &self.config
    }

    /// Checks the pending root, then scans every finalized block after the checkpoint.
    pub async fn run_once(&mut self) -> Result<WatchReport, WatchError> {
        let expected =
            Lane::Bounty.domain_separator(self.config.chain_id, self.config.vault_contract);
        check_chain_binding(
            &self.chain,
            self.config.chain_id,
            self.config.vault_contract,
            expected,
        )
        .await?;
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

    /// Rebuilds the claim `(epoch, root, leaf_count, total)` posted by `coordinator` and returns
    /// every difference.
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
        let params = self.config.params();
        let rebuilt =
            match recompute_bounty(&self.chain, &self.config.bundles_root, epoch, &params).await {
                Ok(r) => r,
                Err(BountyBundleError::Chain(e)) => return Err(WatchError::Chain(e)),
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
            if !summary.anchor_matches() {
                findings.push(WatchFinding::ReceiptRootMismatch {
                    epoch,
                    anchored_epoch: summary.epoch,
                    anchored_root: summary.anchor.receipt_root,
                    anchored_count: summary.anchor.receipt_count,
                    computed_root: summary.receipt_root,
                    computed_count: summary.leaf_count,
                });
            }
        }
        // Without every anchor, no payout can be rebuilt, and the anchor findings stand alone.
        let Some(payout) = &rebuilt.payout else {
            return Ok(findings);
        };
        if payout.root() != root || payout.leaf_count() != leaf_count {
            findings.push(WatchFinding::PayoutRootMismatch {
                epoch,
                posted_root: root,
                posted_leaf_count: leaf_count,
                computed_root: payout.root(),
                computed_leaf_count: payout.leaf_count(),
            });
        }
        let computed_total = U256::from(payout.total());
        if computed_total != total {
            findings.push(WatchFinding::PayoutTotalMismatch {
                epoch,
                posted_total: total,
                computed_total,
            });
        }
        match check_bounty_publication(&self.config.bundles_root, &rebuilt, &params) {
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

#[cfg(test)]
mod tests;
