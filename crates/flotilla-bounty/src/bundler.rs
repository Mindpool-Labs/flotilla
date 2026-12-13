//! The bounty epoch bundle: its schema, the epoch tree, the payout replay, and the writer.
//!
//! ```text
//! <root>/<epoch>/manifest.json       bindings, the epoch tree root, and (after the anchor) the payout root
//! <root>/<epoch>/receipts.jsonl      dual-signed receipts with their task authorization and attestation
//! <root>/<epoch>/forfeits.jsonl      coordinator-signed holdback forfeitures
//! <root>/<epoch>/refunds.jsonl       coordinator-signed campaign refunds
//! <root>/<epoch>/payout_proofs.json  one cumulative payout proof per account (after the anchor)
//! ```
//!
//! Each file is sorted by ascending leaf hash. The anchored epoch root commits every leaf of
//! the three files in one tree, in ascending leaf-hash order:
//!
//! | record | leaf |
//! |---|---|
//! | `BountyReceipt` | `sha256(0x00 ‖ structHash)` |
//! | `ForfeitRecord` | `sha256(0x03 ‖ structHash)` |
//! | `CampaignRefund` | `sha256(0x04 ‖ structHash)` |
//!
//! The payout tree of epoch `E` replays epochs `0..=E` with their anchor times. A receipt pays
//! its fee and its available part at once. Its holdback vests in the first epoch whose anchor
//! time is at or after `anchor(receipt epoch) + holdback_window_secs`, unless a forfeiture
//! anchored before that deadline names its task. A forfeiture anchored at or after the
//! deadline, or one that names a holdback already vested or forfeited, is void: it stays a
//! leaf of its epoch but moves no value, so an anchored epoch always replays. A refund pays
//! the sponsor at once.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use flotilla_protocol::bounty::{
    BountyReceipt, CampaignRefund, ForfeitRecord, TaskAuthorization, VerificationAttestation,
};
use flotilla_settlement_core::{
    format_hex, Address, Bytes32, MerkleTree, PayoutBuildError, PayoutLeaf, PayoutTree,
};
use serde::{Deserialize, Serialize};

use crate::serde_util;

/// The manifest schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// The lane every bounty manifest names.
pub const LANE: &str = "bounty";
/// The manifest file name.
pub const MANIFEST_FILE: &str = "manifest.json";
/// The receipts file name.
pub const RECEIPTS_FILE: &str = "receipts.jsonl";
/// The forfeitures file name.
pub const FORFEITS_FILE: &str = "forfeits.jsonl";
/// The refunds file name.
pub const REFUNDS_FILE: &str = "refunds.jsonl";
/// The payout proofs file name.
pub const PROOFS_FILE: &str = "payout_proofs.json";

/// One line of `receipts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLine {
    /// The award.
    pub receipt: BountyReceipt,
    /// The contributor's signature over the receipt.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub contributor_signature: Vec<u8>,
    /// The coordinator's countersignature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
    /// The sponsor's authorization of the task.
    pub authorization: TaskAuthorization,
    /// The sponsor's signature over the authorization.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub sponsor_signature: Vec<u8>,
    /// The verification result.
    pub attestation: VerificationAttestation,
    /// The verifier attestor's signature, or `null` when the task names no attestor.
    #[serde(with = "serde_util::opt_bytes")]
    pub attestation_signature: Option<Vec<u8>>,
    /// The network fee, in micro-USD.
    pub fee_micro_usd: u64,
    /// The part paid at once, in micro-USD.
    pub available_micro_usd: u64,
    /// The part held back until the holdback window ends, in micro-USD.
    pub holdback_micro_usd: u64,
}

/// One line of `forfeits.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForfeitLine {
    /// The forfeiture.
    pub record: ForfeitRecord,
    /// The coordinator's signature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
}

/// One line of `refunds.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefundLine {
    /// The refund.
    pub record: CampaignRefund,
    /// The coordinator's signature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// [`LANE`].
    pub lane: String,
    /// The epoch.
    pub epoch: u64,
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The bounty vault of the signing domain.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub vault_contract: Address,
    /// The coordinator.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub coordinator: Address,
    /// The account that receives fees, or zero for none.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub fee_address: Address,
    /// The fee rate.
    pub fee_bps: u64,
    /// The holdback rate.
    pub holdback_bps: u64,
    /// The holdback window, in seconds after the receipt epoch's anchor.
    pub holdback_window_secs: u64,
    /// The root over every leaf of the epoch.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of leaves, which the anchor names as its receipt count.
    pub leaf_count: u64,
    /// The number of receipts.
    pub receipt_count: u64,
    /// The number of forfeitures.
    pub forfeit_count: u64,
    /// The number of refunds.
    pub refund_count: u64,
    /// The anchor time, once the epoch is anchored.
    pub anchored_at: Option<u64>,
    /// The cumulative payout root through this epoch, once the epoch is anchored.
    #[serde(with = "serde_util::opt_word")]
    pub cumulative_payout_root: Option<Bytes32>,
    /// The number of payout leaves, once the epoch is anchored.
    pub cumulative_leaf_count: Option<u64>,
    /// The sum of the payout leaves, once the epoch is anchored.
    #[serde(with = "serde_util::opt_u128_dec")]
    pub cumulative_total: Option<u128>,
}

/// `payout_proofs.json`, the same schema as the inference lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayoutProofs {
    /// The epoch.
    pub epoch: u64,
    /// The cumulative payout root.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The sum of all leaves.
    #[serde(with = "serde_util::u128_dec")]
    pub total: u128,
    /// One proof per leaf, in leaf order.
    pub proofs: Vec<PayoutProofEntry>,
}

/// One entry of `payout_proofs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayoutProofEntry {
    /// The leaf position.
    pub index: u64,
    /// The account.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub account: Address,
    /// The cumulative amount.
    #[serde(with = "serde_util::u128_dec")]
    pub cumulative_amount: u128,
    /// The sibling hashes from the leaf upward.
    #[serde(with = "serde_util::words")]
    pub siblings: Vec<Bytes32>,
}

impl PayoutProofs {
    /// Every proof of `tree`.
    pub fn of(epoch: u64, tree: &PayoutTree) -> Self {
        Self {
            epoch,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            total: tree.total(),
            proofs: (0..tree.leaf_count())
                .map(|i| {
                    let p = tree.proof_at(i).expect("the index is below the leaf count");
                    PayoutProofEntry {
                        index: i,
                        account: p.leaf.account,
                        cumulative_amount: p.leaf.cumulative_amount,
                        siblings: p.siblings,
                    }
                })
                .collect(),
        }
    }
}

/// The records of one epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpochRecords {
    /// The receipts.
    pub receipts: Vec<ReceiptLine>,
    /// The forfeitures.
    pub forfeits: Vec<ForfeitLine>,
    /// The refunds.
    pub refunds: Vec<RefundLine>,
}

impl EpochRecords {
    /// Sorts each file by ascending leaf hash.
    pub fn sort(&mut self) {
        self.receipts.sort_by_key(|l| l.receipt.leaf_hash());
        self.forfeits.sort_by_key(|l| l.record.leaf_hash());
        self.refunds.sort_by_key(|l| l.record.leaf_hash());
    }

    /// Every leaf hash of the epoch, ascending.
    pub fn leaf_hashes(&self) -> Vec<Bytes32> {
        let mut all: Vec<Bytes32> = self
            .receipts
            .iter()
            .map(|l| l.receipt.leaf_hash())
            .chain(self.forfeits.iter().map(|l| l.record.leaf_hash()))
            .chain(self.refunds.iter().map(|l| l.record.leaf_hash()))
            .collect();
        all.sort_unstable();
        all
    }

    /// The epoch tree.
    pub fn tree(&self) -> MerkleTree {
        MerkleTree::from_leaf_hashes(self.leaf_hashes())
    }
}

/// A replay that cannot produce a payout tree.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// Fewer anchor times than epochs.
    #[error("epoch {0} has no anchor time")]
    MissingAnchor(u64),
    /// An anchor time is before the previous epoch's.
    #[error("epoch {0} is anchored before the previous epoch")]
    NonMonotonicAnchor(u64),
    /// A forfeiture names a task with no award.
    #[error("epoch {epoch}: the forfeiture of {} names no awarded task", format_hex(.task_hash))]
    UnknownForfeit {
        /// The epoch.
        epoch: u64,
        /// The task.
        task_hash: Bytes32,
    },
    /// A task is awarded twice.
    #[error("epoch {epoch}: task {} is awarded twice", format_hex(.task_hash))]
    DuplicateTask {
        /// The epoch.
        epoch: u64,
        /// The task.
        task_hash: Bytes32,
    },
    /// An amount overflowed.
    #[error("epoch {0}: an amount overflowed")]
    Overflow(u64),
    /// The payout tree cannot be built.
    #[error("epoch {epoch}: {source}")]
    PayoutBuild {
        /// The epoch.
        epoch: u64,
        /// The build failure.
        source: PayoutBuildError,
    },
}

/// One holdback lot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldbackLot {
    /// The contributor.
    pub contributor: Address,
    /// The held amount.
    pub amount: u64,
    /// The receipt epoch.
    pub epoch: u64,
    /// `anchor(epoch) + holdback_window_secs`.
    pub deadline: u64,
    /// The epoch the lot vested or was forfeited in.
    pub resolved: Option<(u64, bool)>,
}

/// The state after replaying epochs `0..=E`.
#[derive(Debug, Clone)]
pub struct PayoutReplay {
    /// Every account's cumulative amount.
    pub balances: BTreeMap<Address, u128>,
    /// Every holdback lot by task.
    pub lots: BTreeMap<Bytes32, HoldbackLot>,
    /// The cumulative payout tree.
    pub tree: PayoutTree,
}

fn credit(
    balances: &mut BTreeMap<Address, u128>,
    account: Address,
    amount: u64,
    epoch: u64,
) -> Result<(), ReplayError> {
    if amount == 0 {
        return Ok(());
    }
    let b = balances.entry(account).or_default();
    *b = b
        .checked_add(u128::from(amount))
        .ok_or(ReplayError::Overflow(epoch))?;
    Ok(())
}

/// Replays `epochs` with their `anchors` (anchor time per epoch) into the payout tree.
pub fn replay_payouts(
    epochs: &[EpochRecords],
    anchors: &[u64],
    fee_address: Address,
    holdback_window_secs: u64,
) -> Result<PayoutReplay, ReplayError> {
    let mut balances = BTreeMap::new();
    let mut lots: BTreeMap<Bytes32, HoldbackLot> = BTreeMap::new();
    let mut previous = 0u64;
    for (e, records) in epochs.iter().enumerate() {
        let epoch = e as u64;
        let t = *anchors.get(e).ok_or(ReplayError::MissingAnchor(epoch))?;
        if t < previous {
            return Err(ReplayError::NonMonotonicAnchor(epoch));
        }
        previous = t;
        let deadline = t
            .checked_add(holdback_window_secs)
            .ok_or(ReplayError::Overflow(epoch))?;
        for line in &records.receipts {
            let r = &line.receipt;
            credit(
                &mut balances,
                r.contributor,
                line.available_micro_usd,
                epoch,
            )?;
            if fee_address != [0; 20] {
                credit(&mut balances, fee_address, line.fee_micro_usd, epoch)?;
            }
            let lot = HoldbackLot {
                contributor: r.contributor,
                amount: line.holdback_micro_usd,
                epoch,
                deadline,
                resolved: None,
            };
            if lots.insert(r.task_hash, lot).is_some() {
                return Err(ReplayError::DuplicateTask {
                    epoch,
                    task_hash: r.task_hash,
                });
            }
        }
        for line in &records.forfeits {
            let task_hash = line.record.task_hash;
            let lot = lots
                .get_mut(&task_hash)
                .ok_or(ReplayError::UnknownForfeit { epoch, task_hash })?;
            // A late forfeiture, or one of a resolved holdback, is void.
            if lot.resolved.is_none() && t < lot.deadline {
                lot.resolved = Some((epoch, false));
            }
        }
        for line in &records.refunds {
            credit(
                &mut balances,
                line.record.sponsor,
                line.record.amount_micro_usd,
                epoch,
            )?;
        }
        for lot in lots.values_mut() {
            if lot.resolved.is_none() && t >= lot.deadline {
                lot.resolved = Some((epoch, true));
                credit(&mut balances, lot.contributor, lot.amount, epoch)?;
            }
        }
    }
    let epoch = epochs.len().saturating_sub(1) as u64;
    let tree =
        PayoutTree::build(
            balances
                .iter()
                .filter(|(_, v)| **v > 0)
                .map(|(a, v)| PayoutLeaf {
                    account: *a,
                    cumulative_amount: *v,
                }),
        )
        .map_err(|source| ReplayError::PayoutBuild { epoch, source })?;
    Ok(PayoutReplay {
        balances,
        lots,
        tree,
    })
}

/// The directory of `epoch` under `root`.
pub fn epoch_dir(root: &Path, epoch: u64) -> PathBuf {
    root.join(epoch.to_string())
}

/// Writes `bytes` to `path` through a flushed temporary file and a rename. The temporary file
/// is created exclusively under a random name in the same directory, so no other writer can
/// predict, pre-create or redirect it.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn jsonl<T: Serialize>(lines: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        serde_json::to_writer(&mut out, line).expect("a bundle line serializes");
        out.push(b'\n');
    }
    out
}

/// Writes the three record files and the manifest of one epoch.
pub fn write_records(root: &Path, manifest: &Manifest, records: &EpochRecords) -> io::Result<()> {
    let dir = epoch_dir(root, manifest.epoch);
    fs::create_dir_all(&dir)?;
    write_atomic(&dir.join(RECEIPTS_FILE), &jsonl(&records.receipts))?;
    write_atomic(&dir.join(FORFEITS_FILE), &jsonl(&records.forfeits))?;
    write_atomic(&dir.join(REFUNDS_FILE), &jsonl(&records.refunds))?;
    write_manifest(root, manifest)
}

/// Writes the manifest of one epoch.
pub fn write_manifest(root: &Path, manifest: &Manifest) -> io::Result<()> {
    let dir = epoch_dir(root, manifest.epoch);
    fs::create_dir_all(&dir)?;
    let mut bytes = serde_json::to_vec_pretty(manifest).expect("a manifest serializes");
    bytes.push(b'\n');
    write_atomic(&dir.join(MANIFEST_FILE), &bytes)
}

/// Writes the payout proofs of one epoch.
pub fn write_proofs(root: &Path, proofs: &PayoutProofs) -> io::Result<()> {
    let dir = epoch_dir(root, proofs.epoch);
    fs::create_dir_all(&dir)?;
    let mut bytes = serde_json::to_vec_pretty(proofs).expect("proofs serialize");
    bytes.push(b'\n');
    write_atomic(&dir.join(PROOFS_FILE), &bytes)
}

/// Reads the manifest of one epoch.
pub fn read_manifest(root: &Path, epoch: u64) -> io::Result<Manifest> {
    let bytes = fs::read(epoch_dir(root, epoch).join(MANIFEST_FILE))?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_protocol::bounty::ForfeitReason;

    fn receipt_line(task: u8, contributor: Address, available: u64, holdback: u64) -> ReceiptLine {
        ReceiptLine {
            receipt: BountyReceipt {
                epoch: 0,
                task_hash: [task; 32],
                campaign_hash: [2; 32],
                verifier_hash: [3; 32],
                artifact_hash: [4; 32],
                evidence_hash: [5; 32],
                gross_micro_usd: available + holdback + 1,
                contributor,
                sponsor: [0x22; 20],
                coordinator: [0x33; 20],
                submitted_at: 1,
                verified_at: 2,
            },
            contributor_signature: vec![],
            coordinator_signature: vec![],
            authorization: TaskAuthorization {
                campaign_hash: [2; 32],
                task_hash: [task; 32],
                verifier_hash: [3; 32],
                verifier_signer: [0; 20],
                max_gross_micro_usd: 1_000,
                expires_at: 10,
                sponsor: [0x22; 20],
            },
            sponsor_signature: vec![],
            attestation: VerificationAttestation {
                task_hash: [task; 32],
                verifier_hash: [3; 32],
                artifact_hash: [4; 32],
                evidence_hash: [5; 32],
                passed: true,
            },
            attestation_signature: None,
            fee_micro_usd: 1,
            available_micro_usd: available,
            holdback_micro_usd: holdback,
        }
    }

    fn forfeit(epoch: u64, task: u8) -> ForfeitLine {
        ForfeitLine {
            record: ForfeitRecord {
                epoch,
                task_hash: [task; 32],
                reason_code: ForfeitReason::Plagiarism,
                reason_hash: [0; 32],
            },
            coordinator_signature: vec![],
        }
    }

    #[test]
    fn holdbacks_vest_only_after_the_window_unless_forfeited_in_time() {
        let fee = [0xfe; 20];
        let (a, b) = ([0xa1; 20], [0xb2; 20]);
        let e0 = EpochRecords {
            receipts: vec![receipt_line(1, a, 90, 10), receipt_line(2, b, 45, 5)],
            ..Default::default()
        };
        let e1 = EpochRecords {
            forfeits: vec![forfeit(1, 1)],
            ..Default::default()
        };
        let e2 = EpochRecords {
            refunds: vec![RefundLine {
                record: CampaignRefund {
                    epoch: 2,
                    campaign_hash: [2; 32],
                    sponsor: [0x22; 20],
                    amount_micro_usd: 7,
                },
                coordinator_signature: vec![],
            }],
            ..Default::default()
        };
        let epochs = [e0, e1, e2];
        let r = replay_payouts(&epochs[..1], &[100], fee, 50).unwrap();
        assert_eq!(r.balances[&a], 90);
        assert_eq!(r.balances[&b], 45);
        assert_eq!(r.balances[&fee], 2);
        let r = replay_payouts(&epochs[..2], &[100, 120], fee, 50).unwrap();
        assert_eq!(r.balances[&a], 90);
        assert_eq!(r.lots[&[1; 32]].resolved, Some((1, false)));
        let r = replay_payouts(&epochs, &[100, 120, 150], fee, 50).unwrap();
        assert_eq!(r.balances[&a], 90);
        assert_eq!(r.balances[&b], 50);
        assert_eq!(r.balances[&[0x22; 20]], 7);
        assert_eq!(r.tree.total(), 90 + 50 + 7 + 2);

        // One second before the deadline the holdback is still held.
        let r = replay_payouts(&epochs, &[100, 120, 149], fee, 50).unwrap();
        assert_eq!(r.balances[&b], 45);
        // A forfeiture anchored at the deadline is void: the holdback vests in its epoch.
        let r = replay_payouts(&epochs[..2], &[100, 150], fee, 50).unwrap();
        assert_eq!(r.lots[&[1; 32]].resolved, Some((1, true)));
        assert_eq!(r.balances[&a], 100);
        // A forfeiture of a holdback that vested earlier is void too.
        let late = EpochRecords {
            forfeits: vec![forfeit(2, 2)],
            ..Default::default()
        };
        let r = replay_payouts(
            &[epochs[0].clone(), EpochRecords::default(), late],
            &[100, 150, 160],
            fee,
            50,
        )
        .unwrap();
        assert_eq!(r.lots[&[2; 32]].resolved, Some((1, true)));
        assert_eq!(r.balances[&b], 50);
        // A forfeiture of a task never awarded is refused.
        let unknown = EpochRecords {
            forfeits: vec![forfeit(1, 9)],
            ..Default::default()
        };
        assert_eq!(
            replay_payouts(&[epochs[0].clone(), unknown], &[100, 120], fee, 50).unwrap_err(),
            ReplayError::UnknownForfeit {
                epoch: 1,
                task_hash: [9; 32]
            }
        );
        assert_eq!(
            replay_payouts(&epochs, &[100, 90, 200], fee, 50).unwrap_err(),
            ReplayError::NonMonotonicAnchor(1)
        );
        assert_eq!(
            replay_payouts(&epochs, &[100], fee, 50).unwrap_err(),
            ReplayError::MissingAnchor(1)
        );
    }

    #[test]
    fn the_epoch_tree_orders_every_domain_by_leaf_hash() {
        let mut records = EpochRecords {
            receipts: vec![
                receipt_line(1, [1; 20], 1, 0),
                receipt_line(2, [1; 20], 1, 0),
            ],
            forfeits: vec![forfeit(0, 9)],
            refunds: vec![],
        };
        records.sort();
        let leaves = records.leaf_hashes();
        assert_eq!(leaves.len(), 3);
        assert!(leaves.windows(2).all(|w| w[0] < w[1]));
        assert!(leaves.contains(&records.forfeits[0].record.leaf_hash()));
        assert_eq!(records.tree().leaf_count(), 3);
    }
}
