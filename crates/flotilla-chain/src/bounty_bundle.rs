//! The streaming verifier for published bounty epoch bundles.
//!
//! A bounty coordinator publishes one directory per epoch under a bundle root:
//!
//! ```text
//! <root>/<epoch>/manifest.json        bindings, rates, the epoch root and the payout claims
//! <root>/<epoch>/receipts.jsonl       dual-signed receipts with authorization and attestation
//! <root>/<epoch>/forfeits.jsonl       coordinator-signed holdback forfeitures
//! <root>/<epoch>/refunds.jsonl        coordinator-signed campaign refunds
//! <root>/<epoch>/payout_proofs.json   one cumulative payout proof per account
//! ```
//!
//! The anchored epoch root commits every leaf of the three record files in one tree, in
//! ascending leaf-hash order. Each record file is itself in strictly ascending leaf-hash order.
//!
//! [`recompute_bounty`] replays epochs `0..=E` one bounded line at a time and never trusts a
//! published root. It reads three facts from the chain: each epoch's anchor, each campaign's
//! sponsor, and each campaign's cumulative funding. Every record's signatures are checked
//! before any chain read it causes, and the whole replay is bounded by a record and byte
//! budget. A replay needs a pinned [`BountyPolicy`] unless the caller asks for inspection.
//!
//! | record | checks |
//! |---|---|
//! | receipt | epoch, coordinator, the sponsor's task authorization, the attestation and its signer, both receipt signatures against the on-chain sponsor, gross at most the authorized maximum, the exact split, a task never awarded before |
//! | forfeiture | epoch, coordinator signature, an awarded task; it takes effect only on an unvested holdback anchored before the holdback deadline, and is void otherwise |
//! | refund | epoch, coordinator signature, the on-chain sponsor |
//!
//! The payout replay pays a receipt's fee and available part at once. Its holdback vests in
//! the first epoch whose anchor time is at or after `anchor(receipt epoch) +
//! holdback_window_secs`. A refund pays the sponsor at once. Anchor times must not decrease.
//! A campaign's awards, less forfeited holdbacks, plus refunds must not exceed its on-chain
//! funding.
//!
//! [`check_bounty_publication`] then compares every manifest claim and the target epoch's
//! `payout_proofs.json` with the rebuilt values.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::BufReader;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use alloy::primitives::U256;
use flotilla_protocol::bounty::{
    BountyReceipt, CampaignRefund, ForfeitRecord, TaskAuthorization, VerificationAttestation,
};
use flotilla_protocol::ledger::{
    split_gross, MerkleTree, PayoutBuildError, PayoutLeaf, PayoutTree, BPS_DENOMINATOR,
};
use flotilla_protocol::{format_hex, sha256, Address, Bytes32, SettlementDomain};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::bundle::{
    check_proofs, epoch_dir, open, parse_json, read_capped, read_line, read_payout_proofs,
    BundleError, Line, DEFAULT_MAX_PROOFS_BYTES, MANIFEST_FILE, MAX_LINE_BYTES, MAX_MANIFEST_BYTES,
    MAX_PRICING_BYTES, RECEIPTS_FILE, SCHEMA_VERSION,
};
use crate::client::{BountyChain, ChainError, EpochAnchorView};

/// The lane every bounty manifest names.
pub const LANE: &str = "bounty";

/// The forfeitures file name.
pub const FORFEITS_FILE: &str = "forfeits.jsonl";

/// The most record lines one replay reads, over every epoch and file.
pub const DEFAULT_MAX_REPLAY_RECORDS: u64 = 1_000_000;

/// The most record bytes one replay reads, over every epoch and file.
pub const DEFAULT_MAX_REPLAY_BYTES: u64 = 4 << 30;

/// The domain tag of [`BountyPolicy::digest`].
pub const POLICY_DIGEST_TAG: &[u8] = b"flotilla.bounty.policy.v1";

/// The refunds file name.
pub const REFUNDS_FILE: &str = "refunds.jsonl";

/// The trusted bounty rates a verifier pins independently of the manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BountyPolicy {
    /// The account that receives fees, or zero for none.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub fee_address: Address,
    /// The fee rate.
    pub fee_bps: u64,
    /// The holdback rate.
    pub holdback_bps: u64,
    /// The holdback window, in seconds after the receipt epoch's anchor.
    pub holdback_window_secs: u64,
}

impl BountyPolicy {
    /// Reads and checks a policy file.
    pub fn from_file(path: &Path) -> Result<Self, BountyBundleError> {
        let policy: Self = parse_json(path, &read_capped(path, MAX_PRICING_BYTES)?)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks that both rates are at most one, and that a nonzero fee has an account.
    pub fn validate(&self) -> Result<(), BountyBundleError> {
        if self.fee_bps > BPS_DENOMINATOR || self.holdback_bps > BPS_DENOMINATOR {
            return Err(BountyBundleError::Policy(format!(
                "the fee and holdback rates must be at most {BPS_DENOMINATOR} basis points"
            )));
        }
        if self.fee_bps > 0 && self.fee_address == [0; 20] {
            return Err(BountyBundleError::Policy(
                "a nonzero fee rate needs a nonzero fee address".into(),
            ));
        }
        Ok(())
    }

    /// The canonical digest: `sha256(POLICY_DIGEST_TAG ‖ fee_address ‖ fee_bps ‖ holdback_bps ‖
    /// holdback_window_secs)`, each integer as 8 big-endian bytes.
    pub fn digest(&self) -> Bytes32 {
        let mut bytes = Vec::with_capacity(POLICY_DIGEST_TAG.len() + 20 + 24);
        bytes.extend_from_slice(POLICY_DIGEST_TAG);
        bytes.extend_from_slice(&self.fee_address);
        bytes.extend_from_slice(&self.fee_bps.to_be_bytes());
        bytes.extend_from_slice(&self.holdback_bps.to_be_bytes());
        bytes.extend_from_slice(&self.holdback_window_secs.to_be_bytes());
        sha256(&bytes)
    }

    fn of(manifest: &BountyManifest) -> Self {
        Self {
            fee_address: manifest.fee_address,
            fee_bps: manifest.fee_bps,
            holdback_bps: manifest.holdback_bps,
            holdback_window_secs: manifest.holdback_window_secs,
        }
    }
}

/// What a bounty bundle must be bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BountyParams {
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The bounty vault of the signing domain.
    pub vault_contract: Address,
    /// The coordinator every manifest and record must name.
    pub coordinator: Address,
    /// The pinned rates. A replay without one fails unless [`Self::inspection`] is set.
    pub policy: Option<BountyPolicy>,
    /// Inspection only: without a pinned policy, the first manifest's rates bind every later
    /// epoch. Never use the result to anchor, post or claim.
    pub inspection: bool,
    /// The longest record line read, in bytes.
    pub max_line_bytes: usize,
    /// The most record lines one replay reads.
    pub max_replay_records: u64,
    /// The most record bytes one replay reads.
    pub max_replay_bytes: u64,
    /// The longest payout proof file read, in bytes.
    pub max_proofs_bytes: u64,
}

impl BountyParams {
    /// Parameters with no policy yet and the default limits. Set [`Self::policy`] before a
    /// replay.
    pub fn new(chain_id: u64, vault_contract: Address, coordinator: Address) -> Self {
        Self {
            chain_id,
            vault_contract,
            coordinator,
            policy: None,
            inspection: false,
            max_line_bytes: MAX_LINE_BYTES,
            max_replay_records: DEFAULT_MAX_REPLAY_RECORDS,
            max_replay_bytes: DEFAULT_MAX_REPLAY_BYTES,
            max_proofs_bytes: DEFAULT_MAX_PROOFS_BYTES,
        }
    }

    /// Parameters with `policy` pinned and the default limits.
    pub fn pinned(
        chain_id: u64,
        vault_contract: Address,
        coordinator: Address,
        policy: BountyPolicy,
    ) -> Self {
        let mut params = Self::new(chain_id, vault_contract, coordinator);
        params.policy = Some(policy);
        params
    }

    /// The bounty signing domain.
    pub fn domain(&self) -> SettlementDomain {
        SettlementDomain::flotilla_bounty(self.chain_id, self.vault_contract)
    }
}

/// `manifest.json` of a bounty epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BountyManifest {
    /// The schema version.
    pub schema_version: u32,
    /// [`LANE`].
    pub lane: String,
    /// The epoch.
    pub epoch: u64,
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The bounty vault.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub vault_contract: Address,
    /// The coordinator.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub coordinator: Address,
    /// The account that receives fees, or zero for none.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub fee_address: Address,
    /// The fee rate.
    pub fee_bps: u64,
    /// The holdback rate.
    pub holdback_bps: u64,
    /// The holdback window.
    pub holdback_window_secs: u64,
    /// The epoch root over every leaf.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The number of receipts.
    pub receipt_count: u64,
    /// The number of forfeitures.
    pub forfeit_count: u64,
    /// The number of refunds.
    pub refund_count: u64,
    /// The anchor time, once anchored.
    pub anchored_at: Option<u64>,
    /// The cumulative payout root, once anchored.
    #[serde(with = "crate::util::opt_word")]
    pub cumulative_payout_root: Option<Bytes32>,
    /// The number of payout leaves, once anchored.
    pub cumulative_leaf_count: Option<u64>,
    /// The sum of the payout leaves, once anchored.
    #[serde(with = "crate::util::opt_u128_dec")]
    pub cumulative_total: Option<u128>,
}

/// One line of `receipts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BountyReceiptLine {
    /// The award.
    pub receipt: BountyReceipt,
    /// The contributor's signature.
    #[serde(with = "flotilla_protocol::serde_hex::vec")]
    pub contributor_signature: Vec<u8>,
    /// The coordinator's countersignature.
    #[serde(with = "flotilla_protocol::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
    /// The sponsor's task authorization.
    pub authorization: TaskAuthorization,
    /// The sponsor's signature over the authorization.
    #[serde(with = "flotilla_protocol::serde_hex::vec")]
    pub sponsor_signature: Vec<u8>,
    /// The verification result.
    pub attestation: VerificationAttestation,
    /// The attestor's signature, or `null` when the authorization names no attestor.
    #[serde(with = "crate::util::opt_bytes")]
    pub attestation_signature: Option<Vec<u8>>,
    /// The fee.
    pub fee_micro_usd: u64,
    /// The part paid at once.
    pub available_micro_usd: u64,
    /// The part held back.
    pub holdback_micro_usd: u64,
}

/// One line of `forfeits.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForfeitLine {
    /// The forfeiture.
    pub record: ForfeitRecord,
    /// The coordinator's signature.
    #[serde(with = "flotilla_protocol::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
}

/// One line of `refunds.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefundLine {
    /// The refund.
    pub record: CampaignRefund,
    /// The coordinator's signature.
    #[serde(with = "flotilla_protocol::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
}

/// A bounty bundle that is missing, malformed, or does not prove what it claims.
#[derive(Debug, thiserror::Error)]
pub enum BountyBundleError {
    /// A file cannot be read or parsed, or the payout proofs disagree with the rebuilt tree.
    #[error(transparent)]
    File(#[from] BundleError),
    /// A chain read failed.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// The pinned policy is not usable.
    #[error("invalid bounty policy: {0}")]
    Policy(String),
    /// No policy is pinned, and the replay is not an inspection.
    #[error("a pinned bounty policy is required to verify bounty bundles")]
    PolicyRequired,
    /// The replay read more records or bytes than its budget.
    #[error("the replay exceeds its {what} limit of {limit}")]
    ReplayLimit {
        /// `records` or `bytes`.
        what: &'static str,
        /// The limit.
        limit: u64,
    },
    /// A manifest binding field is not the expected value.
    #[error("epoch {epoch} manifest field {field} is not the expected value")]
    ManifestField {
        /// The epoch.
        epoch: u64,
        /// The field.
        field: &'static str,
    },
    /// A record line does not verify.
    #[error("epoch {epoch} {file} line {line}: {reason}")]
    Record {
        /// The epoch.
        epoch: u64,
        /// The file.
        file: &'static str,
        /// The line number, from 1.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// A task is awarded more than once.
    #[error("epoch {epoch} line {line}: task {} is awarded more than once", format_hex(.task_hash))]
    DuplicateTask {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The task.
        task_hash: Bytes32,
    },
    /// A campaign has no on-chain sponsor, or another one than a record names.
    #[error("campaign {} has on-chain sponsor {}, but a record names {}", format_hex(.campaign_hash), format_hex(.onchain), format_hex(.named))]
    Sponsor {
        /// The campaign.
        campaign_hash: Bytes32,
        /// The on-chain sponsor, or zero.
        onchain: Address,
        /// The sponsor the record names.
        named: Address,
    },
    /// A forfeiture names no awarded task.
    #[error("epoch {epoch} line {line}: the forfeiture of task {} names no awarded task", format_hex(.task_hash))]
    UnknownForfeit {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The task.
        task_hash: Bytes32,
    },
    /// An epoch is anchored before the previous epoch.
    #[error("epoch {0} is anchored before the previous epoch")]
    NonMonotonicAnchor(u64),
    /// An epoch the operation needs is not anchored.
    #[error("epoch {0} is not anchored")]
    NotAnchored(u64),
    /// An epoch to anchor is already anchored.
    #[error("epoch {0} is already anchored")]
    AlreadyAnchored(u64),
    /// An epoch's anchor is not the rebuilt epoch root.
    #[error("epoch {epoch} rebuilds to root {} with {computed_count} leaves, but the anchor is {} with {anchored_count} leaves", format_hex(.computed_root), format_hex(.anchored_root))]
    AnchorMismatch {
        /// The epoch.
        epoch: u64,
        /// The anchored root.
        anchored_root: Bytes32,
        /// The anchored leaf count.
        anchored_count: u64,
        /// The rebuilt root.
        computed_root: Bytes32,
        /// The rebuilt leaf count.
        computed_count: u64,
    },
    /// A campaign's obligations exceed its on-chain funding.
    #[error("campaign {} owes {obligation}, but its on-chain funding is {funded}", format_hex(.campaign_hash))]
    Insolvent {
        /// The campaign.
        campaign_hash: Bytes32,
        /// Awards less forfeited holdbacks, plus refunds.
        obligation: u128,
        /// The on-chain cumulative funding.
        funded: U256,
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
        #[source]
        source: PayoutBuildError,
    },
    /// A manifest claim is not the rebuilt value.
    #[error("epoch {epoch} manifest claim {field} is not the rebuilt value")]
    ManifestClaim {
        /// The epoch.
        epoch: u64,
        /// The field.
        field: &'static str,
    },
    /// No receipt in the epoch names the task.
    #[error("epoch {epoch} holds no receipt for task {}", format_hex(.task_hash))]
    ReceiptNotFound {
        /// The epoch.
        epoch: u64,
        /// The task.
        task_hash: Bytes32,
    },
}

impl BountyBundleError {
    /// Whether the error is a missing bundle file.
    pub fn is_missing(&self) -> bool {
        matches!(self, BountyBundleError::File(e) if e.is_missing())
    }

    /// Whether the error is a published claim that disagrees with the rebuilt values.
    pub fn is_publication(&self) -> bool {
        matches!(self, BountyBundleError::ManifestClaim { .. })
            || matches!(self, BountyBundleError::File(e) if e.is_publication())
    }
}

/// The cumulative payout claims of one epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PayoutSummary {
    /// The root.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The sum of the leaves.
    #[serde(serialize_with = "crate::util::u128_dec::serialize")]
    pub total: u128,
}

/// The rebuilt values of one bounty epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BountyEpochSummary {
    /// The epoch.
    pub epoch: u64,
    /// The rebuilt epoch root.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The number of receipts.
    pub receipt_count: u64,
    /// The number of forfeitures.
    pub forfeit_count: u64,
    /// The number of refunds.
    pub refund_count: u64,
    /// The on-chain anchor.
    pub anchor: EpochAnchorView,
    /// The cumulative payout through this epoch, when it and every earlier epoch are anchored.
    pub payout: Option<PayoutSummary>,
}

impl BountyEpochSummary {
    /// Whether the epoch is anchored with exactly the rebuilt root and leaf count.
    pub fn anchor_matches(&self) -> bool {
        self.anchor.is_anchored()
            && self.anchor.receipt_root == self.receipt_root
            && self.anchor.receipt_count == self.leaf_count
    }

    fn anchor_mismatch(&self) -> BountyBundleError {
        BountyBundleError::AnchorMismatch {
            epoch: self.epoch,
            anchored_root: self.anchor.receipt_root,
            anchored_count: self.anchor.receipt_count,
            computed_root: self.receipt_root,
            computed_count: self.leaf_count,
        }
    }
}

/// What happened to one holdback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HoldbackState {
    /// Neither vested nor forfeited yet.
    Unvested,
    /// Vested in an epoch.
    Vested {
        /// The epoch.
        epoch: u64,
    },
    /// Forfeited in an epoch.
    Forfeited {
        /// The epoch.
        epoch: u64,
    },
}

/// One holdback lot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HoldbackLot {
    /// The contributor.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub contributor: Address,
    /// The campaign.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// The held amount.
    pub amount: u64,
    /// The receipt epoch.
    pub epoch: u64,
    /// The vesting deadline, when the receipt epoch is anchored.
    pub deadline: Option<u64>,
    /// What happened to it.
    pub state: HoldbackState,
}

/// One campaign's position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CampaignPosition {
    /// The on-chain sponsor.
    #[serde(with = "flotilla_protocol::serde_hex::fixed")]
    pub sponsor: Address,
    /// Awards less forfeited holdbacks, plus refunds.
    #[serde(serialize_with = "crate::util::u128_dec::serialize")]
    pub obligation: u128,
    /// The on-chain cumulative funding.
    #[serde(with = "crate::util::u256_dec")]
    pub funded: U256,
}

/// The result of replaying a bounty bundle history.
#[derive(Debug, Clone)]
pub struct BountyRecomputed {
    /// The last replayed epoch.
    pub target_epoch: u64,
    /// The rates every epoch follows.
    pub policy: BountyPolicy,
    /// One summary per epoch `0..=target_epoch`.
    pub epochs: Vec<BountyEpochSummary>,
    /// One manifest per epoch.
    pub manifests: Vec<BountyManifest>,
    /// The target epoch tree.
    pub target_tree: MerkleTree,
    /// The receipt the replay was asked to find in the target epoch, with its leaf position.
    pub found: Option<(u64, BountyReceiptLine)>,
    /// The cumulative payout tree, when every epoch is anchored.
    pub payout: Option<PayoutTree>,
    /// Every holdback lot by task.
    pub holdbacks: BTreeMap<Bytes32, HoldbackLot>,
    /// Every campaign by hash.
    pub campaigns: BTreeMap<Bytes32, CampaignPosition>,
}

impl BountyRecomputed {
    /// The target epoch's summary.
    pub fn target(&self) -> &BountyEpochSummary {
        self.epochs.last().expect("at least one epoch is replayed")
    }

    /// Fails unless every epoch is anchored with its rebuilt root.
    pub fn require_anchored(&self) -> Result<&PayoutTree, BountyBundleError> {
        for summary in &self.epochs {
            if !summary.anchor.is_anchored() {
                return Err(BountyBundleError::NotAnchored(summary.epoch));
            }
            if !summary.anchor_matches() {
                return Err(summary.anchor_mismatch());
            }
        }
        Ok(self.payout.as_ref().expect("every epoch is anchored"))
    }

    /// Fails unless every epoch before the target is anchored with its rebuilt root and the
    /// target is not anchored.
    pub fn require_anchorable(&self) -> Result<(), BountyBundleError> {
        let (target, earlier) = self.epochs.split_last().expect("at least one epoch");
        for summary in earlier {
            if !summary.anchor_matches() {
                return Err(if summary.anchor.is_anchored() {
                    summary.anchor_mismatch()
                } else {
                    BountyBundleError::NotAnchored(summary.epoch)
                });
            }
        }
        if target.anchor.is_anchored() {
            return Err(BountyBundleError::AlreadyAnchored(target.epoch));
        }
        Ok(())
    }
}

/// The inclusion of one receipt in its epoch tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BountyInclusion {
    /// The receipt line.
    pub line: BountyReceiptLine,
    /// The leaf position in the epoch tree.
    pub index: u64,
    /// The sibling hashes.
    pub siblings: Vec<Bytes32>,
    /// The rebuilt epoch root.
    pub receipt_root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
}

/// Reads the manifest of a bounty epoch.
pub fn read_bounty_manifest(root: &Path, epoch: u64) -> Result<BountyManifest, BundleError> {
    let path = epoch_dir(root, epoch).join(MANIFEST_FILE);
    parse_json(&path, &read_capped(&path, MAX_MANIFEST_BYTES)?)
}

/// A bounded reader of one record file.
struct Lines<T> {
    path: PathBuf,
    reader: BufReader<fs::File>,
    buf: Vec<u8>,
    number: u64,
    limit: usize,
    _record: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> Lines<T> {
    fn open(root: &Path, epoch: u64, file: &str, limit: usize) -> Result<Self, BundleError> {
        let path = epoch_dir(root, epoch).join(file);
        let reader = BufReader::new(open(&path)?);
        Ok(Self {
            path,
            reader,
            buf: Vec::new(),
            number: 0,
            limit,
            _record: PhantomData,
        })
    }

    /// The next line number, record and line length in bytes.
    fn next(&mut self) -> Result<Option<(u64, T, u64)>, BundleError> {
        let number = self.number + 1;
        match read_line(
            &mut self.reader,
            &mut self.buf,
            self.limit,
            &self.path,
            number,
        )? {
            Line::End => Ok(None),
            Line::Text => {
                self.number = number;
                let value = serde_json::from_slice(&self.buf).map_err(|e| BundleError::Json {
                    path: self.path.clone(),
                    line: Some(number),
                    message: e.to_string(),
                })?;
                Ok(Some((number, value, self.buf.len() as u64 + 1)))
            }
        }
    }
}

fn check_manifest_binding(
    manifest: &BountyManifest,
    epoch: u64,
    params: &BountyParams,
    policy: &BountyPolicy,
) -> Result<(), BountyBundleError> {
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(BountyBundleError::ManifestField {
            epoch,
            field: "schema_version",
        });
    }
    let field = if manifest.lane != LANE {
        Some("lane")
    } else if manifest.epoch != epoch {
        Some("epoch")
    } else if manifest.chain_id != params.chain_id {
        Some("chain_id")
    } else if manifest.vault_contract != params.vault_contract {
        Some("vault_contract")
    } else if manifest.coordinator != params.coordinator {
        Some("coordinator")
    } else if manifest.fee_address != policy.fee_address {
        Some("fee_address")
    } else if manifest.fee_bps != policy.fee_bps {
        Some("fee_bps")
    } else if manifest.holdback_bps != policy.holdback_bps {
        Some("holdback_bps")
    } else if manifest.holdback_window_secs != policy.holdback_window_secs {
        Some("holdback_window_secs")
    } else {
        None
    };
    match field {
        Some(field) => Err(BountyBundleError::ManifestField { epoch, field }),
        None => Ok(()),
    }
}

/// Checks one receipt line against its own records, the domain and the policy. The on-chain
/// sponsor binds both receipt signatures.
fn check_receipt(
    line: &BountyReceiptLine,
    epoch: u64,
    params: &BountyParams,
    domain: &SettlementDomain,
    policy: &BountyPolicy,
    onchain_sponsor: &Address,
) -> Result<(), String> {
    let r = &line.receipt;
    let a = &line.authorization;
    let v = &line.attestation;
    if r.epoch != epoch {
        return Err(format!("the receipt names epoch {}", r.epoch));
    }
    if r.coordinator != params.coordinator {
        return Err(format!(
            "the receipt names coordinator {}",
            format_hex(&r.coordinator)
        ));
    }
    if a.campaign_hash != r.campaign_hash
        || a.task_hash != r.task_hash
        || a.verifier_hash != r.verifier_hash
        || a.sponsor != r.sponsor
    {
        return Err("the task authorization is for another task, verifier or sponsor".into());
    }
    if r.gross_micro_usd > a.max_gross_micro_usd {
        return Err("the gross amount is above the authorized maximum".into());
    }
    if r.verified_at > a.expires_at {
        return Err("the task was verified after its authorization expired".into());
    }
    a.verify(domain, &r.sponsor, &line.sponsor_signature)
        .map_err(|_| "the sponsor signature over the task authorization does not verify")?;
    if v.task_hash != r.task_hash
        || v.verifier_hash != r.verifier_hash
        || v.artifact_hash != r.artifact_hash
        || v.evidence_hash != r.evidence_hash
        || !v.passed
    {
        return Err("the attestation is not a pass for this task, verifier and artifact".into());
    }
    match (a.verifier_signer == [0; 20], &line.attestation_signature) {
        (true, None) => {}
        (false, Some(sig)) => v
            .verify(domain, &a.verifier_signer, sig)
            .map_err(|_| "the attestation signature does not verify")?,
        (true, Some(_)) => {
            return Err("the authorization names no attestor, but the attestation is signed".into())
        }
        (false, None) => return Err("the attestation has no signature".into()),
    }
    r.verify_dual(
        domain,
        onchain_sponsor,
        &line.contributor_signature,
        &line.coordinator_signature,
    )
    .map_err(|_| "the contributor or coordinator signature does not verify")?;
    let split = split_gross(r.gross_micro_usd, policy.fee_bps, policy.holdback_bps)
        .map_err(|e| e.to_string())?;
    if (
        line.fee_micro_usd,
        line.available_micro_usd,
        line.holdback_micro_usd,
    ) != (split.fee, split.available, split.holdback)
    {
        return Err("the fee, available and holdback amounts are not the policy split".into());
    }
    Ok(())
}

/// The state that carries from one epoch to the next.
struct Replay {
    tasks: HashSet<Bytes32>,
    holdbacks: BTreeMap<Bytes32, HoldbackLot>,
    balances: BTreeMap<Address, u128>,
    campaigns: BTreeMap<Bytes32, CampaignPosition>,
    /// The last anchor time, while every epoch so far is anchored.
    timed: Option<u64>,
    /// The record lines read so far.
    records: u64,
    /// The record bytes read so far.
    bytes: u64,
}

impl Replay {
    /// Counts one record line of `len` bytes against the replay budget.
    fn charge(&mut self, params: &BountyParams, len: u64) -> Result<(), BountyBundleError> {
        self.records += 1;
        self.bytes = self.bytes.saturating_add(len);
        if self.records > params.max_replay_records {
            return Err(BountyBundleError::ReplayLimit {
                what: "records",
                limit: params.max_replay_records,
            });
        }
        if self.bytes > params.max_replay_bytes {
            return Err(BountyBundleError::ReplayLimit {
                what: "bytes",
                limit: params.max_replay_bytes,
            });
        }
        Ok(())
    }

    fn credit(
        &mut self,
        account: Address,
        amount: u64,
        epoch: u64,
    ) -> Result<(), BountyBundleError> {
        if amount == 0 {
            return Ok(());
        }
        let balance = self.balances.entry(account).or_default();
        *balance = balance
            .checked_add(u128::from(amount))
            .ok_or(BountyBundleError::Overflow(epoch))?;
        Ok(())
    }

    /// The on-chain sponsor of `campaign_hash`, which must be `named`.
    async fn sponsor<C: BountyChain>(
        &mut self,
        chain: &C,
        campaign_hash: Bytes32,
        named: Address,
    ) -> Result<(), BountyBundleError> {
        let onchain = match self.campaigns.get(&campaign_hash) {
            Some(c) => c.sponsor,
            None => {
                let sponsor = chain.campaign_sponsor(campaign_hash).await?;
                self.campaigns.insert(
                    campaign_hash,
                    CampaignPosition {
                        sponsor,
                        obligation: 0,
                        funded: U256::ZERO,
                    },
                );
                sponsor
            }
        };
        if onchain == [0; 20] || onchain != named {
            return Err(BountyBundleError::Sponsor {
                campaign_hash,
                onchain,
                named,
            });
        }
        Ok(())
    }

    fn obligation(&mut self, campaign_hash: &Bytes32) -> &mut u128 {
        &mut self
            .campaigns
            .get_mut(campaign_hash)
            .expect("the sponsor is read before any obligation")
            .obligation
    }

    fn payout_tree(&self, epoch: u64) -> Result<PayoutTree, BountyBundleError> {
        PayoutTree::build(
            self.balances
                .iter()
                .filter(|(_, v)| **v > 0)
                .map(|(account, amount)| PayoutLeaf {
                    account: *account,
                    cumulative_amount: *amount,
                }),
        )
        .map_err(|source| BountyBundleError::PayoutBuild { epoch, source })
    }
}

fn strictly_after(previous: &mut Option<Bytes32>, leaf: Bytes32) -> bool {
    let ok = previous.is_none_or(|p| leaf > p);
    *previous = Some(leaf);
    ok
}

/// Replays and checks every bounty epoch `0..=target_epoch` against the chain.
///
/// An epoch whose on-chain anchor differs from the rebuilt root is not an error here: each
/// summary carries its anchor, and [`BountyEpochSummary::anchor_matches`] tells. Payouts are
/// rebuilt through the last anchored epoch of an unbroken anchored prefix.
pub async fn recompute_bounty<C: BountyChain>(
    chain: &C,
    root: &Path,
    target_epoch: u64,
    params: &BountyParams,
) -> Result<BountyRecomputed, BountyBundleError> {
    replay(chain, root, target_epoch, params, None).await
}

async fn replay<C: BountyChain>(
    chain: &C,
    root: &Path,
    target_epoch: u64,
    params: &BountyParams,
    find: Option<Bytes32>,
) -> Result<BountyRecomputed, BountyBundleError> {
    match &params.policy {
        Some(policy) => policy.validate()?,
        None if params.inspection => {}
        None => return Err(BountyBundleError::PolicyRequired),
    }
    let domain = params.domain();
    let mut policy = params.policy;
    let mut state = Replay {
        tasks: HashSet::new(),
        holdbacks: BTreeMap::new(),
        balances: BTreeMap::new(),
        campaigns: BTreeMap::new(),
        timed: Some(0),
        records: 0,
        bytes: 0,
    };
    let mut epochs = Vec::new();
    let mut manifests = Vec::new();
    let mut payout = None;
    let mut target_tree = MerkleTree::from_leaf_hashes(Vec::new());
    let mut found = None;
    let mut found_line = None;

    for epoch in 0..=target_epoch {
        let manifest = read_bounty_manifest(root, epoch)?;
        let pinned = *policy.get_or_insert_with(|| BountyPolicy::of(&manifest));
        pinned.validate()?;
        check_manifest_binding(&manifest, epoch, params, &pinned)?;
        let anchor = chain.epoch_anchor(params.coordinator, epoch).await?;
        let time = match state.timed {
            Some(previous) if anchor.is_anchored() => {
                if anchor.anchored_at < previous {
                    return Err(BountyBundleError::NonMonotonicAnchor(epoch));
                }
                Some(anchor.anchored_at)
            }
            _ => None,
        };
        state.timed = time;
        let deadline = time
            .map(|t| {
                t.checked_add(pinned.holdback_window_secs)
                    .ok_or(BountyBundleError::Overflow(epoch))
            })
            .transpose()?;
        let mut leaves = Vec::new();

        let mut receipts =
            Lines::<BountyReceiptLine>::open(root, epoch, RECEIPTS_FILE, params.max_line_bytes)?;
        let mut previous = None;
        let mut receipt_count = 0u64;
        while let Some((n, line, len)) = receipts.next()? {
            state.charge(params, len)?;
            let r = line.receipt;
            let record = |reason: String| BountyBundleError::Record {
                epoch,
                file: RECEIPTS_FILE,
                line: n,
                reason,
            };
            // Every signature verifies against the named sponsor before any chain read; the
            // chain then must hold that sponsor for the campaign.
            check_receipt(&line, epoch, params, &domain, &pinned, &r.sponsor).map_err(record)?;
            state.sponsor(chain, r.campaign_hash, r.sponsor).await?;
            let leaf = r.leaf_hash();
            if !strictly_after(&mut previous, leaf) {
                return Err(record(
                    "receipts are not in strictly ascending leaf-hash order".into(),
                ));
            }
            if !state.tasks.insert(r.task_hash) {
                return Err(BountyBundleError::DuplicateTask {
                    epoch,
                    line: n,
                    task_hash: r.task_hash,
                });
            }
            let obligation = state.obligation(&r.campaign_hash);
            *obligation = obligation
                .checked_add(u128::from(r.gross_micro_usd))
                .ok_or(BountyBundleError::Overflow(epoch))?;
            if time.is_some() {
                state.credit(r.contributor, line.available_micro_usd, epoch)?;
                if pinned.fee_address != [0; 20] {
                    state.credit(pinned.fee_address, line.fee_micro_usd, epoch)?;
                }
            }
            state.holdbacks.insert(
                r.task_hash,
                HoldbackLot {
                    contributor: r.contributor,
                    campaign_hash: r.campaign_hash,
                    amount: line.holdback_micro_usd,
                    epoch,
                    deadline,
                    state: HoldbackState::Unvested,
                },
            );
            if epoch == target_epoch && find == Some(r.task_hash) {
                found_line = Some(line.clone());
            }
            leaves.push(leaf);
            receipt_count += 1;
        }

        let mut forfeits =
            Lines::<ForfeitLine>::open(root, epoch, FORFEITS_FILE, params.max_line_bytes)?;
        let mut previous = None;
        let mut forfeit_count = 0u64;
        while let Some((n, line, len)) = forfeits.next()? {
            state.charge(params, len)?;
            let f = line.record;
            let record = |reason: String| BountyBundleError::Record {
                epoch,
                file: FORFEITS_FILE,
                line: n,
                reason,
            };
            if f.epoch != epoch {
                return Err(record(format!("the forfeiture names epoch {}", f.epoch)));
            }
            f.verify(&domain, &params.coordinator, &line.coordinator_signature)
                .map_err(|_| record("the coordinator signature does not verify".into()))?;
            let leaf = f.leaf_hash();
            if !strictly_after(&mut previous, leaf) {
                return Err(record(
                    "forfeitures are not in strictly ascending leaf-hash order".into(),
                ));
            }
            let Some(lot) = state.holdbacks.get_mut(&f.task_hash) else {
                return Err(BountyBundleError::UnknownForfeit {
                    epoch,
                    line: n,
                    task_hash: f.task_hash,
                });
            };
            // A forfeiture of a resolved holdback, or one anchored at or after the deadline,
            // is void: it stays a leaf but moves no value.
            let late = matches!((time, lot.deadline), (Some(t), Some(d)) if t >= d);
            if lot.state == HoldbackState::Unvested && !late {
                lot.state = HoldbackState::Forfeited { epoch };
                let (campaign, amount) = (lot.campaign_hash, lot.amount);
                let obligation = state.obligation(&campaign);
                *obligation = obligation
                    .checked_sub(u128::from(amount))
                    .ok_or(BountyBundleError::Overflow(epoch))?;
            }
            leaves.push(leaf);
            forfeit_count += 1;
        }

        let mut refunds =
            Lines::<RefundLine>::open(root, epoch, REFUNDS_FILE, params.max_line_bytes)?;
        let mut previous = None;
        let mut refund_count = 0u64;
        while let Some((n, line, len)) = refunds.next()? {
            state.charge(params, len)?;
            let c = line.record;
            let record = |reason: String| BountyBundleError::Record {
                epoch,
                file: REFUNDS_FILE,
                line: n,
                reason,
            };
            if c.epoch != epoch {
                return Err(record(format!("the refund names epoch {}", c.epoch)));
            }
            c.verify(&domain, &params.coordinator, &line.coordinator_signature)
                .map_err(|_| record("the coordinator signature does not verify".into()))?;
            let leaf = c.leaf_hash();
            if !strictly_after(&mut previous, leaf) {
                return Err(record(
                    "refunds are not in strictly ascending leaf-hash order".into(),
                ));
            }
            state.sponsor(chain, c.campaign_hash, c.sponsor).await?;
            let obligation = state.obligation(&c.campaign_hash);
            *obligation = obligation
                .checked_add(u128::from(c.amount_micro_usd))
                .ok_or(BountyBundleError::Overflow(epoch))?;
            if time.is_some() {
                state.credit(c.sponsor, c.amount_micro_usd, epoch)?;
            }
            leaves.push(leaf);
            refund_count += 1;
        }

        let mut summary_payout = None;
        if let Some(t) = time {
            let vesting: Vec<(Address, u64)> = state
                .holdbacks
                .values_mut()
                .filter(|l| {
                    l.state == HoldbackState::Unvested && l.deadline.is_some_and(|d| t >= d)
                })
                .map(|l| {
                    l.state = HoldbackState::Vested { epoch };
                    (l.contributor, l.amount)
                })
                .collect();
            for (contributor, amount) in vesting {
                state.credit(contributor, amount, epoch)?;
            }
            let tree = state.payout_tree(epoch)?;
            summary_payout = Some(PayoutSummary {
                root: tree.root(),
                leaf_count: tree.leaf_count(),
                total: tree.total(),
            });
            payout = Some(tree);
        } else {
            payout = None;
        }

        leaves.sort_unstable();
        if let Some(line) = found_line.take() {
            let leaf = line.receipt.leaf_hash();
            let index = leaves
                .binary_search(&leaf)
                .expect("the found receipt's leaf is in its epoch");
            found = Some((index as u64, line));
        }
        let tree = MerkleTree::from_leaf_hashes(leaves);
        epochs.push(BountyEpochSummary {
            epoch,
            receipt_root: tree.root(),
            leaf_count: tree.leaf_count(),
            receipt_count,
            forfeit_count,
            refund_count,
            anchor,
            payout: summary_payout,
        });
        manifests.push(manifest);
        if epoch == target_epoch {
            target_tree = tree;
        }
    }

    for (campaign_hash, position) in state.campaigns.iter_mut() {
        position.funded = chain.campaign_funded(*campaign_hash).await?;
        if U256::from(position.obligation) > position.funded {
            return Err(BountyBundleError::Insolvent {
                campaign_hash: *campaign_hash,
                obligation: position.obligation,
                funded: position.funded,
            });
        }
    }

    Ok(BountyRecomputed {
        target_epoch,
        policy: policy.expect("epoch 0 sets the policy"),
        epochs,
        manifests,
        target_tree,
        payout,
        holdbacks: state.holdbacks,
        campaigns: state.campaigns,
        found,
    })
}

/// Compares the epoch root claims of one manifest with the rebuilt values.
pub fn check_epoch_claims(
    summary: &BountyEpochSummary,
    manifest: &BountyManifest,
) -> Result<(), BountyBundleError> {
    let field = if manifest.receipt_root != summary.receipt_root {
        Some("receipt_root")
    } else if manifest.leaf_count != summary.leaf_count {
        Some("leaf_count")
    } else if manifest.receipt_count != summary.receipt_count {
        Some("receipt_count")
    } else if manifest.forfeit_count != summary.forfeit_count {
        Some("forfeit_count")
    } else if manifest.refund_count != summary.refund_count {
        Some("refund_count")
    } else {
        None
    };
    match field {
        Some(field) => Err(BountyBundleError::ManifestClaim {
            epoch: summary.epoch,
            field,
        }),
        None => Ok(()),
    }
}

/// Compares every manifest claim and the target epoch's payout proofs with the rebuilt values.
///
/// An anchored epoch's manifest must name its anchor time and cumulative payout. An epoch that
/// is not anchored must claim neither.
pub fn check_bounty_publication(
    root: &Path,
    recomputed: &BountyRecomputed,
    params: &BountyParams,
) -> Result<(), BountyBundleError> {
    for (summary, manifest) in recomputed.epochs.iter().zip(&recomputed.manifests) {
        check_epoch_claims(summary, manifest)?;
        let epoch = summary.epoch;
        let claim = |field| BountyBundleError::ManifestClaim { epoch, field };
        let anchored_at = summary.payout.map(|_| summary.anchor.anchored_at);
        if manifest.anchored_at != anchored_at {
            return Err(claim("anchored_at"));
        }
        if manifest.cumulative_payout_root != summary.payout.map(|p| p.root) {
            return Err(claim("cumulative_payout_root"));
        }
        if manifest.cumulative_leaf_count != summary.payout.map(|p| p.leaf_count) {
            return Err(claim("cumulative_leaf_count"));
        }
        if manifest.cumulative_total != summary.payout.map(|p| p.total) {
            return Err(claim("cumulative_total"));
        }
    }
    if let Some(tree) = &recomputed.payout {
        let epoch = recomputed.target_epoch;
        let proofs = read_payout_proofs(root, epoch, params.max_proofs_bytes)?;
        check_proofs(epoch, &proofs, tree)?;
    }
    Ok(())
}

/// Replays epochs `0..=epoch`, then finds the receipt for `task_hash` in `epoch` and its
/// inclusion proof in the rebuilt epoch tree.
pub async fn find_bounty_receipt<C: BountyChain>(
    chain: &C,
    root: &Path,
    epoch: u64,
    task_hash: Bytes32,
    params: &BountyParams,
) -> Result<BountyInclusion, BountyBundleError> {
    let rebuilt = replay(chain, root, epoch, params, Some(task_hash)).await?;
    let (index, line) = rebuilt
        .found
        .ok_or(BountyBundleError::ReceiptNotFound { epoch, task_hash })?;
    let tree = &rebuilt.target_tree;
    let siblings = tree.proof(index).expect("the index is in range").siblings;
    Ok(BountyInclusion {
        line,
        index,
        siblings,
        receipt_root: tree.root(),
        leaf_count: tree.leaf_count(),
    })
}

#[cfg(test)]
pub(crate) mod tests;
