//! The streaming verifier for published epoch bundles.
//!
//! A coordinator publishes one directory per epoch under a bundle root:
//!
//! ```text
//! <root>/<epoch>/manifest.json        the epoch's claims (roots, counts, totals)
//! <root>/<epoch>/receipts.jsonl       one dual-signed receipt per line, ascending struct hash
//! <root>/<epoch>/payout_proofs.json   one cumulative payout proof per account
//! ```
//!
//! Verification of epoch `E` replays every epoch `0..=E` from its receipts, one bounded line
//! at a time, and never trusts a published root:
//!
//! 1. [`recompute`] checks each manifest's binding fields (schema, epoch, chain, contract,
//!    coordinator, fee address), then checks every receipt line: domain, epoch, coordinator,
//!    both EIP-712 signatures, strictly ascending struct hash, a job hash never seen in any
//!    earlier line or epoch, and a consistent split. With a [`PricingPolicy`], each line's
//!    amount, fee, available credit and holdback must also be exactly the values the policy
//!    gives for the signed model and token counts. From the receipts alone it rebuilds each
//!    epoch's receipt root and the cumulative payout tree.
//! 2. [`check_publication`] compares each manifest's roots, counts and totals, and every
//!    entry of the target epoch's `payout_proofs.json`, with the rebuilt values.
//!
//! [`verify_bundle`] runs both steps.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};

use flotilla_protocol::crypto::{verify_dual_signed_receipt, VerifyError};
use flotilla_protocol::eip712::{Eip712Domain, Receipt};
use flotilla_protocol::ledger::{
    leaf_hash, split_receipt, verify_leaf_hash, verify_payout_proof, MerkleProof, MerkleTree,
    ModelPrice, PayoutBuildError, PayoutLeaf, PayoutProof, PayoutTree, BPS_DENOMINATOR,
};
use flotilla_protocol::{format_hex, Address, Bytes32, ModelId};
use serde::{Deserialize, Serialize};

/// The longest receipt line the verifier reads, in bytes, not counting the newline.
pub const MAX_LINE_BYTES: usize = 1 << 20;

/// The longest manifest the verifier reads, in bytes.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// The longest payout proof file the verifier reads by default, in bytes.
pub const DEFAULT_MAX_PROOFS_BYTES: u64 = 256 << 20;

/// The longest pricing policy file the verifier reads, in bytes.
pub const MAX_PRICING_BYTES: u64 = 1 << 20;

/// The manifest schema version this verifier reads.
pub const SCHEMA_VERSION: u32 = 1;

/// The most receipts one epoch may hold.
pub const MAX_RECEIPTS_PER_EPOCH: u64 = 1 << 32;

/// The manifest file name.
pub const MANIFEST_FILE: &str = "manifest.json";

/// The receipts file name.
pub const RECEIPTS_FILE: &str = "receipts.jsonl";

/// The payout proofs file name.
pub const PROOFS_FILE: &str = "payout_proofs.json";

/// One line of `receipts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLine {
    /// The receipt.
    pub receipt: Receipt,
    /// The provider's 65-byte signature.
    #[serde(with = "flotilla_protocol::types::serde_hex::vec")]
    pub provider_signature: Vec<u8>,
    /// The coordinator's 65-byte countersignature.
    #[serde(with = "flotilla_protocol::types::serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The contract of the signing domain.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub verifying_contract: Address,
    /// The consumer's full charge, in micro-USD.
    pub amount_micro_usd: u64,
    /// The network fee, in micro-USD.
    pub fee_micro_usd: u64,
    /// The part of the provider credit available now, in micro-USD.
    pub available_micro_usd: u64,
    /// The part of the provider credit held back, in micro-USD.
    pub holdback_micro_usd: u64,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// The schema version, [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The epoch.
    pub epoch: u64,
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The contract of the signing domain.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub verifying_contract: Address,
    /// The coordinator that countersigned every receipt.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// The account that receives network fees, or the zero address for none.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub fee_address: Address,
    /// The root of this epoch's receipt tree.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of receipts in this epoch.
    pub receipt_count: u64,
    /// The root of the cumulative payout tree through this epoch.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub cumulative_payout_root: Bytes32,
    /// The number of leaves in the cumulative payout tree.
    pub cumulative_leaf_count: u64,
    /// The sum of all cumulative payout leaves.
    #[serde(with = "crate::util::u128_dec")]
    pub cumulative_total: u128,
}

/// `payout_proofs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayoutProofs {
    /// The epoch.
    pub epoch: u64,
    /// The cumulative payout root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The sum of all leaves.
    #[serde(with = "crate::util::u128_dec")]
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
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub account: Address,
    /// The cumulative amount.
    #[serde(with = "crate::util::u128_dec")]
    pub cumulative_amount: u128,
    /// The sibling hashes from the leaf upward.
    #[serde(with = "crate::util::words")]
    pub siblings: Vec<Bytes32>,
}

/// The price of one model in a [`PricingPolicy`], in micro-USD per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRate {
    /// The price of a million prompt tokens, in micro-USD.
    pub input_micro_usd_per_million: u64,
    /// The price of a million generated tokens, in micro-USD.
    pub output_micro_usd_per_million: u64,
}

/// The rates a verifier trusts, independently of the bundle, to recompute each receipt's
/// charge and split from its signed model and token counts.
///
/// The JSON form is:
///
/// ```json
/// {
///   "fee_bps": 500,
///   "holdback_bps": 1000,
///   "models": {
///     "llama-3.1-8b-instruct": {
///       "input_micro_usd_per_million": 1000000,
///       "output_micro_usd_per_million": 2000000
///     }
///   }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingPolicy {
    /// The network fee rate, in basis points of each receipt's amount.
    pub fee_bps: u64,
    /// The holdback rate, in basis points of each receipt's credit after the fee.
    pub holdback_bps: u64,
    /// The price of each model, by model identifier.
    pub models: BTreeMap<String, ModelRate>,
}

/// A pricing policy that cannot be read or used.
#[derive(Debug, thiserror::Error)]
pub enum PricingError {
    /// The file could not be read.
    #[error("pricing policy {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The file is longer than [`MAX_PRICING_BYTES`].
    #[error("pricing policy {path} is longer than {MAX_PRICING_BYTES} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file does not parse as a pricing policy.
    #[error("pricing policy {path}: {message}")]
    Json {
        /// The file.
        path: PathBuf,
        /// The parser's message.
        message: String,
    },
    /// The policy holds a value that no receipt can follow.
    #[error("invalid pricing policy: {0}")]
    Invalid(String),
}

impl PricingPolicy {
    /// The policy of a coordinator configured with `fee_bps`, `holdback_bps` and `prices`.
    pub fn from_model_prices(fee_bps: u64, holdback_bps: u64, prices: &[ModelPrice]) -> Self {
        Self {
            fee_bps,
            holdback_bps,
            models: prices
                .iter()
                .map(|p| {
                    (
                        p.model_id.as_str().to_owned(),
                        ModelRate {
                            input_micro_usd_per_million: p.input_micro_usd_per_million,
                            output_micro_usd_per_million: p.output_micro_usd_per_million,
                        },
                    )
                })
                .collect(),
        }
    }

    /// Reads and checks the JSON policy at `path`.
    pub fn from_file(path: &Path) -> Result<Self, PricingError> {
        let io_err = |source| PricingError::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = fs::File::open(path).map_err(io_err)?;
        let mut bytes = Vec::new();
        file.take(MAX_PRICING_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io_err)?;
        if bytes.len() as u64 > MAX_PRICING_BYTES {
            return Err(PricingError::TooLarge {
                path: path.to_path_buf(),
            });
        }
        let policy: Self = serde_json::from_slice(&bytes).map_err(|e| PricingError::Json {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks that both rates are at most 100 percent, that at least one model is priced,
    /// and that every model identifier is well formed.
    pub fn validate(&self) -> Result<(), PricingError> {
        if self.fee_bps > BPS_DENOMINATOR {
            return Err(PricingError::Invalid(format!(
                "fee_bps {} is above {BPS_DENOMINATOR}",
                self.fee_bps
            )));
        }
        if self.holdback_bps > BPS_DENOMINATOR {
            return Err(PricingError::Invalid(format!(
                "holdback_bps {} is above {BPS_DENOMINATOR}",
                self.holdback_bps
            )));
        }
        if self.models.is_empty() {
            return Err(PricingError::Invalid("the policy prices no model".into()));
        }
        for id in self.models.keys() {
            ModelId::new(id.as_str())
                .map_err(|e| PricingError::Invalid(format!("model {id:?}: {e}")))?;
        }
        Ok(())
    }

    /// The price of `model_id`, if the policy prices it.
    pub fn price_of(&self, model_id: &ModelId) -> Option<ModelPrice> {
        self.models.get(model_id.as_str()).map(|rate| ModelPrice {
            model_id: model_id.clone(),
            input_micro_usd_per_million: rate.input_micro_usd_per_million,
            output_micro_usd_per_million: rate.output_micro_usd_per_million,
        })
    }
}

/// What a bundle must be bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyParams {
    /// The chain of the signing domain.
    pub chain_id: u64,
    /// The settlement contract of the signing domain.
    pub verifying_contract: Address,
    /// The coordinator every receipt must name.
    pub coordinator: Address,
    /// The fee address every manifest must name, if pinned.
    pub fee_address: Option<Address>,
    /// The trusted rates every receipt's amounts must follow exactly, if pinned.
    pub pricing: Option<PricingPolicy>,
    /// The longest receipt line accepted, in bytes.
    pub max_line_bytes: usize,
    /// The longest payout proof file accepted, in bytes.
    pub max_proofs_bytes: u64,
}

impl VerifyParams {
    /// Parameters with no pinned fee address or pricing and the default size limits.
    pub fn new(chain_id: u64, verifying_contract: Address, coordinator: Address) -> Self {
        Self {
            chain_id,
            verifying_contract,
            coordinator,
            fee_address: None,
            pricing: None,
            max_line_bytes: MAX_LINE_BYTES,
            max_proofs_bytes: DEFAULT_MAX_PROOFS_BYTES,
        }
    }

    /// The EIP-712 domain of the bundle's signatures.
    pub fn domain(&self) -> Eip712Domain {
        Eip712Domain {
            chain_id: self.chain_id,
            verifying_contract: self.verifying_contract,
        }
    }
}

/// A payout proof file entry or header that disagrees with the rebuilt tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProofsIssue {
    /// The file names another epoch.
    #[error("the file names another epoch")]
    Epoch,
    /// The file names another root.
    #[error("the file names another root")]
    Root,
    /// The file names another leaf count.
    #[error("the file names another leaf count")]
    LeafCount,
    /// The file names another total.
    #[error("the file names another total")]
    Total,
    /// The file holds another number of proofs than there are leaves.
    #[error("the file holds {0} proofs, not one per leaf")]
    Count(usize),
    /// An entry has another index than its position.
    #[error("entry {0} has another index")]
    Index(u64),
    /// An entry names another account or amount than the leaf at its position.
    #[error("entry {0} names another account or amount")]
    Leaf(u64),
    /// An entry holds other siblings than the tree.
    #[error("entry {0} holds other siblings")]
    Siblings(u64),
    /// An entry does not verify against the root.
    #[error("entry {0} does not verify against the root")]
    Verify(u64),
}

/// A bundle that is missing, malformed, or does not prove what it claims.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// A bundle file does not exist.
    #[error("bundle file {0} does not exist")]
    Missing(PathBuf),
    /// A bundle file could not be read.
    #[error("bundle file {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// A bundle file is longer than the limit.
    #[error("bundle file {path} is longer than {limit} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit, in bytes.
        limit: u64,
    },
    /// A receipt line is longer than the limit.
    #[error("{path} line {line} is longer than {limit} bytes")]
    LineTooLong {
        /// The file.
        path: PathBuf,
        /// The line number, from 1.
        line: u64,
        /// The limit, in bytes.
        limit: usize,
    },
    /// The last receipt line has no newline: the file is truncated.
    #[error("{path} line {line} has no terminating newline")]
    UnterminatedLine {
        /// The file.
        path: PathBuf,
        /// The line number, from 1.
        line: u64,
    },
    /// A receipt line is empty.
    #[error("{path} line {line} is empty")]
    EmptyLine {
        /// The file.
        path: PathBuf,
        /// The line number, from 1.
        line: u64,
    },
    /// A bundle file does not parse as its schema.
    #[error("{path}{}: {message}", .line.map(|l| format!(" line {l}")).unwrap_or_default())]
    Json {
        /// The file.
        path: PathBuf,
        /// The line number, from 1, for a receipt line.
        line: Option<u64>,
        /// The parser's message.
        message: String,
    },
    /// A manifest has another schema version.
    #[error("epoch {epoch} manifest has schema version {found}, not {SCHEMA_VERSION}")]
    SchemaVersion {
        /// The epoch.
        epoch: u64,
        /// The version found.
        found: u32,
    },
    /// A manifest binding field disagrees with the parameters or an earlier manifest.
    #[error("epoch {epoch} manifest field {field} is not the expected value")]
    ManifestField {
        /// The epoch.
        epoch: u64,
        /// The field name.
        field: &'static str,
    },
    /// A receipt line names another signing domain.
    #[error("epoch {epoch} line {line}: field {field} is not the expected domain value")]
    LineDomain {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The field name.
        field: &'static str,
    },
    /// A receipt names another epoch than its bundle.
    #[error("epoch {epoch} line {line}: the receipt names epoch {found}")]
    ReceiptEpoch {
        /// The epoch of the bundle.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The epoch the receipt names.
        found: u64,
    },
    /// A receipt names another coordinator.
    #[error("epoch {epoch} line {line}: the receipt names coordinator {}", format_hex(.found))]
    UnexpectedCoordinator {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The coordinator the receipt names.
        found: Address,
    },
    /// A receipt or one of its signatures does not verify.
    #[error("epoch {epoch} line {line}: {source}")]
    Signature {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The verification failure.
        #[source]
        source: VerifyError,
    },
    /// A receipt's struct hash is not above the previous line's.
    #[error("epoch {epoch} line {line}: receipts are not in strictly ascending struct hash order")]
    NotAscending {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
    },
    /// A job hash appeared in an earlier line or epoch.
    #[error("epoch {epoch} line {line}: job hash {} appears more than once", format_hex(.job_hash))]
    DuplicateJobHash {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The repeated job hash.
        job_hash: Bytes32,
    },
    /// A receipt's amounts do not add up.
    #[error("epoch {epoch} line {line}: fee, available and holdback do not add up to the amount")]
    SplitInconsistent {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
    },
    /// A receipt's amounts are not the ones the pricing policy gives for its signed model and
    /// token counts.
    #[error("epoch {epoch} line {line}: the amounts are not the ones the pricing policy gives for the signed token counts")]
    SplitMismatch {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
    },
    /// A receipt names a model the pricing policy does not price.
    #[error("epoch {epoch} line {line}: the pricing policy has no price for model {model_id}")]
    UnknownModel {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
        /// The model the receipt names.
        model_id: String,
    },
    /// A cumulative amount overflowed 128 bits.
    #[error("epoch {epoch} line {line}: a cumulative amount overflowed 128 bits")]
    AmountOverflow {
        /// The epoch.
        epoch: u64,
        /// The line number, from 1.
        line: u64,
    },
    /// An epoch holds more than [`MAX_RECEIPTS_PER_EPOCH`] receipts.
    #[error("epoch {epoch} holds more receipts than one tree allows")]
    TooManyReceipts {
        /// The epoch.
        epoch: u64,
    },
    /// The cumulative payout tree cannot be built.
    #[error("epoch {epoch}: {source}")]
    PayoutBuild {
        /// The epoch.
        epoch: u64,
        /// The build failure.
        #[source]
        source: PayoutBuildError,
    },
    /// The manifest's receipt count is not the number of receipt lines.
    #[error("epoch {epoch} manifest claims {published} receipts, but the file holds {computed}")]
    ReceiptCountMismatch {
        /// The epoch.
        epoch: u64,
        /// The published count.
        published: u64,
        /// The counted lines.
        computed: u64,
    },
    /// The manifest's receipt root is not the rebuilt root.
    #[error("epoch {epoch} manifest receipt root {} is not the rebuilt root {}", format_hex(.published), format_hex(.computed))]
    ReceiptRootMismatch {
        /// The epoch.
        epoch: u64,
        /// The published root.
        published: Bytes32,
        /// The rebuilt root.
        computed: Bytes32,
    },
    /// The manifest's cumulative payout root is not the rebuilt root.
    #[error("epoch {epoch} manifest payout root {} is not the rebuilt root {}", format_hex(.published), format_hex(.computed))]
    PayoutRootMismatch {
        /// The epoch.
        epoch: u64,
        /// The published root.
        published: Bytes32,
        /// The rebuilt root.
        computed: Bytes32,
    },
    /// The manifest's cumulative leaf count is not the rebuilt count.
    #[error("epoch {epoch} manifest claims {published} payout leaves, but the rebuilt tree has {computed}")]
    PayoutLeafCountMismatch {
        /// The epoch.
        epoch: u64,
        /// The published count.
        published: u64,
        /// The rebuilt count.
        computed: u64,
    },
    /// The manifest's cumulative total is not the rebuilt total.
    #[error("epoch {epoch} manifest claims a cumulative total of {published}, but the rebuilt total is {computed}")]
    PayoutTotalMismatch {
        /// The epoch.
        epoch: u64,
        /// The published total.
        published: u128,
        /// The rebuilt total.
        computed: u128,
    },
    /// The payout proof file disagrees with the rebuilt tree.
    #[error("epoch {epoch} {PROOFS_FILE}: {issue}")]
    Proofs {
        /// The epoch.
        epoch: u64,
        /// The disagreement.
        issue: ProofsIssue,
    },
    /// No receipt in the epoch has the job hash.
    #[error("epoch {epoch} holds no receipt with job hash {}", format_hex(.job_hash))]
    ReceiptNotFound {
        /// The epoch.
        epoch: u64,
        /// The job hash.
        job_hash: Bytes32,
    },
}

impl BundleError {
    /// Whether the error is a missing bundle file.
    pub fn is_missing(&self) -> bool {
        matches!(self, BundleError::Missing(_))
    }

    /// Whether the error is a published claim that disagrees with the rebuilt values, as
    /// opposed to receipts that cannot be replayed at all.
    pub fn is_publication(&self) -> bool {
        matches!(
            self,
            BundleError::ReceiptCountMismatch { .. }
                | BundleError::ReceiptRootMismatch { .. }
                | BundleError::PayoutRootMismatch { .. }
                | BundleError::PayoutLeafCountMismatch { .. }
                | BundleError::PayoutTotalMismatch { .. }
                | BundleError::Proofs { .. }
        )
    }
}

/// The rebuilt values of one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSummary {
    /// The epoch.
    pub epoch: u64,
    /// The rebuilt receipt root.
    pub receipt_root: Bytes32,
    /// The number of receipt lines.
    pub receipt_count: u64,
    /// The rebuilt cumulative payout root through this epoch.
    pub cumulative_payout_root: Bytes32,
    /// The number of leaves in that tree.
    pub cumulative_leaf_count: u64,
    /// The sum of those leaves.
    pub cumulative_total: u128,
}

/// The rebuilt state of a bundle root through a target epoch.
#[derive(Debug, Clone)]
pub struct Recomputed {
    /// The target epoch.
    pub target_epoch: u64,
    /// The fee address every manifest names.
    pub fee_address: Address,
    /// The rebuilt values of each epoch `0..=target_epoch`, in order.
    pub epochs: Vec<EpochSummary>,
    /// The manifests of each epoch, in order.
    pub manifests: Vec<Manifest>,
    /// The cumulative payout tree through the target epoch.
    pub payout: PayoutTree,
}

impl Recomputed {
    /// The rebuilt values of the target epoch.
    pub fn target(&self) -> &EpochSummary {
        self.epochs
            .last()
            .expect("a recomputation covers at least one epoch")
    }
}

/// The receipt-tree inclusion of one receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptInclusion {
    /// The receipt line.
    pub line: ReceiptLine,
    /// The receipt's position in the epoch tree.
    pub index: u64,
    /// The sibling hashes from the leaf upward.
    pub siblings: Vec<Bytes32>,
    /// The rebuilt receipt root.
    pub receipt_root: Bytes32,
    /// The number of receipts in the epoch.
    pub receipt_count: u64,
}

/// The directory of `epoch` under `root`.
pub fn epoch_dir(root: &Path, epoch: u64) -> PathBuf {
    root.join(epoch.to_string())
}

pub(crate) fn open(path: &Path) -> Result<fs::File, BundleError> {
    fs::File::open(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BundleError::Missing(path.to_path_buf())
        } else {
            BundleError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })
}

pub(crate) fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>, BundleError> {
    let file = open(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| BundleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > limit {
        return Err(BundleError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(bytes)
}

pub(crate) fn parse_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    bytes: &[u8],
) -> Result<T, BundleError> {
    serde_json::from_slice(bytes).map_err(|e| BundleError::Json {
        path: path.to_path_buf(),
        line: None,
        message: e.to_string(),
    })
}

/// Reads and parses the manifest of `epoch`. It checks the size limit and the schema only.
pub fn read_manifest(root: &Path, epoch: u64) -> Result<Manifest, BundleError> {
    let path = epoch_dir(root, epoch).join(MANIFEST_FILE);
    parse_json(&path, &read_capped(&path, MAX_MANIFEST_BYTES)?)
}

/// Reads and parses the payout proof file of `epoch`, streaming it through the parser.
///
/// A file longer than `limit` bytes is refused before it is parsed, and the parser reads at
/// most `limit + 1` bytes, so a file that grows while it is read is refused too.
pub fn read_payout_proofs(
    root: &Path,
    epoch: u64,
    limit: u64,
) -> Result<PayoutProofs, BundleError> {
    let path = epoch_dir(root, epoch).join(PROOFS_FILE);
    let file = open(&path)?;
    let io_err = |source| BundleError::Io {
        path: path.clone(),
        source,
    };
    let too_large = || BundleError::TooLarge {
        path: path.clone(),
        limit,
    };
    if file.metadata().map_err(io_err)?.len() > limit {
        return Err(too_large());
    }
    let mut reader = BufReader::new(file.take(limit.saturating_add(1)));
    let mut deserializer = serde_json::Deserializer::from_reader(&mut reader);
    let parsed = PayoutProofs::deserialize(&mut deserializer)
        .and_then(|proofs| deserializer.end().map(|()| proofs));
    if reader.get_ref().limit() == 0 {
        return Err(too_large());
    }
    parsed.map_err(|e| BundleError::Json {
        path: path.clone(),
        line: None,
        message: e.to_string(),
    })
}

/// The outcome of reading one bounded line.
pub(crate) enum Line {
    End,
    Text,
}

/// Reads one `\n`-terminated line of at most `limit` bytes into `buf`, without the newline.
pub(crate) fn read_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
    path: &Path,
    line: u64,
) -> Result<Line, BundleError> {
    buf.clear();
    let read = reader
        .by_ref()
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_until(b'\n', buf)
        .map_err(|source| BundleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if read == 0 {
        return Ok(Line::End);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.is_empty() {
            return Err(BundleError::EmptyLine {
                path: path.to_path_buf(),
                line,
            });
        }
        return Ok(Line::Text);
    }
    if read > limit {
        return Err(BundleError::LineTooLong {
            path: path.to_path_buf(),
            line,
            limit,
        });
    }
    Err(BundleError::UnterminatedLine {
        path: path.to_path_buf(),
        line,
    })
}

/// The state that carries from one epoch's receipts to the next.
#[derive(Debug, Default, Clone)]
pub struct ReplayState {
    job_hashes: HashSet<Bytes32>,
    balances: BTreeMap<Address, u128>,
}

impl ReplayState {
    /// The cumulative payout tree of the receipts replayed so far.
    pub fn payout_tree(&self, epoch: u64) -> Result<PayoutTree, BundleError> {
        PayoutTree::build(self.balances.iter().filter(|(_, amount)| **amount > 0).map(
            |(account, amount)| PayoutLeaf {
                account: *account,
                cumulative_amount: *amount,
            },
        ))
        .map_err(|source| BundleError::PayoutBuild { epoch, source })
    }

    fn credit(
        &mut self,
        account: Address,
        amount: u64,
        epoch: u64,
        line: u64,
    ) -> Result<(), BundleError> {
        if amount == 0 {
            return Ok(());
        }
        let balance = self.balances.entry(account).or_default();
        *balance = balance
            .checked_add(u128::from(amount))
            .ok_or(BundleError::AmountOverflow { epoch, line })?;
        Ok(())
    }
}

/// Checks one parsed receipt line in the context of its epoch.
fn check_line(
    line: &ReceiptLine,
    epoch: u64,
    number: u64,
    params: &VerifyParams,
    domain: &Eip712Domain,
) -> Result<(), BundleError> {
    if line.chain_id != params.chain_id {
        return Err(BundleError::LineDomain {
            epoch,
            line: number,
            field: "chain_id",
        });
    }
    if line.verifying_contract != params.verifying_contract {
        return Err(BundleError::LineDomain {
            epoch,
            line: number,
            field: "verifying_contract",
        });
    }
    if line.receipt.epoch != epoch {
        return Err(BundleError::ReceiptEpoch {
            epoch,
            line: number,
            found: line.receipt.epoch,
        });
    }
    if line.receipt.coordinator != params.coordinator {
        return Err(BundleError::UnexpectedCoordinator {
            epoch,
            line: number,
            found: line.receipt.coordinator,
        });
    }
    verify_dual_signed_receipt(
        domain,
        &line.receipt,
        &line.provider_signature,
        &line.coordinator_signature,
    )
    .map_err(|source| BundleError::Signature {
        epoch,
        line: number,
        source,
    })?;
    let parts = u128::from(line.fee_micro_usd)
        + u128::from(line.available_micro_usd)
        + u128::from(line.holdback_micro_usd);
    if parts != u128::from(line.amount_micro_usd) {
        return Err(BundleError::SplitInconsistent {
            epoch,
            line: number,
        });
    }
    if let Some(policy) = &params.pricing {
        let price =
            policy
                .price_of(&line.receipt.model_id)
                .ok_or_else(|| BundleError::UnknownModel {
                    epoch,
                    line: number,
                    model_id: line.receipt.model_id.as_str().to_owned(),
                })?;
        let follows = split_receipt(
            policy.fee_bps,
            policy.holdback_bps,
            &price,
            line.receipt.input_tokens,
            line.receipt.output_tokens,
        )
        .is_ok_and(|split| {
            split.amount == line.amount_micro_usd
                && split.fee == line.fee_micro_usd
                && split.available == line.available_micro_usd
                && split.holdback == line.holdback_micro_usd
        });
        if !follows {
            return Err(BundleError::SplitMismatch {
                epoch,
                line: number,
            });
        }
    }
    Ok(())
}

/// The rebuilt receipt tree of one epoch.
#[derive(Debug, Clone)]
pub struct EpochReceipts {
    /// The rebuilt tree.
    pub tree: MerkleTree,
}

/// Streams one epoch's receipt lines from `reader`, checks each, and credits `state`.
///
/// `on_line` sees each checked line with its tree index.
pub fn replay_receipts<R: BufRead>(
    mut reader: R,
    path: &Path,
    epoch: u64,
    params: &VerifyParams,
    state: &mut ReplayState,
    fee_address: Address,
    mut on_line: impl FnMut(u64, &ReceiptLine),
) -> Result<EpochReceipts, BundleError> {
    let domain = params.domain();
    let mut buf = Vec::new();
    let mut leaf_hashes = Vec::new();
    let mut previous: Option<Bytes32> = None;
    let mut number = 0u64;
    loop {
        number += 1;
        match read_line(&mut reader, &mut buf, params.max_line_bytes, path, number)? {
            Line::End => break,
            Line::Text => {}
        }
        if number > MAX_RECEIPTS_PER_EPOCH {
            return Err(BundleError::TooManyReceipts { epoch });
        }
        let line: ReceiptLine = serde_json::from_slice(&buf).map_err(|e| BundleError::Json {
            path: path.to_path_buf(),
            line: Some(number),
            message: e.to_string(),
        })?;
        check_line(&line, epoch, number, params, &domain)?;
        let struct_hash = line.receipt.struct_hash();
        if previous.is_some_and(|p| struct_hash <= p) {
            return Err(BundleError::NotAscending {
                epoch,
                line: number,
            });
        }
        previous = Some(struct_hash);
        if !state.job_hashes.insert(line.receipt.job_hash) {
            return Err(BundleError::DuplicateJobHash {
                epoch,
                line: number,
                job_hash: line.receipt.job_hash,
            });
        }
        let provider_credit = line
            .available_micro_usd
            .checked_add(line.holdback_micro_usd)
            .ok_or(BundleError::AmountOverflow {
                epoch,
                line: number,
            })?;
        state.credit(line.receipt.provider, provider_credit, epoch, number)?;
        if fee_address != [0u8; 20] {
            state.credit(fee_address, line.fee_micro_usd, epoch, number)?;
        }
        on_line(number - 1, &line);
        leaf_hashes.push(leaf_hash(&struct_hash));
    }
    Ok(EpochReceipts {
        tree: MerkleTree::from_leaf_hashes(leaf_hashes),
    })
}

fn check_manifest_binding(
    manifest: &Manifest,
    epoch: u64,
    params: &VerifyParams,
    fee_address: Option<Address>,
) -> Result<(), BundleError> {
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(BundleError::SchemaVersion {
            epoch,
            found: manifest.schema_version,
        });
    }
    let field = if manifest.epoch != epoch {
        Some("epoch")
    } else if manifest.chain_id != params.chain_id {
        Some("chain_id")
    } else if manifest.verifying_contract != params.verifying_contract {
        Some("verifying_contract")
    } else if manifest.coordinator != params.coordinator {
        Some("coordinator")
    } else if fee_address.is_some_and(|f| f != manifest.fee_address) {
        Some("fee_address")
    } else {
        None
    };
    match field {
        Some(field) => Err(BundleError::ManifestField { epoch, field }),
        None => Ok(()),
    }
}

fn open_receipts(root: &Path, epoch: u64) -> Result<(PathBuf, BufReader<fs::File>), BundleError> {
    let path = epoch_dir(root, epoch).join(RECEIPTS_FILE);
    let file = open(&path)?;
    Ok((path, BufReader::new(file)))
}

/// Replays every epoch `0..=target_epoch` under `root` from its receipts.
///
/// This step trusts no published root, count or total. Use [`check_publication`] to compare
/// them with the result.
pub fn recompute(
    root: &Path,
    target_epoch: u64,
    params: &VerifyParams,
) -> Result<Recomputed, BundleError> {
    let mut state = ReplayState::default();
    let mut epochs = Vec::new();
    let mut manifests = Vec::new();
    let mut fee_address = params.fee_address;
    let mut payout = PayoutTree::build(Vec::new())
        .map_err(|source| BundleError::PayoutBuild { epoch: 0, source })?;
    for epoch in 0..=target_epoch {
        let manifest = read_manifest(root, epoch)?;
        check_manifest_binding(&manifest, epoch, params, fee_address)?;
        let fee = *fee_address.get_or_insert(manifest.fee_address);
        let (path, reader) = open_receipts(root, epoch)?;
        let receipts = replay_receipts(reader, &path, epoch, params, &mut state, fee, |_, _| {})?;
        payout = state.payout_tree(epoch)?;
        epochs.push(EpochSummary {
            epoch,
            receipt_root: receipts.tree.root(),
            receipt_count: receipts.tree.leaf_count(),
            cumulative_payout_root: payout.root(),
            cumulative_leaf_count: payout.leaf_count(),
            cumulative_total: payout.total(),
        });
        manifests.push(manifest);
    }
    Ok(Recomputed {
        target_epoch,
        fee_address: fee_address.unwrap_or_default(),
        epochs,
        manifests,
        payout,
    })
}

/// Compares every published manifest claim and the target epoch's payout proofs with the
/// rebuilt values.
pub fn check_publication(
    root: &Path,
    recomputed: &Recomputed,
    params: &VerifyParams,
) -> Result<(), BundleError> {
    for (summary, manifest) in recomputed.epochs.iter().zip(&recomputed.manifests) {
        check_manifest_claims(summary, manifest)?;
    }
    let epoch = recomputed.target_epoch;
    let proofs = read_payout_proofs(root, epoch, params.max_proofs_bytes)?;
    check_proofs(epoch, &proofs, &recomputed.payout)
}

fn check_manifest_claims(summary: &EpochSummary, manifest: &Manifest) -> Result<(), BundleError> {
    let epoch = summary.epoch;
    if manifest.receipt_count != summary.receipt_count {
        return Err(BundleError::ReceiptCountMismatch {
            epoch,
            published: manifest.receipt_count,
            computed: summary.receipt_count,
        });
    }
    if manifest.receipt_root != summary.receipt_root {
        return Err(BundleError::ReceiptRootMismatch {
            epoch,
            published: manifest.receipt_root,
            computed: summary.receipt_root,
        });
    }
    if manifest.cumulative_payout_root != summary.cumulative_payout_root {
        return Err(BundleError::PayoutRootMismatch {
            epoch,
            published: manifest.cumulative_payout_root,
            computed: summary.cumulative_payout_root,
        });
    }
    if manifest.cumulative_leaf_count != summary.cumulative_leaf_count {
        return Err(BundleError::PayoutLeafCountMismatch {
            epoch,
            published: manifest.cumulative_leaf_count,
            computed: summary.cumulative_leaf_count,
        });
    }
    if manifest.cumulative_total != summary.cumulative_total {
        return Err(BundleError::PayoutTotalMismatch {
            epoch,
            published: manifest.cumulative_total,
            computed: summary.cumulative_total,
        });
    }
    Ok(())
}

/// Checks that `proofs` holds exactly the proof of each leaf of `tree`, in order.
pub fn check_proofs(
    epoch: u64,
    proofs: &PayoutProofs,
    tree: &PayoutTree,
) -> Result<(), BundleError> {
    let fail = |issue| Err(BundleError::Proofs { epoch, issue });
    if proofs.epoch != epoch {
        return fail(ProofsIssue::Epoch);
    }
    if proofs.root != tree.root() {
        return fail(ProofsIssue::Root);
    }
    if proofs.leaf_count != tree.leaf_count() {
        return fail(ProofsIssue::LeafCount);
    }
    if proofs.total != tree.total() {
        return fail(ProofsIssue::Total);
    }
    if proofs.proofs.len() as u64 != tree.leaf_count() {
        return fail(ProofsIssue::Count(proofs.proofs.len()));
    }
    for (i, entry) in proofs.proofs.iter().enumerate() {
        let i = i as u64;
        if entry.index != i {
            return fail(ProofsIssue::Index(i));
        }
        let expected = tree.proof_at(i).expect("the index is below the leaf count");
        if entry.account != expected.leaf.account
            || entry.cumulative_amount != expected.leaf.cumulative_amount
        {
            return fail(ProofsIssue::Leaf(i));
        }
        if entry.siblings != expected.siblings {
            return fail(ProofsIssue::Siblings(i));
        }
        let proof = PayoutProof {
            index: entry.index,
            leaf: expected.leaf,
            siblings: entry.siblings.clone(),
        };
        if !verify_payout_proof(&proofs.root, proofs.leaf_count, &proof) {
            return fail(ProofsIssue::Verify(i));
        }
    }
    Ok(())
}

/// Replays and checks every epoch `0..=target_epoch`, then every published claim.
pub fn verify_bundle(
    root: &Path,
    target_epoch: u64,
    params: &VerifyParams,
) -> Result<Recomputed, BundleError> {
    let recomputed = recompute(root, target_epoch, params)?;
    check_publication(root, &recomputed, params)?;
    Ok(recomputed)
}

/// Finds the receipt with `job_hash` in `epoch` and its inclusion proof in the rebuilt
/// receipt tree.
///
/// Every line of the epoch is checked as in [`recompute`]; receipts of other epochs are not
/// read, so job hash uniqueness is checked within the epoch only.
pub fn find_receipt(
    root: &Path,
    epoch: u64,
    job_hash: Bytes32,
    params: &VerifyParams,
) -> Result<ReceiptInclusion, BundleError> {
    let manifest = read_manifest(root, epoch)?;
    check_manifest_binding(&manifest, epoch, params, params.fee_address)?;
    let (path, reader) = open_receipts(root, epoch)?;
    let mut state = ReplayState::default();
    let mut found: Option<(u64, ReceiptLine)> = None;
    let receipts = replay_receipts(
        reader,
        &path,
        epoch,
        params,
        &mut state,
        manifest.fee_address,
        |index, line| {
            if line.receipt.job_hash == job_hash {
                found = Some((index, line.clone()));
            }
        },
    )?;
    let Some((index, line)) = found else {
        return Err(BundleError::ReceiptNotFound { epoch, job_hash });
    };
    let proof = receipts
        .tree
        .proof(index)
        .expect("the index is below the leaf count");
    let receipt_root = receipts.tree.root();
    let receipt_count = receipts.tree.leaf_count();
    debug_assert!(verify_leaf_hash(
        &receipt_root,
        receipt_count,
        &leaf_hash(&line.receipt.struct_hash()),
        &MerkleProof {
            index,
            siblings: proof.siblings.clone()
        }
    ));
    Ok(ReceiptInclusion {
        line,
        index,
        siblings: proof.siblings,
        receipt_root,
        receipt_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Fixture, CHAIN_ID, CONTRACT};
    use flotilla_protocol::crypto::SignatureError;
    use flotilla_protocol::ledger::empty_root;
    use std::io::Cursor;

    fn edit_line(path: &Path, index: usize, edit: impl FnOnce(&mut serde_json::Value)) {
        let text = fs::read_to_string(path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut value: serde_json::Value = serde_json::from_str(&lines[index]).unwrap();
        edit(&mut value);
        lines[index] = serde_json::to_string(&value).unwrap();
        fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
    }

    fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }

    fn receipts_path(f: &Fixture, epoch: u64) -> PathBuf {
        epoch_dir(f.root(), epoch).join(RECEIPTS_FILE)
    }

    fn manifest_path(f: &Fixture, epoch: u64) -> PathBuf {
        epoch_dir(f.root(), epoch).join(MANIFEST_FILE)
    }

    fn proofs_path(f: &Fixture, epoch: u64) -> PathBuf {
        epoch_dir(f.root(), epoch).join(PROOFS_FILE)
    }

    #[test]
    fn a_two_epoch_bundle_verifies_and_matches_an_independent_sum() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 100, 10), (1, 60, 6), (0, 40, 4)]);
        f.add_epoch(&[(1, 50, 5), (2, 30, 0)]);
        let got = verify_bundle(f.root(), 1, &f.params()).unwrap();
        assert_eq!(got.epochs.len(), 2);
        assert_eq!(got.target().receipt_count, 2);
        assert_eq!(got.fee_address, [0xfe; 20]);

        // provider 0: 90+36, provider 1: 54+45, provider 2: 30, fee: 10+6+4+5.
        let mut expected: BTreeMap<Address, u128> = BTreeMap::new();
        expected.insert(f.provider(0), 90 + 36);
        expected.insert(f.provider(1), 54 + 45);
        expected.insert(f.provider(2), 30);
        expected.insert([0xfe; 20], 25);
        let leaves: Vec<(Address, u128)> = got
            .payout
            .leaves()
            .iter()
            .map(|l| (l.account, l.cumulative_amount))
            .collect();
        assert_eq!(leaves, expected.into_iter().collect::<Vec<_>>());
        assert_eq!(got.payout.total(), 280);
        assert_eq!(got.epochs[0].cumulative_total, 200);
        assert_eq!(got.epochs[1].cumulative_total, 280);
        assert_eq!(got.target().cumulative_payout_root, got.payout.root());
    }

    #[test]
    fn a_zero_fee_address_drops_fees_and_a_provider_fee_address_merges() {
        let mut f = Fixture::new([0u8; 20]);
        f.add_epoch(&[(0, 100, 10)]);
        let got = verify_bundle(f.root(), 0, &f.params()).unwrap();
        assert_eq!(got.payout.leaf_count(), 1);
        assert_eq!(got.payout.total(), 90);

        let probe = Fixture::new([0u8; 20]);
        let mut merged = Fixture::new(probe.provider(0));
        merged.add_epoch(&[(0, 100, 10), (1, 50, 5)]);
        let got = verify_bundle(merged.root(), 0, &merged.params()).unwrap();
        assert_eq!(got.payout.leaf_count(), 2);
        let p0 = got.payout.proof_for(&merged.provider(0)).unwrap();
        assert_eq!(p0.leaf.cumulative_amount, 90 + 10 + 5);
    }

    #[test]
    fn an_empty_epoch_has_the_empty_roots() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[]);
        let got = verify_bundle(f.root(), 0, &f.params()).unwrap();
        assert_eq!(got.target().receipt_root, empty_root());
        assert_eq!(got.target().receipt_count, 0);
        assert_eq!(
            got.payout.root(),
            flotilla_protocol::ledger::empty_payout_root()
        );
    }

    #[test]
    fn line_limits_catch_long_truncated_and_empty_lines() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1), (1, 10, 1)]);
        let path = receipts_path(&f, 0);
        let text = fs::read_to_string(&path).unwrap();
        let first_len = text.lines().next().unwrap().len();

        let mut small = f.params();
        small.max_line_bytes = first_len - 1;
        assert!(matches!(
            recompute(f.root(), 0, &small),
            Err(BundleError::LineTooLong { line: 1, .. })
        ));
        small.max_line_bytes = first_len.max(text.lines().nth(1).unwrap().len());
        assert!(recompute(f.root(), 0, &small).is_ok());

        fs::write(&path, text.trim_end_matches('\n')).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::UnterminatedLine { line: 2, .. })
        ));
        fs::write(&path, format!("{text}\n")).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::EmptyLine { line: 3, .. })
        ));
    }

    #[test]
    fn a_line_over_one_mebibyte_is_refused_without_reading_it_whole() {
        let params = VerifyParams::new(CHAIN_ID, CONTRACT, [0xcc; 20]);
        let mut long = vec![b' '; MAX_LINE_BYTES + 1];
        long.push(b'\n');
        let mut state = ReplayState::default();
        let result = replay_receipts(
            Cursor::new(long),
            Path::new("mem"),
            0,
            &params,
            &mut state,
            [0; 20],
            |_, _| {},
        );
        assert!(matches!(
            result,
            Err(BundleError::LineTooLong {
                line: 1,
                limit: MAX_LINE_BYTES,
                ..
            })
        ));
        // Exactly the limit is read as a line (and then refused as JSON, being blank).
        let mut exact = vec![b' '; MAX_LINE_BYTES];
        exact.push(b'\n');
        let result = replay_receipts(
            Cursor::new(exact),
            Path::new("mem"),
            0,
            &params,
            &mut state,
            [0; 20],
            |_, _| {},
        );
        assert!(matches!(
            result,
            Err(BundleError::Json { line: Some(1), .. })
        ));
    }

    #[test]
    fn unknown_fields_are_refused_everywhere() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        edit_line(&receipts_path(&f, 0), 0, |v| v["extra"] = 1.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Json { line: Some(1), .. })
        ));

        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        edit_json(&manifest_path(&f, 0), |v| v["extra"] = 1.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Json { line: None, .. })
        ));

        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        edit_json(&proofs_path(&f, 0), |v| v["proofs"][0]["extra"] = 1.into());
        assert!(matches!(
            verify_bundle(f.root(), 0, &f.params()),
            Err(BundleError::Json { line: None, .. })
        ));

        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        edit_json(&manifest_path(&f, 0), |v| v["cumulative_total"] = 9.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Json { .. })
        ));
    }

    #[test]
    fn tampered_receipts_fail_their_signatures() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1), (1, 20, 2)]);
        let path = receipts_path(&f, 0);
        let original = fs::read(&path).unwrap();

        edit_line(&path, 0, |v| {
            v["receipt"]["output_tokens"] =
                (v["receipt"]["output_tokens"].as_u64().unwrap() + 1).into()
        });
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Signature {
                line: 1,
                source: VerifyError::ProviderMismatch { .. },
                ..
            })
        ));

        fs::write(&path, &original).unwrap();
        edit_line(&path, 1, |v| {
            let p = v["provider_signature"].clone();
            v["provider_signature"] = v["coordinator_signature"].clone();
            v["coordinator_signature"] = p;
        });
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Signature { line: 2, .. })
        ));

        fs::write(&path, &original).unwrap();
        edit_line(&path, 0, |v| v["coordinator_signature"] = "0x1234".into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::Signature {
                source: VerifyError::CoordinatorSignature(SignatureError::Length),
                ..
            })
        ));
    }

    #[test]
    fn domain_epoch_and_coordinator_bindings_are_enforced() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        let path = receipts_path(&f, 0);
        let original = fs::read(&path).unwrap();

        edit_line(&path, 0, |v| v["chain_id"] = 1.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::LineDomain {
                field: "chain_id",
                ..
            })
        ));
        fs::write(&path, &original).unwrap();
        edit_line(&path, 0, |v| {
            v["verifying_contract"] = format_hex(&[0x01u8; 20]).into()
        });
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::LineDomain {
                field: "verifying_contract",
                ..
            })
        ));

        // The same bundle checked under another contract fails at the manifest binding.
        fs::write(&path, &original).unwrap();
        let mut other = f.params();
        other.verifying_contract = [0x01; 20];
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::ManifestField {
                field: "verifying_contract",
                ..
            })
        ));
        let mut other = f.params();
        other.coordinator = [0x02; 20];
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::ManifestField {
                field: "coordinator",
                ..
            })
        ));
        let mut other = f.params();
        other.fee_address = Some([0x03; 20]);
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::ManifestField {
                field: "fee_address",
                ..
            })
        ));

        edit_json(&manifest_path(&f, 0), |v| v["schema_version"] = 2.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::SchemaVersion { found: 2, .. })
        ));
    }

    #[test]
    fn a_receipt_signed_for_another_epoch_or_coordinator_is_refused() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        f.add_epoch(&[(1, 10, 1)]);
        // Move epoch 1's (validly signed) line into epoch 0's file.
        let line1 = fs::read_to_string(receipts_path(&f, 1)).unwrap();
        fs::write(receipts_path(&f, 0), &line1).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::ReceiptEpoch {
                epoch: 0,
                found: 1,
                ..
            })
        ));

        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        let stranger = f.foreign_line(0, 0, 10, 1);
        fs::write(
            receipts_path(&f, 0),
            format!("{}\n", serde_json::to_string(&stranger).unwrap()),
        )
        .unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::UnexpectedCoordinator { line: 1, .. })
        ));
    }

    #[test]
    fn order_and_job_hash_uniqueness_are_enforced_across_epochs() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1), (1, 20, 2)]);
        let path = receipts_path(&f, 0);
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        fs::write(&path, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::NotAscending { line: 2, .. })
        ));
        fs::write(&path, format!("{}\n{}\n", lines[0], lines[0])).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::NotAscending { line: 2, .. })
        ));

        // A job hash reused in a later epoch, under a fresh valid signature, is refused.
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        let reused = f.job_hash(0, 0);
        f.add_epoch_with_jobs(&[(0, 10, 1, Some(reused))]);
        assert!(recompute(f.root(), 0, &f.params()).is_ok());
        assert!(matches!(
            recompute(f.root(), 1, &f.params()),
            Err(BundleError::DuplicateJobHash { epoch: 1, line: 1, job_hash }) if job_hash == reused
        ));
    }

    #[test]
    fn splits_must_add_up() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 100, 10)]);
        edit_line(&receipts_path(&f, 0), 0, |v| v["fee_micro_usd"] = 11.into());
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::SplitInconsistent { line: 1, .. })
        ));
    }

    #[test]
    fn a_pricing_policy_recomputes_every_amount_from_the_signed_token_counts() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 100, 10), (1, 60, 6), (2, 5, 0)]);
        // amount 100: fee 10, credit 90, holdback 9, available 81.
        assert!(verify_bundle(f.root(), 0, &f.priced_params()).is_ok());

        let mut other = f.priced_params();
        other.pricing.as_mut().unwrap().fee_bps = 500;
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::SplitMismatch { epoch: 0, .. })
        ));
        let mut other = f.priced_params();
        other.pricing.as_mut().unwrap().holdback_bps = 2_000;
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::SplitMismatch { .. })
        ));
        let mut other = f.priced_params();
        other.pricing.as_mut().unwrap().models = BTreeMap::from([(
            "another-model".to_owned(),
            ModelRate {
                input_micro_usd_per_million: 1_000_000,
                output_micro_usd_per_million: 0,
            },
        )]);
        match recompute(f.root(), 0, &other) {
            Err(BundleError::UnknownModel {
                epoch: 0,
                line: 1,
                model_id,
            }) => assert_eq!(model_id, crate::testutil::MODEL),
            got => panic!("{got:?}"),
        }
        // A rate above 100 percent matches no receipt.
        let mut other = f.priced_params();
        other.pricing.as_mut().unwrap().fee_bps = BPS_DENOMINATOR + 1;
        assert!(matches!(
            recompute(f.root(), 0, &other),
            Err(BundleError::SplitMismatch { .. })
        ));
    }

    #[test]
    fn an_inflated_amount_on_a_valid_dual_signed_receipt_is_refused() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 100, 10)]);
        let path = receipts_path(&f, 0);
        let original = fs::read(&path).unwrap();
        // The amount is doubled and split at the policy's own rates, so the parts add up and
        // the fee and holdback follow the rates of the inflated amount. The signed token
        // counts still price the job at 100.
        edit_line(&path, 0, |v| {
            v["amount_micro_usd"] = 200.into();
            v["fee_micro_usd"] = 20.into();
            v["holdback_micro_usd"] = 18.into();
            v["available_micro_usd"] = 162.into();
        });
        let line: ReceiptLine =
            serde_json::from_str(fs::read_to_string(&path).unwrap().lines().next().unwrap())
                .unwrap();
        verify_dual_signed_receipt(
            &f.domain(),
            &line.receipt,
            &line.provider_signature,
            &line.coordinator_signature,
        )
        .unwrap();
        // Without a policy, only the internal consistency of the split is checked.
        assert!(recompute(f.root(), 0, &f.params()).is_ok());
        assert!(matches!(
            verify_bundle(f.root(), 0, &f.priced_params()),
            Err(BundleError::SplitMismatch { epoch: 0, line: 1 })
        ));

        // Moving one micro-USD from the available credit to the holdback is refused too.
        fs::write(&path, &original).unwrap();
        edit_line(&path, 0, |v| {
            v["holdback_micro_usd"] = 10.into();
            v["available_micro_usd"] = 80.into();
        });
        assert!(matches!(
            recompute(f.root(), 0, &f.priced_params()),
            Err(BundleError::SplitMismatch { line: 1, .. })
        ));
    }

    #[test]
    fn a_pricing_policy_file_is_strict() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pricing.json");
        let policy = crate::testutil::fixture_pricing();
        fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
        assert_eq!(PricingPolicy::from_file(&path).unwrap(), policy);

        let prices = [ModelPrice {
            model_id: ModelId::new(crate::testutil::MODEL).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 0,
        }];
        assert_eq!(
            PricingPolicy::from_model_prices(1_000, 1_000, &prices),
            policy
        );
        assert_eq!(
            policy.price_of(&prices[0].model_id),
            Some(prices[0].clone())
        );

        let bad: Vec<serde_json::Value> = vec![
            serde_json::json!({"fee_bps": 1, "holdback_bps": 1, "models": {}, "extra": 1}),
            serde_json::json!({"fee_bps": 1, "holdback_bps": 1, "models": {
                "m": {"input_micro_usd_per_million": 1, "output_micro_usd_per_million": 1, "x": 1}
            }}),
            serde_json::json!({"fee_bps": 1, "models": {}}),
        ];
        for value in bad {
            fs::write(&path, value.to_string()).unwrap();
            assert!(
                matches!(
                    PricingPolicy::from_file(&path),
                    Err(PricingError::Json { .. })
                ),
                "{value}"
            );
        }
        let invalid: Vec<serde_json::Value> = vec![
            serde_json::json!({"fee_bps": 10_001, "holdback_bps": 1, "models": {
                "m": {"input_micro_usd_per_million": 1, "output_micro_usd_per_million": 1}
            }}),
            serde_json::json!({"fee_bps": 1, "holdback_bps": 10_001, "models": {
                "m": {"input_micro_usd_per_million": 1, "output_micro_usd_per_million": 1}
            }}),
            serde_json::json!({"fee_bps": 1, "holdback_bps": 1, "models": {}}),
            serde_json::json!({"fee_bps": 1, "holdback_bps": 1, "models": {
                "": {"input_micro_usd_per_million": 1, "output_micro_usd_per_million": 1}
            }}),
        ];
        for value in invalid {
            fs::write(&path, value.to_string()).unwrap();
            assert!(
                matches!(
                    PricingPolicy::from_file(&path),
                    Err(PricingError::Invalid(_))
                ),
                "{value}"
            );
        }
        fs::write(&path, vec![b' '; MAX_PRICING_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            PricingPolicy::from_file(&path),
            Err(PricingError::TooLarge { .. })
        ));
        assert!(matches!(
            PricingPolicy::from_file(&dir.path().join("absent.json")),
            Err(PricingError::Io { .. })
        ));
    }

    #[test]
    fn published_claims_are_checked_only_by_the_publication_step() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("receipt_root", format_hex(&[9u8; 32]).into()),
            ("receipt_count", 7.into()),
            ("cumulative_payout_root", format_hex(&[9u8; 32]).into()),
            ("cumulative_leaf_count", 9.into()),
            ("cumulative_total", "1".into()),
        ];
        for (field, value) in cases {
            let mut f = Fixture::new([0xfe; 20]);
            f.add_epoch(&[(0, 10, 1)]);
            f.add_epoch(&[(1, 10, 1)]);
            edit_json(&manifest_path(&f, 0), |v| v[field] = value.clone());
            let rebuilt = recompute(f.root(), 1, &f.params()).unwrap();
            let err = check_publication(f.root(), &rebuilt, &f.params()).unwrap_err();
            assert!(err.is_publication(), "{field}: {err}");
            let matched = match field {
                "receipt_root" => matches!(err, BundleError::ReceiptRootMismatch { epoch: 0, .. }),
                "receipt_count" => {
                    matches!(
                        err,
                        BundleError::ReceiptCountMismatch {
                            epoch: 0,
                            published: 7,
                            computed: 1
                        }
                    )
                }
                "cumulative_payout_root" => {
                    matches!(err, BundleError::PayoutRootMismatch { epoch: 0, .. })
                }
                "cumulative_leaf_count" => {
                    matches!(err, BundleError::PayoutLeafCountMismatch { epoch: 0, .. })
                }
                _ => matches!(
                    err,
                    BundleError::PayoutTotalMismatch {
                        epoch: 0,
                        published: 1,
                        ..
                    }
                ),
            };
            assert!(matched, "{field}: {err:?}");
        }
    }

    #[test]
    fn payout_proofs_must_be_complete_and_exact() {
        type Edit = fn(&mut serde_json::Value);
        let cases: Vec<(Edit, ProofsIssue)> = vec![
            (|v| v["epoch"] = 5.into(), ProofsIssue::Epoch),
            (
                |v| v["root"] = format_hex(&[1u8; 32]).into(),
                ProofsIssue::Root,
            ),
            (|v| v["leaf_count"] = 9.into(), ProofsIssue::LeafCount),
            (|v| v["total"] = "1".into(), ProofsIssue::Total),
            (
                |v| {
                    v["proofs"].as_array_mut().unwrap().pop();
                },
                ProofsIssue::Count(2),
            ),
            (
                |v| v["proofs"][1]["index"] = 0.into(),
                ProofsIssue::Index(1),
            ),
            (
                |v| v["proofs"][0]["cumulative_amount"] = "1".into(),
                ProofsIssue::Leaf(0),
            ),
            (
                |v| v["proofs"][2]["account"] = format_hex(&[0x01u8; 20]).into(),
                ProofsIssue::Leaf(2),
            ),
            (
                |v| v["proofs"][0]["siblings"][0] = format_hex(&[2u8; 32]).into(),
                ProofsIssue::Siblings(0),
            ),
            (
                |v| {
                    v["proofs"][2]["siblings"]
                        .as_array_mut()
                        .unwrap()
                        .push(format_hex(&[2u8; 32]).into());
                },
                ProofsIssue::Siblings(2),
            ),
        ];
        for (edit, issue) in cases {
            let mut f = Fixture::new([0xfe; 20]);
            f.add_epoch(&[(0, 10, 1), (1, 20, 2)]);
            assert!(verify_bundle(f.root(), 0, &f.params()).is_ok());
            edit_json(&proofs_path(&f, 0), edit);
            match verify_bundle(f.root(), 0, &f.params()) {
                Err(BundleError::Proofs {
                    epoch: 0,
                    issue: got,
                }) => assert_eq!(got, issue),
                other => panic!("{issue:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn missing_files_and_epochs_are_reported_as_missing() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        f.add_epoch(&[(1, 10, 1)]);
        assert!(recompute(f.root(), 2, &f.params())
            .unwrap_err()
            .is_missing());
        fs::remove_file(proofs_path(&f, 1)).unwrap();
        assert!(verify_bundle(f.root(), 1, &f.params())
            .unwrap_err()
            .is_missing());
        fs::remove_file(receipts_path(&f, 0)).unwrap();
        assert!(recompute(f.root(), 1, &f.params())
            .unwrap_err()
            .is_missing());
        fs::remove_dir_all(epoch_dir(f.root(), 0)).unwrap();
        assert!(recompute(f.root(), 1, &f.params())
            .unwrap_err()
            .is_missing());
    }

    #[test]
    fn a_fee_address_change_between_epochs_is_refused() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        f.add_epoch(&[(1, 10, 1)]);
        edit_json(&manifest_path(&f, 1), |v| {
            v["fee_address"] = format_hex(&[0xfd_u8; 20]).into()
        });
        assert!(matches!(
            recompute(f.root(), 1, &f.params()),
            Err(BundleError::ManifestField {
                epoch: 1,
                field: "fee_address"
            })
        ));
    }

    #[test]
    fn oversized_manifests_and_proofs_are_refused() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1)]);
        let mut params = f.params();
        params.max_proofs_bytes = 16;
        assert!(matches!(
            verify_bundle(f.root(), 0, &params),
            Err(BundleError::TooLarge { limit: 16, .. })
        ));
        // Exactly the limit is read, and trailing data after the document is refused.
        let proofs_len = fs::metadata(proofs_path(&f, 0)).unwrap().len();
        params.max_proofs_bytes = proofs_len;
        assert!(verify_bundle(f.root(), 0, &params).is_ok());
        let mut trailing = fs::read(proofs_path(&f, 0)).unwrap();
        trailing.extend_from_slice(b" {}");
        fs::write(proofs_path(&f, 0), &trailing).unwrap();
        params.max_proofs_bytes = trailing.len() as u64;
        assert!(matches!(
            verify_bundle(f.root(), 0, &params),
            Err(BundleError::Json { line: None, .. })
        ));
        let mut big = fs::read(manifest_path(&f, 0)).unwrap();
        big.extend(std::iter::repeat_n(b' ', MAX_MANIFEST_BYTES as usize));
        fs::write(manifest_path(&f, 0), big).unwrap();
        assert!(matches!(
            recompute(f.root(), 0, &f.params()),
            Err(BundleError::TooLarge { .. })
        ));
    }

    #[test]
    fn a_found_receipt_carries_a_proof_of_inclusion() {
        let mut f = Fixture::new([0xfe; 20]);
        f.add_epoch(&[(0, 10, 1), (1, 20, 2), (2, 30, 3), (0, 5, 0), (1, 7, 1)]);
        let rebuilt = recompute(f.root(), 0, &f.params()).unwrap();
        for i in 0..5 {
            let job = f.job_hash(0, i);
            let found = find_receipt(f.root(), 0, job, &f.params()).unwrap();
            assert_eq!(found.line.receipt.job_hash, job);
            assert_eq!(found.receipt_root, rebuilt.target().receipt_root);
            assert_eq!(found.receipt_count, 5);
            let proof = MerkleProof {
                index: found.index,
                siblings: found.siblings.clone(),
            };
            assert!(verify_leaf_hash(
                &found.receipt_root,
                5,
                &leaf_hash(&found.line.receipt.struct_hash()),
                &proof
            ));
        }
        assert!(matches!(
            find_receipt(f.root(), 0, [0x99; 32], &f.params()),
            Err(BundleError::ReceiptNotFound { .. })
        ));
    }
}
