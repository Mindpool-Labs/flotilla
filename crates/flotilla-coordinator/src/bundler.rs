//! The epoch bundle: the public files that let anyone recompute what an epoch commits to.
//!
//! ```text
//! <bundles_root>/<epoch>/receipts.jsonl      one dual-signed receipt per line, ascending by struct hash
//! <bundles_root>/<epoch>/payout_proofs.json  one inclusion proof per account of the cumulative payout tree
//! <bundles_root>/<epoch>/manifest.json       the receipt root, the cumulative payout root and their counts
//! ```
//!
//! | value | how a reader recomputes it |
//! |---|---|
//! | `receipt_root` | the Merkle root over `receipt.struct_hash()` of each line of this epoch, in file order |
//! | `cumulative_payout_root` | the payout tree over the sums of every line of epochs `0..=epoch` |
//!
//! In the cumulative payout tree, a provider earns `available_micro_usd + holdback_micro_usd` of
//! each of its receipts. When the fee address is not the zero address, it earns the
//! `fee_micro_usd` of every receipt, in the same leaf as its own provider earnings if it has
//! any. An account with no earnings has no leaf. Amounts wider than 64 bits are written as
//! decimal text.
//!
//! Each file is written to a temporary file in the epoch directory, synced, and renamed into
//! place, so a reader never sees a partial file. The manifest is renamed last: a directory with
//! a manifest holds a complete bundle.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flotilla_protocol::crypto::VerifyError;
use flotilla_protocol::ledger::MerkleTree;
use flotilla_protocol::types::serde_hex;
use flotilla_protocol::{
    format_hex, verify_dual_signed_receipt, Address, Bytes32, Eip712Domain, Receipt,
};
use serde::{Deserialize, Serialize};

use crate::ledger_store::{LedgerStore, LedgerStoreError, StoredReceipt};

/// The `schema_version` of every manifest this module writes.
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
/// The file of receipts in an epoch directory.
pub const RECEIPTS_FILE: &str = "receipts.jsonl";
/// The manifest file in an epoch directory.
pub const MANIFEST_FILE: &str = "manifest.json";
/// The file of cumulative payout proofs in an epoch directory.
pub const PAYOUT_PROOFS_FILE: &str = "payout_proofs.json";

/// One line of `receipts.jsonl`: a dual-signed receipt, its EIP-712 domain and its split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBundleLine {
    /// The receipt.
    pub receipt: Receipt,
    /// The provider's 65-byte signature.
    #[serde(with = "serde_hex::vec")]
    pub provider_signature: Vec<u8>,
    /// The coordinator's 65-byte countersignature.
    #[serde(with = "serde_hex::vec")]
    pub coordinator_signature: Vec<u8>,
    /// The EIP-712 chain identifier both signatures are over.
    pub chain_id: u64,
    /// The EIP-712 verifying contract both signatures are over.
    #[serde(with = "serde_hex::fixed")]
    pub verifying_contract: Address,
    /// The consumer's full charge, in micro-USD.
    pub amount_micro_usd: u64,
    /// The coordinator fee, in micro-USD.
    pub fee_micro_usd: u64,
    /// The provider credit available now, in micro-USD.
    pub available_micro_usd: u64,
    /// The provider credit held back, in micro-USD.
    pub holdback_micro_usd: u64,
}

impl From<&StoredReceipt> for ReceiptBundleLine {
    fn from(stored: &StoredReceipt) -> Self {
        Self {
            receipt: stored.receipt.clone(),
            provider_signature: stored.provider_signature.clone(),
            coordinator_signature: stored.coordinator_signature.clone(),
            chain_id: stored.domain.chain_id,
            verifying_contract: stored.domain.verifying_contract,
            amount_micro_usd: stored.split.amount,
            fee_micro_usd: stored.split.fee,
            available_micro_usd: stored.split.available,
            holdback_micro_usd: stored.split.holdback,
        }
    }
}

/// `manifest.json`: what one epoch commits to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochManifest {
    /// The format of the bundle. [`BUNDLE_SCHEMA_VERSION`] for this module.
    pub schema_version: u32,
    /// The epoch.
    pub epoch: u64,
    /// The EIP-712 chain identifier of every receipt.
    pub chain_id: u64,
    /// The EIP-712 verifying contract of every receipt.
    #[serde(with = "serde_hex::fixed")]
    pub verifying_contract: Address,
    /// The coordinator that countersigned every receipt.
    #[serde(with = "serde_hex::fixed")]
    pub coordinator: Address,
    /// The account that earns the coordinator fee. The zero address earns nothing.
    #[serde(with = "serde_hex::fixed")]
    pub fee_address: Address,
    /// The Merkle root over the struct hashes of the epoch's receipts, in ascending order.
    #[serde(with = "serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of receipts in the epoch.
    pub receipt_count: u64,
    /// The root of the cumulative payout tree over epochs `0..=epoch`.
    #[serde(with = "serde_hex::fixed")]
    pub cumulative_payout_root: Bytes32,
    /// The number of accounts in the cumulative payout tree.
    pub cumulative_leaf_count: u64,
    /// The sum of every account's cumulative earnings, in micro-USD, as decimal text.
    #[serde(with = "decimal_u128")]
    pub cumulative_total: u128,
}

/// `payout_proofs.json`: the cumulative payout tree of one epoch, with a proof for each account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayoutProofsFile {
    /// The epoch.
    pub epoch: u64,
    /// The root of the cumulative payout tree.
    #[serde(with = "serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of accounts in the tree.
    pub leaf_count: u64,
    /// The sum of every account's cumulative earnings, in micro-USD, as decimal text.
    #[serde(with = "decimal_u128")]
    pub total: u128,
    /// One proof per account, in ascending order of account.
    pub proofs: Vec<PayoutProofEntry>,
}

/// The inclusion proof of one account in the cumulative payout tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayoutProofEntry {
    /// The leaf's position, from 0.
    pub index: u64,
    /// The account.
    #[serde(with = "serde_hex::fixed")]
    pub account: Address,
    /// The account's cumulative earnings through the epoch, in micro-USD, as decimal text.
    #[serde(with = "decimal_u128")]
    pub cumulative_amount: u128,
    /// The sibling hashes from the leaf upward.
    #[serde(with = "hex_words")]
    pub siblings: Vec<Bytes32>,
}

/// An epoch bundle that could not be written.
#[derive(Debug, thiserror::Error)]
pub enum BundleExportError {
    /// The ledger could not be read.
    #[error("the ledger cannot be read: {0}")]
    Ledger(#[from] LedgerStoreError),
    /// A file or directory operation failed.
    #[error("cannot write {}: {source}", path.display())]
    Io {
        /// The path the operation was on.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// A value could not be written as JSON.
    #[error("cannot encode the bundle: {0}")]
    Encode(#[from] serde_json::Error),
    /// A receipt was recorded under another EIP-712 domain than the bundle is for.
    #[error("the receipt for job hash {job_hash} was recorded under another EIP-712 domain")]
    DomainMismatch {
        /// The job hash of the receipt.
        job_hash: String,
    },
    /// A receipt names another coordinator than the bundle is for.
    #[error("the receipt for job hash {job_hash} names another coordinator")]
    CoordinatorMismatch {
        /// The job hash of the receipt.
        job_hash: String,
    },
    /// A recorded receipt does not carry two good signatures.
    #[error("the receipt for job hash {job_hash} does not verify: {source}")]
    Verify {
        /// The job hash of the receipt.
        job_hash: String,
        /// The error.
        source: VerifyError,
    },
    /// The fee address differs from an earlier exported epoch in the same bundle root.
    #[error("the fee address {requested} differs from epoch {previous_epoch} ({previous})")]
    FeeAddressChanged {
        /// The earlier epoch whose manifest pinned the fee address.
        previous_epoch: u64,
        /// The fee address recorded in the earlier epoch.
        previous: String,
        /// The fee address passed to this export.
        requested: String,
    },
}

/// Writes the bundle of `epoch` under `<bundles_root>/<epoch>/` and returns its manifest.
///
/// The receipts of the epoch and the cumulative payout tree come from one state of the ledger.
/// Every receipt of the epoch must be recorded under `domain`, name `coordinator` and carry two
/// good signatures; otherwise nothing is written.
///
/// An epoch with no receipt gets an empty `receipts.jsonl` and the root of an empty tree, and
/// still carries the cumulative payout tree of the epochs before it. Writing an epoch again
/// replaces its files. Export an epoch only once no job of that epoch is still in flight: a
/// receipt recorded later changes both roots.
pub fn export_epoch_bundle(
    ledger: &LedgerStore,
    domain: &Eip712Domain,
    coordinator: Address,
    fee_address: Address,
    epoch: u64,
    bundles_root: &Path,
) -> Result<EpochManifest, BundleExportError> {
    let view = ledger.epoch_view(epoch, fee_address)?;
    for (_, stored) in &view.receipts {
        let job_hash = || format_hex(&stored.receipt.job_hash);
        if stored.domain != *domain {
            return Err(BundleExportError::DomainMismatch {
                job_hash: job_hash(),
            });
        }
        if stored.receipt.coordinator != coordinator {
            return Err(BundleExportError::CoordinatorMismatch {
                job_hash: job_hash(),
            });
        }
        verify_dual_signed_receipt(
            domain,
            &stored.receipt,
            &stored.provider_signature,
            &stored.coordinator_signature,
        )
        .map_err(|source| BundleExportError::Verify {
            job_hash: job_hash(),
            source,
        })?;
    }

    let hashes: Vec<Bytes32> = view.receipts.iter().map(|(hash, _)| *hash).collect();
    let receipt_tree = MerkleTree::from_leaves(&hashes);
    let payouts = &view.payouts;
    let manifest = EpochManifest {
        schema_version: BUNDLE_SCHEMA_VERSION,
        epoch,
        chain_id: domain.chain_id,
        verifying_contract: domain.verifying_contract,
        coordinator,
        fee_address,
        receipt_root: receipt_tree.root(),
        receipt_count: receipt_tree.leaf_count(),
        cumulative_payout_root: payouts.root(),
        cumulative_leaf_count: payouts.leaf_count(),
        cumulative_total: payouts.total(),
    };
    let proofs = PayoutProofsFile {
        epoch,
        root: payouts.root(),
        leaf_count: payouts.leaf_count(),
        total: payouts.total(),
        proofs: (0..payouts.leaf_count())
            .filter_map(|index| payouts.proof_at(index))
            .map(|proof| PayoutProofEntry {
                index: proof.index,
                account: proof.leaf.account,
                cumulative_amount: proof.leaf.cumulative_amount,
                siblings: proof.siblings,
            })
            .collect(),
    };

    if let Some(prev_epoch) = epoch.checked_sub(1) {
        let prev_manifest_path = bundles_root
            .join(prev_epoch.to_string())
            .join(MANIFEST_FILE);
        match fs::read(&prev_manifest_path) {
            Ok(bytes) => {
                let prev: EpochManifest = serde_json::from_slice(&bytes)?;
                if prev.fee_address != fee_address {
                    return Err(BundleExportError::FeeAddressChanged {
                        previous_epoch: prev_epoch,
                        previous: format_hex(&prev.fee_address),
                        requested: format_hex(&fee_address),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(&prev_manifest_path)(e)),
        }
    }

    let dir = bundles_root.join(epoch.to_string());
    fs::create_dir_all(&dir).map_err(io_error(&dir))?;
    // Remove any existing manifest before rewriting receipts/proofs so a failed re-export
    // never leaves a stale manifest beside newly written bundle files.
    let manifest_path = dir.join(MANIFEST_FILE);
    match fs::remove_file(&manifest_path) {
        Ok(()) => {
            File::open(&dir)
                .and_then(|d| d.sync_all())
                .map_err(io_error(&dir))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(&manifest_path)(e)),
    }
    write_atomic(&dir, RECEIPTS_FILE, |out| {
        for (_, stored) in &view.receipts {
            serde_json::to_writer(&mut *out, &ReceiptBundleLine::from(stored))?;
            out.write_all(b"\n")?;
        }
        Ok(())
    })?;
    write_atomic(&dir, PAYOUT_PROOFS_FILE, |out| write_pretty(out, &proofs))?;
    write_atomic(&dir, MANIFEST_FILE, |out| write_pretty(out, &manifest))?;
    Ok(manifest)
}

/// A failure while a file's content is produced.
#[derive(Debug, thiserror::Error)]
enum ContentError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Encode(#[from] serde_json::Error),
}

fn write_pretty<T: Serialize>(out: &mut BufWriter<File>, value: &T) -> Result<(), ContentError> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> BundleExportError + '_ {
    move |source| BundleExportError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Makes each temporary file name of this process distinct.
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Writes `<dir>/<name>` through a new temporary file in `dir`: write, sync, rename, then sync
/// the directory. On any failure the temporary file is removed and `<dir>/<name>` is unchanged.
fn write_atomic(
    dir: &Path,
    name: &str,
    content: impl FnOnce(&mut BufWriter<File>) -> Result<(), ContentError>,
) -> Result<(), BundleExportError> {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".{name}.{}.{sequence}.tmp", std::process::id()));
    let target = dir.join(name);
    let written = (|| {
        // `create_new` refuses a path that already exists, so a link left at the temporary
        // name is never followed.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(io_error(&temp))?;
        let mut out = BufWriter::new(file);
        content(&mut out).map_err(|e| match e {
            ContentError::Io(source) => io_error(&temp)(source),
            ContentError::Encode(e) if e.is_io() => io_error(&temp)(e.into()),
            ContentError::Encode(e) => BundleExportError::Encode(e),
        })?;
        let file = out
            .into_inner()
            .map_err(|e| io_error(&temp)(e.into_error()))?;
        file.sync_all().map_err(io_error(&temp))?;
        drop(file);
        fs::rename(&temp, &target).map_err(io_error(&target))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
        return written;
    }
    // The rename is durable once the directory entry is on disk.
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_error(dir))
}

/// Serde adapter that writes a `u128` as decimal text.
///
/// The text must be decimal digits only, with no sign and no leading zero.
mod decimal_u128 {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        let canonical = !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text.len() == 1 || !text.starts_with('0'));
        if !canonical {
            return Err(serde::de::Error::custom(
                "expected decimal digits with no sign and no leading zero",
            ));
        }
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Serde adapter that writes a list of 32-byte words as `0x`-prefixed hex text.
mod hex_words {
    use flotilla_protocol::{format_hex, parse_hex_fixed, Bytes32};
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        words: &[Bytes32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(words.iter().map(format_hex))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Bytes32>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| parse_hex_fixed(text).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use flotilla_protocol::ledger::{
        empty_payout_root, empty_root, verify_payout_proof, verify_proof, ModelPrice, PayoutLeaf,
        PayoutProof, PayoutTree,
    };
    use flotilla_protocol::{ModelId, PrivacyClass, SigningKey};
    use serde_json::Value;

    use super::*;
    use crate::ledger_store::{CompletedJob, KeyHash};

    const FEE_ADDRESS: Address = [0xfe; 20];
    const NO_FEE_ADDRESS: Address = [0u8; 20];
    /// 1000 prompt tokens and 500 generated tokens cost 2000 micro-USD: fee 200, credit 1800,
    /// of which 360 is held back.
    const JOB: (u64, u64) = (1000, 500);

    struct Fixture {
        ledger: LedgerStore,
        domain: Eip712Domain,
        coordinator: SigningKey,
        price: ModelPrice,
        key_hash: KeyHash,
        dir: tempfile::TempDir,
    }

    fn key(n: u8) -> SigningKey {
        let mut b = [0u8; 32];
        b[31] = n;
        SigningKey::from_bytes(&b).unwrap()
    }

    fn fixture() -> Fixture {
        let ledger = LedgerStore::open_in_memory().unwrap();
        let key_hash = ledger
            .seed_api_key("sk-test", "consumer-1", PrivacyClass::P0, 1_000_000_000)
            .unwrap()
            .key_hash;
        Fixture {
            ledger,
            domain: Eip712Domain {
                chain_id: 137,
                verifying_contract: [0x11; 20],
            },
            coordinator: key(9),
            price: ModelPrice {
                model_id: ModelId::new("m-1").unwrap(),
                input_micro_usd_per_million: 1_000_000,
                output_micro_usd_per_million: 2_000_000,
            },
            key_hash,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    impl Fixture {
        /// Records a job that `provider` ran, signed under `domain` and countersigned by
        /// `coordinator`, with a 10% fee and a 20% holdback.
        fn record_as(
            &self,
            domain: &Eip712Domain,
            coordinator: &SigningKey,
            provider: &SigningKey,
            job: u8,
            epoch: u64,
            tokens: (u64, u64),
        ) {
            let receipt = Receipt {
                epoch,
                job_hash: [job; 32],
                model_id: self.price.model_id.clone(),
                privacy_class: PrivacyClass::P0,
                input_tokens: tokens.0,
                output_tokens: tokens.1,
                provider: provider.address(),
                consumer_id: "consumer-1".into(),
                coordinator: coordinator.address(),
                started_at: 100,
                completed_at: 110,
            };
            let reserved = tokens.0 + 2 * tokens.1;
            self.ledger
                .reserve_credit(&self.key_hash, reserved)
                .unwrap();
            let p = provider.sign_receipt(domain, &receipt).unwrap().to_bytes();
            let c = coordinator
                .sign_countersignature(domain, &receipt)
                .unwrap()
                .to_bytes();
            self.ledger
                .record_completed_job(&CompletedJob {
                    domain,
                    receipt: &receipt,
                    provider_signature: &p,
                    coordinator_signature: &c,
                    key_hash: &self.key_hash,
                    price: &self.price,
                    reserved_micro_usd: reserved,
                    fee_bps: 1000,
                    holdback_bps: 2000,
                    now: 120,
                })
                .unwrap();
        }

        fn record(&self, provider: &SigningKey, job: u8, epoch: u64) {
            self.record_as(&self.domain, &self.coordinator, provider, job, epoch, JOB);
        }

        fn export(&self, epoch: u64, fee_address: Address) -> EpochManifest {
            self.try_export(epoch, fee_address).unwrap()
        }

        fn try_export(
            &self,
            epoch: u64,
            fee_address: Address,
        ) -> Result<EpochManifest, BundleExportError> {
            export_epoch_bundle(
                &self.ledger,
                &self.domain,
                self.coordinator.address(),
                fee_address,
                epoch,
                self.dir.path(),
            )
        }

        fn path(&self, epoch: u64, name: &str) -> PathBuf {
            self.dir.path().join(epoch.to_string()).join(name)
        }

        fn text(&self, epoch: u64, name: &str) -> String {
            fs::read_to_string(self.path(epoch, name)).unwrap()
        }

        fn lines(&self, epoch: u64) -> Vec<ReceiptBundleLine> {
            let text = self.text(epoch, RECEIPTS_FILE);
            assert!(text.is_empty() || text.ends_with('\n'));
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn manifest(&self, epoch: u64) -> EpochManifest {
            serde_json::from_str(&self.text(epoch, MANIFEST_FILE)).unwrap()
        }

        fn proofs(&self, epoch: u64) -> PayoutProofsFile {
            serde_json::from_str(&self.text(epoch, PAYOUT_PROOFS_FILE)).unwrap()
        }

        fn file_names(&self, epoch: u64) -> BTreeSet<String> {
            fs::read_dir(self.dir.path().join(epoch.to_string()))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect()
        }

        /// What a reader with only the bundle files computes for `epoch`: the receipt root of
        /// the epoch's file, and the payout tree over the files of epochs `0..=epoch`.
        fn replay(&self, epoch: u64, fee_address: Address) -> (Bytes32, u64, PayoutTree) {
            let mut sums: BTreeMap<Address, u128> = BTreeMap::new();
            for e in 0..=epoch {
                for line in self.lines(e) {
                    assert_eq!(line.receipt.epoch, e);
                    *sums.entry(line.receipt.provider).or_default() +=
                        u128::from(line.available_micro_usd) + u128::from(line.holdback_micro_usd);
                    if fee_address != NO_FEE_ADDRESS {
                        *sums.entry(fee_address).or_default() += u128::from(line.fee_micro_usd);
                    }
                }
            }
            let tree = PayoutTree::build(sums.into_iter().filter(|(_, amount)| *amount != 0).map(
                |(account, cumulative_amount)| PayoutLeaf {
                    account,
                    cumulative_amount,
                },
            ))
            .unwrap();
            let hashes: Vec<Bytes32> = self
                .lines(epoch)
                .iter()
                .map(|line| line.receipt.struct_hash())
                .collect();
            let root = MerkleTree::from_leaves(&hashes).root();
            (root, hashes.len() as u64, tree)
        }

        fn assert_bundle_is_consistent(&self, epoch: u64, fee_address: Address) {
            let manifest = self.manifest(epoch);
            let (receipt_root, receipt_count, tree) = self.replay(epoch, fee_address);
            assert_eq!(manifest.receipt_root, receipt_root, "epoch {epoch}");
            assert_eq!(manifest.receipt_count, receipt_count);
            assert_eq!(
                manifest.cumulative_payout_root,
                tree.root(),
                "epoch {epoch}"
            );
            assert_eq!(manifest.cumulative_leaf_count, tree.leaf_count());
            assert_eq!(manifest.cumulative_total, tree.total());

            let proofs = self.proofs(epoch);
            assert_eq!(proofs.epoch, epoch);
            assert_eq!(proofs.root, manifest.cumulative_payout_root);
            assert_eq!(proofs.leaf_count, manifest.cumulative_leaf_count);
            assert_eq!(proofs.total, manifest.cumulative_total);
            assert_eq!(proofs.proofs.len() as u64, proofs.leaf_count);
            for (position, entry) in proofs.proofs.iter().enumerate() {
                assert_eq!(entry.index, position as u64);
                let leaf = tree.leaves()[position];
                assert_eq!(
                    (entry.account, entry.cumulative_amount),
                    (leaf.account, leaf.cumulative_amount)
                );
                assert!(verify_payout_proof(
                    &proofs.root,
                    proofs.leaf_count,
                    &PayoutProof {
                        index: entry.index,
                        leaf,
                        siblings: entry.siblings.clone(),
                    }
                ));
            }
        }
    }

    #[test]
    fn writes_receipts_sorted_by_struct_hash_with_their_signatures_and_split() {
        let f = fixture();
        let (a, b) = (key(1), key(2));
        for job in 1..=6 {
            f.record(if job % 2 == 0 { &a } else { &b }, job, 3);
        }
        f.record(&a, 7, 4);
        let manifest = f.export(3, NO_FEE_ADDRESS);

        let lines = f.lines(3);
        assert_eq!(lines.len(), 6);
        let hashes: Vec<Bytes32> = lines.iter().map(|l| l.receipt.struct_hash()).collect();
        assert!(hashes.windows(2).all(|pair| pair[0] < pair[1]));
        let tree = MerkleTree::from_leaves(&hashes);
        assert_eq!(manifest.receipt_root, tree.root());
        for (index, (line, hash)) in lines.iter().zip(&hashes).enumerate() {
            assert_eq!(line.receipt.epoch, 3);
            assert_eq!((line.chain_id, line.verifying_contract), (137, [0x11; 20]));
            assert_eq!(
                (
                    line.amount_micro_usd,
                    line.fee_micro_usd,
                    line.available_micro_usd,
                    line.holdback_micro_usd
                ),
                (2000, 200, 1440, 360)
            );
            verify_dual_signed_receipt(
                &f.domain,
                &line.receipt,
                &line.provider_signature,
                &line.coordinator_signature,
            )
            .unwrap();
            let proof = tree.proof(index as u64).unwrap();
            assert!(verify_proof(
                &manifest.receipt_root,
                manifest.receipt_count,
                hash,
                &proof
            ));
        }
        assert_eq!(
            lines.iter().map(|l| l.receipt.clone()).collect::<Vec<_>>(),
            f.ledger
                .list_receipts_for_epoch(3)
                .unwrap()
                .into_iter()
                .map(|s| s.receipt)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_files_have_exactly_the_documented_fields() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        let returned = f.export(0, FEE_ADDRESS);

        let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
        let sorted = |names: &[&str]| -> Vec<String> {
            let mut names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            names.sort();
            names
        };

        let text = f.text(0, RECEIPTS_FILE);
        assert_eq!(text.matches('\n').count(), 1);
        // A line is compact JSON in the documented field order.
        assert!(text.starts_with("{\"receipt\":{\"epoch\":0,"));
        let line: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(
            keys(&line),
            sorted(&[
                "receipt",
                "provider_signature",
                "coordinator_signature",
                "chain_id",
                "verifying_contract",
                "amount_micro_usd",
                "fee_micro_usd",
                "available_micro_usd",
                "holdback_micro_usd",
            ])
        );
        assert_eq!(line["chain_id"], 137);
        assert_eq!(line["verifying_contract"], format_hex(&[0x11u8; 20]));
        assert_eq!(line["amount_micro_usd"], 2000);
        assert_eq!(line["provider_signature"].as_str().unwrap().len(), 2 + 130);
        assert_eq!(
            line["coordinator_signature"].as_str().unwrap().len(),
            2 + 130
        );

        let manifest: Value = serde_json::from_str(&f.text(0, MANIFEST_FILE)).unwrap();
        assert_eq!(
            keys(&manifest),
            sorted(&[
                "schema_version",
                "epoch",
                "chain_id",
                "verifying_contract",
                "coordinator",
                "fee_address",
                "receipt_root",
                "receipt_count",
                "cumulative_payout_root",
                "cumulative_leaf_count",
                "cumulative_total",
            ])
        );
        assert_eq!(manifest["schema_version"], 1);
        assert_eq!(manifest["epoch"], 0);
        assert_eq!(manifest["chain_id"], 137);
        assert_eq!(
            manifest["coordinator"],
            format_hex(&f.coordinator.address())
        );
        assert_eq!(manifest["fee_address"], format_hex(&FEE_ADDRESS));
        assert_eq!(manifest["receipt_count"], 1);
        assert_eq!(manifest["cumulative_leaf_count"], 2);
        assert_eq!(manifest["cumulative_total"], "2000");
        assert_eq!(manifest["receipt_root"], format_hex(&returned.receipt_root));
        assert_eq!(f.manifest(0), returned);

        let proofs: Value = serde_json::from_str(&f.text(0, PAYOUT_PROOFS_FILE)).unwrap();
        assert_eq!(
            keys(&proofs),
            sorted(&["epoch", "root", "leaf_count", "total", "proofs"])
        );
        assert_eq!(proofs["total"], "2000");
        assert_eq!(proofs["leaf_count"], 2);
        assert_eq!(proofs["root"], manifest["cumulative_payout_root"]);
        let entry = &proofs["proofs"][0];
        assert_eq!(
            keys(entry),
            sorted(&["index", "account", "cumulative_amount", "siblings"])
        );
        assert_eq!(entry["index"], 0);
        assert!(entry["cumulative_amount"].is_string());
        assert_eq!(entry["siblings"].as_array().unwrap().len(), 1);
        assert_eq!(entry["siblings"][0].as_str().unwrap().len(), 2 + 64);
    }

    #[test]
    fn the_manifest_equals_the_ledger_summary() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        f.record(&key(2), 2, 1);
        for epoch in 0..=2 {
            let manifest = f.export(epoch, FEE_ADDRESS);
            let summary = f.ledger.epoch_summary(epoch, FEE_ADDRESS).unwrap();
            assert_eq!(manifest.schema_version, BUNDLE_SCHEMA_VERSION);
            assert_eq!(manifest.epoch, epoch);
            assert_eq!(manifest.coordinator, f.coordinator.address());
            assert_eq!(manifest.fee_address, FEE_ADDRESS);
            assert_eq!(manifest.receipt_root, summary.receipt_root);
            assert_eq!(manifest.receipt_count, summary.receipt_count);
            assert_eq!(
                manifest.cumulative_payout_root,
                summary.cumulative_payout_root
            );
            assert_eq!(
                manifest.cumulative_leaf_count,
                summary.cumulative_leaf_count
            );
            assert_eq!(manifest.cumulative_total, summary.cumulative_total);
        }
    }

    #[test]
    fn cumulative_payouts_grow_across_epochs_and_replay_from_the_files() {
        let f = fixture();
        let (a, b, c) = (key(1), key(2), key(3));
        f.record(&a, 1, 0);
        f.record(&a, 2, 1);
        f.record(&b, 3, 1);
        f.record(&b, 4, 2);
        f.record(&c, 5, 2);
        f.record(&a, 6, 2);

        let totals: Vec<u128> = (0..=2)
            .map(|epoch| f.export(epoch, NO_FEE_ADDRESS).cumulative_total)
            .collect();
        assert_eq!(totals, [1800, 5400, 10_800]);
        let counts: Vec<u64> = (0..=2)
            .map(|e| f.manifest(e).cumulative_leaf_count)
            .collect();
        assert_eq!(counts, [1, 2, 3]);
        for epoch in 0..=2 {
            f.assert_bundle_is_consistent(epoch, NO_FEE_ADDRESS);
        }

        // An account's cumulative amount never falls from one epoch to the next.
        let amount = |epoch: u64, account: Address| {
            f.proofs(epoch)
                .proofs
                .iter()
                .find(|p| p.account == account)
                .map_or(0, |p| p.cumulative_amount)
        };
        for account in [a.address(), b.address(), c.address()] {
            assert!(amount(0, account) <= amount(1, account));
            assert!(amount(1, account) <= amount(2, account));
        }
        assert_eq!(amount(2, a.address()), 5400);
        assert_eq!(amount(2, b.address()), 3600);
        assert_eq!(amount(2, c.address()), 1800);
    }

    #[test]
    fn an_empty_epoch_is_anchored_and_carries_the_earlier_payouts() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        f.record(&key(2), 2, 2);
        let first = f.export(0, FEE_ADDRESS);
        let empty = f.export(1, FEE_ADDRESS);
        let last = f.export(2, FEE_ADDRESS);

        assert_eq!(f.text(1, RECEIPTS_FILE), "");
        assert_eq!(empty.receipt_count, 0);
        assert_eq!(empty.receipt_root, empty_root());
        assert_eq!(empty.cumulative_payout_root, first.cumulative_payout_root);
        assert_eq!(empty.cumulative_leaf_count, first.cumulative_leaf_count);
        assert_eq!(empty.cumulative_total, first.cumulative_total);
        assert_eq!(f.proofs(1).proofs, f.proofs(0).proofs);
        assert!(last.cumulative_total > empty.cumulative_total);
        for epoch in 0..=2 {
            f.assert_bundle_is_consistent(epoch, FEE_ADDRESS);
        }
    }

    #[test]
    fn an_epoch_with_nothing_earned_yet_has_the_empty_payout_root() {
        let f = fixture();
        // A job with no tokens costs nothing, so nobody earns anything.
        f.record_as(&f.domain, &f.coordinator, &key(1), 1, 1, (0, 0));
        for (epoch, receipt_count) in [(0, 0), (1, 1)] {
            let manifest = f.export(epoch, FEE_ADDRESS);
            assert_eq!(manifest.receipt_count, receipt_count);
            assert_eq!(manifest.cumulative_payout_root, empty_payout_root());
            assert_eq!(manifest.cumulative_leaf_count, 0);
            assert_eq!(manifest.cumulative_total, 0);
            let proofs = f.proofs(epoch);
            assert!(proofs.proofs.is_empty());
            assert_eq!(proofs.root, empty_payout_root());
            assert!(f
                .text(epoch, MANIFEST_FILE)
                .contains("\"cumulative_total\": \"0\""));
            f.assert_bundle_is_consistent(epoch, FEE_ADDRESS);
        }
        assert_eq!(f.manifest(0).receipt_root, empty_root());
        assert_ne!(f.manifest(1).receipt_root, empty_root());
    }

    #[test]
    fn the_fee_address_earns_fees_in_its_own_leaf_or_merged_with_its_provider_leaf() {
        let f = fixture();
        let (a, b) = (key(1), key(2));
        f.record(&a, 1, 0);
        f.record(&b, 2, 0);
        f.record(&b, 3, 0);
        let amounts = |fee_address: Address| -> Vec<(Address, u128)> {
            f.export(0, fee_address);
            f.assert_bundle_is_consistent(0, fee_address);
            f.proofs(0)
                .proofs
                .iter()
                .map(|p| (p.account, p.cumulative_amount))
                .collect()
        };
        let sorted = |mut leaves: Vec<(Address, u128)>| {
            leaves.sort();
            leaves
        };

        assert_eq!(
            amounts(NO_FEE_ADDRESS),
            sorted(vec![(a.address(), 1800), (b.address(), 3600)])
        );
        assert_eq!(f.manifest(0).cumulative_total, 5400);

        assert_eq!(
            amounts(FEE_ADDRESS),
            sorted(vec![
                (a.address(), 1800),
                (b.address(), 3600),
                (FEE_ADDRESS, 600)
            ])
        );
        assert_eq!(f.manifest(0).cumulative_total, 6000);

        // The fee address is provider `a`: one leaf holds its credit and every fee.
        assert_eq!(
            amounts(a.address()),
            sorted(vec![(a.address(), 2400), (b.address(), 3600)])
        );
        assert_eq!(f.manifest(0).cumulative_total, 6000);
        assert_eq!(f.manifest(0).fee_address, a.address());
    }

    #[test]
    fn an_export_leaves_only_the_three_files_and_replaces_them_whole() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        let names: BTreeSet<String> = [RECEIPTS_FILE, MANIFEST_FILE, PAYOUT_PROOFS_FILE]
            .iter()
            .map(|n| (*n).to_owned())
            .collect();

        // Stale files, longer than what the export writes, do not show through.
        fs::create_dir_all(f.dir.path().join("0")).unwrap();
        for name in &names {
            fs::write(f.path(0, name), "x".repeat(1 << 16)).unwrap();
        }
        let first = f.export(0, NO_FEE_ADDRESS);
        assert_eq!(f.file_names(0), names);
        let before: Vec<String> = names.iter().map(|n| f.text(0, n)).collect();
        assert_eq!(f.lines(0).len(), 1);

        // The same ledger state exports the same bytes.
        assert_eq!(f.export(0, NO_FEE_ADDRESS), first);
        let again: Vec<String> = names.iter().map(|n| f.text(0, n)).collect();
        assert_eq!(again, before);
        assert_eq!(f.file_names(0), names);

        // A new receipt in the epoch replaces every file.
        f.record(&key(2), 2, 0);
        let second = f.export(0, NO_FEE_ADDRESS);
        assert_eq!(second.receipt_count, 2);
        assert_ne!(second.receipt_root, first.receipt_root);
        assert_eq!(f.lines(0).len(), 2);
        assert_eq!(f.file_names(0), names);
        f.assert_bundle_is_consistent(0, NO_FEE_ADDRESS);
    }

    #[test]
    fn a_failed_file_write_leaves_the_target_and_the_directory_clean() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("kept.json"), "old").unwrap();
        let err = write_atomic(dir.path(), "kept.json", |out| {
            out.write_all(b"partial")?;
            Err(std::io::Error::other("the disk is full").into())
        })
        .unwrap_err();
        assert!(matches!(err, BundleExportError::Io { .. }));
        assert_eq!(
            fs::read_to_string(dir.path().join("kept.json")).unwrap(),
            "old"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        write_atomic(dir.path(), "kept.json", |out| Ok(out.write_all(b"new")?)).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("kept.json")).unwrap(),
            "new"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_bundles_root_that_is_a_file_is_an_io_error() {
        let f = fixture();
        let root = f.dir.path().join("not-a-directory");
        fs::write(&root, "").unwrap();
        let err = export_epoch_bundle(
            &f.ledger,
            &f.domain,
            f.coordinator.address(),
            NO_FEE_ADDRESS,
            0,
            &root,
        )
        .unwrap_err();
        assert!(matches!(err, BundleExportError::Io { .. }), "{err}");
    }

    #[test]
    fn refuses_a_receipt_of_another_domain_or_coordinator_and_writes_nothing() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        f.export(0, NO_FEE_ADDRESS);
        let before = f.text(0, MANIFEST_FILE);

        let other_domain = Eip712Domain {
            chain_id: 1,
            ..f.domain
        };
        f.record_as(&other_domain, &f.coordinator, &key(1), 2, 0, JOB);
        f.record_as(&other_domain, &f.coordinator, &key(1), 3, 1, JOB);
        for epoch in [0, 1] {
            assert!(matches!(
                f.try_export(epoch, NO_FEE_ADDRESS),
                Err(BundleExportError::DomainMismatch { .. })
            ));
        }
        assert_eq!(f.text(0, MANIFEST_FILE), before);
        assert!(!f.dir.path().join("1").exists());

        f.record_as(&f.domain, &key(8), &key(1), 4, 2, JOB);
        assert!(matches!(
            f.try_export(2, NO_FEE_ADDRESS),
            Err(BundleExportError::CoordinatorMismatch { .. })
        ));
        assert!(!f.dir.path().join("2").exists());
    }

    #[test]
    fn the_file_types_refuse_unknown_fields() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        f.export(0, NO_FEE_ADDRESS);
        let with_extra = |text: &str| {
            let mut value: Value = serde_json::from_str(text).unwrap();
            value["extra"] = Value::from(1);
            value
        };

        let line = f.text(0, RECEIPTS_FILE);
        assert!(serde_json::from_value::<ReceiptBundleLine>(with_extra(&line)).is_err());
        let manifest = f.text(0, MANIFEST_FILE);
        assert!(serde_json::from_value::<EpochManifest>(with_extra(&manifest)).is_err());
        let proofs = f.text(0, PAYOUT_PROOFS_FILE);
        assert!(serde_json::from_value::<PayoutProofsFile>(with_extra(&proofs)).is_err());
        let mut nested: Value = serde_json::from_str(&proofs).unwrap();
        nested["proofs"][0]["extra"] = Value::from(1);
        assert!(serde_json::from_value::<PayoutProofsFile>(nested).is_err());
    }

    #[test]
    fn amounts_are_canonical_decimal_text() {
        let entry = |amount: Value| {
            serde_json::from_value::<PayoutProofEntry>(serde_json::json!({
                "index": 0,
                "account": format_hex(&[1u8; 20]),
                "cumulative_amount": amount,
                "siblings": [],
            }))
        };
        assert_eq!(entry("36".into()).unwrap().cumulative_amount, 36);
        assert_eq!(entry("0".into()).unwrap().cumulative_amount, 0);
        let max = u128::MAX.to_string();
        assert_eq!(
            entry(max.as_str().into()).unwrap().cumulative_amount,
            u128::MAX
        );
        let above = format!("{max}0");
        for bad in [
            "",
            "036",
            "00",
            "+36",
            "-1",
            " 36",
            "36 ",
            "0x24",
            "3.6",
            above.as_str(),
        ] {
            assert!(entry(bad.into()).is_err(), "{bad:?}");
        }
        assert!(entry(36.into()).is_err());

        let written = serde_json::to_value(PayoutProofEntry {
            index: 2,
            account: [1; 20],
            cumulative_amount: u128::MAX,
            siblings: vec![[7; 32]],
        })
        .unwrap();
        assert_eq!(written["cumulative_amount"], max);
        assert_eq!(written["siblings"][0], format_hex(&[7u8; 32]));
        assert_eq!(entry_round_trip(&written).siblings, vec![[7; 32]]);
        let mut short = written.clone();
        short["siblings"][0] = "0x07".into();
        assert!(serde_json::from_value::<PayoutProofEntry>(short).is_err());
    }

    fn entry_round_trip(value: &Value) -> PayoutProofEntry {
        serde_json::from_value(value.clone()).unwrap()
    }

    #[test]
    fn changing_fee_address_across_epochs_is_refused() {
        let f = fixture();
        f.record(&key(1), 1, 0);
        f.export(0, FEE_ADDRESS);

        f.record(&key(1), 2, 1);
        let err = f.try_export(1, NO_FEE_ADDRESS).unwrap_err();
        assert!(matches!(
            err,
            BundleExportError::FeeAddressChanged {
                previous_epoch: 0,
                ..
            }
        ));
        assert!(!f.dir.path().join("1").exists());
    }
}
