//! The persistent credits ledger: API keys, recorded receipts and provider balances, in SQLite.
//!
//! ```text
//! api_keys           key_hash (PK) -> consumer, default class, credit balance, reserved credit
//! receipts           job_hash (PK) -> dual-signed receipt, its EIP-712 domain and its split
//! provider_balances  provider (PK) -> available, holdback and forfeited micro-USD
//! holdback_lots      lot_id (PK)   -> one receipt's holdback, locked until its window ends
//! canary_audits      audit_id (PK) -> one spot-check of one provider and its verdict
//! batches            batch_id (PK) -> owner, model, class, status, credit still reserved
//! batch_items        (batch_id, item_index) (PK) -> one request of a batch and its result
//! ```
//!
//! A bearer token is never stored. The table holds the SHA-256 hash of its bytes.
//!
//! ## Epoch summaries
//!
//! [`LedgerStore::epoch_summary`] reads two commitments for one epoch from one state of the
//! ledger:
//!
//! ```text
//! receipt_root            Merkle root over the struct hashes of the epoch's receipts, ascending
//! cumulative_payout_root  payout tree root over every account's earnings in epochs 0..=epoch
//! ```
//!
//! A provider earns `available + holdback` of each of its receipts. When a fee address is set,
//! it earns the fee of every receipt. An account with no earnings has no leaf.
//!
//! ## Credit reservations
//!
//! ```text
//! admission   reserve_credit        reserved += worst case   (refused if balance - reserved < worst case)
//! job_done    record_completed_job  balance  -= actual cost, reserved -= worst case
//! any failure release_reservation   reserved -= worst case
//! ```
//!
//! Each step is one immediate transaction, so concurrent jobs of one key can never together
//! spend more than its balance. The actual cost of a job never exceeds its reservation.
//!
//! [`LedgerStore::record_completed_job`] checks both receipt signatures, refuses a `job_hash`
//! that was ever recorded before (in any epoch, before or after a restart), debits the
//! consumer's key, releases its reservation and credits the provider. Either every row changes
//! or none does. All balance arithmetic is checked in Rust before a row is written.
//!
//! ## Holdback lots
//!
//! ```text
//! record_completed_job       holdback > 0  -> lot 'locked', unlocks_at = completed_at + window
//! release_matured_holdbacks  unlocks_at <= now: lot 'released', holdback -= lot, available += lot
//! forfeit_provider_holdback  every 'locked' lot 'forfeited', holdback -> 0, forfeited += holdback
//! ```
//!
//! A lot leaves `locked` once, in one transaction, so it is never released twice, forfeited
//! twice, or both. The default window is [`DEFAULT_HOLDBACK_WINDOW_SECS`] (seven days).
//!
//! The `receipts` table is never changed by these steps. Epoch summaries and epoch bundles are
//! computed from receipts only, so they do not depend on lot state.
//!
//! ## Batches
//!
//! [`LedgerStore::create_batch`] reserves the worst-case cost of every item on the key, and
//! stores the batch and its items, in one transaction. Each item then holds its own reservation
//! until exactly one of these steps gives it back:
//!
//! ```text
//! record_completed_batch_item  receipt recorded, cost debited, reservation released   'succeeded'
//! fail_batch_item              reservation released                                    'failed'
//! retry_or_fail_batch_item     back to 'queued', or 'failed' and released at the attempt cap
//! cancel_batch                 every 'queued' item released                            'cancelled'
//! ```
//!
//! An item of a batch that is `cancelling` or `cancelled` never goes back to `'queued'`: each
//! step that would queue it again (a retry, no capacity, or recovery after a restart) cancels
//! it and releases its reservation instead, in the same transaction.
//!
//! A claimed item holds a lease. [`LedgerStore::recover_running_batch_items`] queues again only
//! running items whose lease has ended, so a second worker does not take over the items of a
//! live one.
//!
//! Every lookup by batch identifier also names the owning consumer. A batch of another consumer
//! reads as absent.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use flotilla_protocol::canary::CanaryVerdict;
use flotilla_protocol::crypto::VerifyError;
use flotilla_protocol::ledger::{
    split_receipt, LedgerError, MerkleTree, ModelPrice, PayoutBuildError, PayoutLeaf, PayoutTree,
    ReceiptSplit,
};
use flotilla_protocol::types::{format_hex_slice, parse_hex_vec};
use flotilla_protocol::{
    format_hex, parse_hex_fixed, sha256, verify_dual_signed_receipt, Address, Bytes32,
    Eip712Domain, ModelId, PrivacyClass, Receipt,
};
use rusqlite::{params, Connection, OptionalExtension as _, TransactionBehavior};

/// The longest consumer identifier, in bytes. Receipts allow no more.
pub const MAX_CONSUMER_ID_BYTES: usize = flotilla_protocol::eip712::MAX_CONSUMER_ID_BYTES;
/// The longest bearer token the HTTP API accepts, in bytes.
pub const MAX_API_KEY_BYTES: usize = 512;
/// How long a receipt's holdback stays locked by default: seven days, in seconds.
pub const DEFAULT_HOLDBACK_WINDOW_SECS: u64 = 604_800;
/// The longest holdback window a ledger accepts: one hundred years, in seconds.
pub const MAX_HOLDBACK_WINDOW_SECS: u64 = 3_153_600_000;
/// Consumer identifiers with this prefix are reserved for the coordinator's own internal jobs.
/// No API key can be stored for one.
pub const RESERVED_CONSUMER_PREFIX: &str = "__flotilla";

/// Whether `token` is a bearer token the HTTP API can accept: 1 to [`MAX_API_KEY_BYTES`] bytes
/// of printable ASCII, with no leading or trailing space.
pub fn is_valid_api_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_API_KEY_BYTES
        && token.trim() == token
        && token.bytes().all(|b| (0x20..0x7f).contains(&b))
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    consumer_id TEXT NOT NULL,
    default_privacy_class TEXT NOT NULL,
    credit_balance_micro_usd INTEGER NOT NULL,
    reserved_micro_usd INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sealed_jobs (job_hash TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS receipts (
    job_hash TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    provider TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    coordinator TEXT NOT NULL,
    model_id TEXT NOT NULL,
    privacy_class TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    completed_at INTEGER NOT NULL,
    receipt_json TEXT NOT NULL,
    provider_sig TEXT NOT NULL,
    coordinator_sig TEXT NOT NULL,
    amount_micro_usd INTEGER NOT NULL,
    fee_micro_usd INTEGER NOT NULL,
    available_micro_usd INTEGER NOT NULL,
    holdback_micro_usd INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    chain_id INTEGER,
    verifying_contract TEXT
);
CREATE TABLE IF NOT EXISTS provider_balances (
    provider TEXT PRIMARY KEY,
    available_micro_usd INTEGER NOT NULL,
    holdback_micro_usd INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_epoch ON receipts (epoch);
CREATE TABLE IF NOT EXISTS holdback_lots (
    lot_id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    job_hash TEXT NOT NULL UNIQUE,
    amount_micro_usd INTEGER NOT NULL CHECK (amount_micro_usd > 0),
    created_at INTEGER NOT NULL,
    unlocks_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('locked', 'released', 'forfeited')),
    settled_at INTEGER
);
CREATE INDEX IF NOT EXISTS holdback_lots_maturity ON holdback_lots (status, unlocks_at);
CREATE INDEX IF NOT EXISTS holdback_lots_provider ON holdback_lots (provider, status);
CREATE TABLE IF NOT EXISTS canary_audits (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    canary_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
    verdict_json TEXT NOT NULL,
    forfeited_micro_usd INTEGER NOT NULL DEFAULT 0,
    checked_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS canary_audits_provider ON canary_audits (provider, audit_id);
CREATE TABLE IF NOT EXISTS batches (
    batch_id TEXT PRIMARY KEY,
    consumer_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    model_id TEXT NOT NULL,
    privacy_class TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('in_progress', 'cancelling', 'completed', 'cancelled')),
    item_count INTEGER NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    created_at INTEGER NOT NULL,
    completed_at INTEGER,
    cancelled_at INTEGER
);
CREATE INDEX IF NOT EXISTS batches_lane ON batches (status, model_id, privacy_class, created_at);
CREATE TABLE IF NOT EXISTS batch_items (
    batch_id TEXT NOT NULL REFERENCES batches (batch_id),
    item_index INTEGER NOT NULL,
    custom_id TEXT NOT NULL,
    prompt_json TEXT NOT NULL,
    prompt_bytes INTEGER NOT NULL,
    message_count INTEGER NOT NULL,
    max_tokens INTEGER,
    reservation_micro_usd INTEGER NOT NULL CHECK (reservation_micro_usd >= 0),
    reservation_held INTEGER NOT NULL CHECK (reservation_held IN (0, 1)),
    status TEXT NOT NULL
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0,
    response_json TEXT,
    receipt_job_hash TEXT,
    error_code TEXT,
    error_message TEXT,
    updated_at INTEGER NOT NULL,
    lease_until INTEGER,
    PRIMARY KEY (batch_id, item_index),
    UNIQUE (batch_id, custom_id)
);
CREATE INDEX IF NOT EXISTS batch_items_status ON batch_items (status, batch_id, item_index);
";

/// The columns [`read_receipt_row`] reads, in order.
const RECEIPT_COLUMNS: &str = "receipt_json, provider_sig, coordinator_sig, amount_micro_usd,
    fee_micro_usd, available_micro_usd, holdback_micro_usd, created_at, chain_id,
    verifying_contract, epoch";

/// A ledger operation that failed.
#[derive(Debug, thiserror::Error)]
pub enum LedgerStoreError {
    /// SQLite reported an error.
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    /// A receipt for this job hash is already recorded.
    #[error("a receipt for job hash {0} is already recorded")]
    DuplicateJobHash(String),
    /// A receipt signature does not verify.
    #[error("the receipt does not verify: {0}")]
    Verify(#[from] VerifyError),
    /// The split of the receipt could not be computed.
    #[error("the receipt amount cannot be computed: {0}")]
    Split(#[from] LedgerError),
    /// The price is for another model than the receipt names.
    #[error("the price is for model {price}, but the receipt names model {receipt}")]
    PriceModel {
        /// The model the price is for.
        price: String,
        /// The model the receipt names.
        receipt: String,
    },
    /// The API key is unknown, or belongs to another consumer than the receipt names.
    #[error("the API key does not belong to the consumer the receipt names")]
    KeyConsumer,
    /// A value does not fit in a signed 64-bit database integer.
    #[error("a value does not fit in a database integer")]
    IntegerRange,
    /// A stored row cannot be read back.
    #[error("a stored row is not valid: {0}")]
    Corrupt(String),
    /// An argument is not valid.
    #[error("invalid argument: {0}")]
    Invalid(&'static str),
    /// The API key is unknown.
    #[error("the API key is unknown")]
    UnknownKey,
    /// The key's unreserved credit does not cover the reservation.
    #[error("the API key does not have enough unreserved credit")]
    InsufficientCredit,
    /// The cumulative payout tree could not be built.
    #[error("the cumulative payout tree cannot be built: {0}")]
    Payout(#[from] PayoutBuildError),
    /// The cost of a job exceeds the credit reserved for it.
    #[error("the job costs {amount} micro-USD, more than the {reserved} reserved for it")]
    ReservationExceeded {
        /// The cost of the job.
        amount: u64,
        /// The credit reserved for the job.
        reserved: u64,
    },
}

/// The SHA-256 hash of a bearer token, as lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyHash(String);

impl KeyHash {
    /// Hashes a bearer token.
    pub fn of_token(token: &str) -> Self {
        Self(hex::encode(sha256(token.as_bytes())))
    }

    /// The hash as lowercase hex, without a prefix.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One stored API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    /// The hash of the bearer token.
    pub key_hash: KeyHash,
    /// The consumer the key belongs to. It appears in every receipt the key pays for.
    pub consumer_id: String,
    /// The privacy class a request gets when it names none.
    pub default_privacy_class: PrivacyClass,
    /// The remaining credit, in micro-USD.
    pub credit_balance_micro_usd: i64,
    /// The credit held for jobs in flight, in micro-USD.
    pub reserved_micro_usd: i64,
}

/// A provider's accumulated credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderBalance {
    /// Credit the provider can withdraw, in micro-USD.
    pub available_micro_usd: u64,
    /// Credit held back for disputes, in micro-USD.
    pub holdback_micro_usd: u64,
    /// Holdback credit the provider lost after a failed spot-check, in micro-USD, in total.
    pub forfeited_micro_usd: u64,
    /// When the row last changed, in Unix seconds.
    pub updated_at: u64,
}

/// A recorded receipt, its two signatures and its split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReceipt {
    /// The receipt.
    pub receipt: Receipt,
    /// The EIP-712 domain both signatures are over, as recorded.
    pub domain: Eip712Domain,
    /// The provider's 65-byte signature.
    pub provider_signature: Vec<u8>,
    /// The coordinator's 65-byte countersignature.
    pub coordinator_signature: Vec<u8>,
    /// The split of the amount.
    pub split: ReceiptSplit,
    /// When the receipt was recorded, in Unix seconds.
    pub created_at: u64,
}

/// The two commitments of one epoch: its receipts, and every account's earnings through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSummary {
    /// The epoch.
    pub epoch: u64,
    /// The number of receipts recorded for the epoch.
    pub receipt_count: u64,
    /// The Merkle root over the struct hashes of the epoch's receipts, in ascending order. The
    /// root of an empty tree when the epoch has no receipt.
    pub receipt_root: Bytes32,
    /// The root of the cumulative payout tree over epochs `0..=epoch`. The root of an empty
    /// payout tree when no account has earned anything.
    pub cumulative_payout_root: Bytes32,
    /// The number of accounts in the cumulative payout tree.
    pub cumulative_leaf_count: u64,
    /// The sum of every account's cumulative earnings, in micro-USD.
    pub cumulative_total: u128,
}

/// The receipts of one epoch and the cumulative payout tree through it, read from one state of
/// the ledger.
#[derive(Debug, Clone)]
pub(crate) struct EpochView {
    /// The epoch's receipts with their struct hashes, ascending by struct hash.
    pub(crate) receipts: Vec<(Bytes32, StoredReceipt)>,
    /// The cumulative payout tree over epochs `0..=epoch`.
    pub(crate) payouts: PayoutTree,
}

impl EpochView {
    /// The summary of the epoch.
    pub(crate) fn summary(&self, epoch: u64) -> EpochSummary {
        let hashes: Vec<Bytes32> = self.receipts.iter().map(|(hash, _)| *hash).collect();
        EpochSummary {
            epoch,
            receipt_count: hashes.len() as u64,
            receipt_root: MerkleTree::from_leaves(&hashes).root(),
            cumulative_payout_root: self.payouts.root(),
            cumulative_leaf_count: self.payouts.leaf_count(),
            cumulative_total: self.payouts.total(),
        }
    }
}

/// Everything [`LedgerStore::record_completed_job`] needs.
#[derive(Debug, Clone, Copy)]
pub struct CompletedJob<'a> {
    /// The EIP-712 domain both signatures are over.
    pub domain: &'a Eip712Domain,
    /// The receipt.
    pub receipt: &'a Receipt,
    /// The provider's signature.
    pub provider_signature: &'a [u8],
    /// The coordinator's countersignature.
    pub coordinator_signature: &'a [u8],
    /// The key that pays. It must belong to `receipt.consumer_id`.
    pub key_hash: &'a KeyHash,
    /// The price of the receipt's model.
    pub price: &'a ModelPrice,
    /// The credit reserved for the job with [`LedgerStore::reserve_credit`]. The whole
    /// reservation is released when the job is recorded.
    pub reserved_micro_usd: u64,
    /// The coordinator fee, in basis points.
    pub fee_bps: u64,
    /// The provider holdback, in basis points.
    pub holdback_bps: u64,
    /// The current time, in Unix seconds.
    pub now: u64,
}

/// The SQLite ledger.
#[derive(Debug)]
pub struct LedgerStore {
    conn: Mutex<Connection>,
    holdback_window_secs: u64,
}

impl LedgerStore {
    /// Opens or creates the ledger at `path`, in WAL mode with foreign keys on, with the
    /// default holdback window.
    pub fn open(path: &Path) -> Result<Self, LedgerStoreError> {
        Self::open_with_holdback_window(path, DEFAULT_HOLDBACK_WINDOW_SECS)
    }

    /// Opens or creates the ledger at `path`, in WAL mode with foreign keys on. Receipts
    /// recorded before holdback lots existed gain a locked lot that unlocks
    /// `holdback_window_secs` after the receipt's `completed_at`.
    pub fn open_with_holdback_window(
        path: &Path,
        holdback_window_secs: u64,
    ) -> Result<Self, LedgerStoreError> {
        let conn = Connection::open(path)?;
        // Set first, so that a second process opening the file waits instead of failing.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn, holdback_window_secs)
    }

    /// Opens a ledger that lives in memory only. For tests.
    pub fn open_in_memory() -> Result<Self, LedgerStoreError> {
        Self::init(Connection::open_in_memory()?, DEFAULT_HOLDBACK_WINDOW_SECS)
    }

    fn init(mut conn: Connection, holdback_window_secs: u64) -> Result<Self, LedgerStoreError> {
        if holdback_window_secs > MAX_HOLDBACK_WINDOW_SECS {
            return Err(LedgerStoreError::Invalid(
                "the holdback window must be at most one hundred years",
            ));
        }
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn, holdback_window_secs)?;
        Ok(Self {
            conn: Mutex::new(conn),
            holdback_window_secs,
        })
    }

    /// Sets how long the holdback of each newly recorded receipt stays locked, in seconds.
    /// Lots already recorded keep their unlock time.
    pub fn set_holdback_window_secs(&mut self, secs: u64) -> Result<(), LedgerStoreError> {
        if secs > MAX_HOLDBACK_WINDOW_SECS {
            return Err(LedgerStoreError::Invalid(
                "the holdback window must be at most one hundred years",
            ));
        }
        self.holdback_window_secs = secs;
        Ok(())
    }

    /// How long the holdback of a newly recorded receipt stays locked, in seconds.
    pub fn holdback_window_secs(&self) -> u64 {
        self.holdback_window_secs
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while the lock was held cannot leave a half-applied change: every change is
        // one SQLite transaction, which rolls back when dropped.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The SQLite journal mode. `wal` for a file ledger.
    pub fn journal_mode(&self) -> Result<String, LedgerStoreError> {
        Ok(self
            .conn()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))?)
    }

    /// Whether SQLite enforces foreign keys on this connection.
    pub fn foreign_keys_enabled(&self) -> Result<bool, LedgerStoreError> {
        let on: i64 = self
            .conn()
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        Ok(on == 1)
    }

    /// Stores a key for `token` unless a key with the same hash exists, and returns the stored
    /// record. Seeding an existing key changes nothing, so a restart never refills a balance.
    pub fn seed_api_key(
        &self,
        token: &str,
        consumer_id: &str,
        default_privacy_class: PrivacyClass,
        credit_balance_micro_usd: i64,
    ) -> Result<ApiKeyRecord, LedgerStoreError> {
        if !is_valid_api_token(token) {
            return Err(LedgerStoreError::Invalid(
                "the API key must be 1 to 512 bytes of printable ASCII with no surrounding space",
            ));
        }
        if consumer_id.is_empty() || consumer_id.len() > MAX_CONSUMER_ID_BYTES {
            return Err(LedgerStoreError::Invalid(
                "the consumer identifier must be 1 to 128 bytes",
            ));
        }
        if consumer_id.starts_with(RESERVED_CONSUMER_PREFIX) {
            return Err(LedgerStoreError::Invalid(
                "consumer identifiers that start with __flotilla are reserved",
            ));
        }
        let key_hash = KeyHash::of_token(token);
        self.conn().execute(
            "INSERT INTO api_keys (key_hash, consumer_id, default_privacy_class, credit_balance_micro_usd)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(key_hash) DO NOTHING",
            params![
                key_hash.as_str(),
                consumer_id,
                default_privacy_class.as_str(),
                credit_balance_micro_usd
            ],
        )?;
        self.get_api_key(&key_hash)?
            .ok_or(LedgerStoreError::Corrupt(
                "the seeded key is missing".into(),
            ))
    }

    /// Looks up the key for a bearer token.
    pub fn lookup_api_key(&self, token: &str) -> Result<Option<ApiKeyRecord>, LedgerStoreError> {
        self.get_api_key(&KeyHash::of_token(token))
    }

    /// Looks up a key by its hash.
    pub fn get_api_key(
        &self,
        key_hash: &KeyHash,
    ) -> Result<Option<ApiKeyRecord>, LedgerStoreError> {
        let row = self
            .conn()
            .query_row(
                "SELECT consumer_id, default_privacy_class, credit_balance_micro_usd,
                        reserved_micro_usd
                 FROM api_keys WHERE key_hash = ?1",
                params![key_hash.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((consumer_id, class, balance, reserved)) = row else {
            return Ok(None);
        };
        let default_privacy_class = PrivacyClass::parse(&class)
            .ok_or_else(|| LedgerStoreError::Corrupt(format!("privacy class {class:?}")))?;
        Ok(Some(ApiKeyRecord {
            key_hash: key_hash.clone(),
            consumer_id,
            default_privacy_class,
            credit_balance_micro_usd: balance,
            reserved_micro_usd: reserved,
        }))
    }

    /// Holds `amount` of a key's credit for a job about to start.
    ///
    /// Refused with [`LedgerStoreError::InsufficientCredit`] unless the unreserved credit is
    /// above zero and at least `amount`.
    pub fn reserve_credit(&self, key_hash: &KeyHash, amount: u64) -> Result<(), LedgerStoreError> {
        let amount = to_i64(amount)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (balance, reserved) = key_amounts(&tx, key_hash)?;
        let unreserved = balance
            .checked_sub(reserved)
            .ok_or(LedgerStoreError::IntegerRange)?;
        if unreserved <= 0 || unreserved < amount {
            return Err(LedgerStoreError::InsufficientCredit);
        }
        let reserved = reserved
            .checked_add(amount)
            .ok_or(LedgerStoreError::IntegerRange)?;
        tx.execute(
            "UPDATE api_keys SET reserved_micro_usd = ?1 WHERE key_hash = ?2",
            params![reserved, key_hash.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Gives back a reservation made with [`LedgerStore::reserve_credit`] for a job that
    /// recorded no receipt.
    pub fn release_reservation(
        &self,
        key_hash: &KeyHash,
        amount: u64,
    ) -> Result<(), LedgerStoreError> {
        let amount = to_i64(amount)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, reserved) = key_amounts(&tx, key_hash)?;
        let reserved = reserved
            .checked_sub(amount)
            .filter(|r| *r >= 0)
            .ok_or_else(|| {
                LedgerStoreError::Corrupt("a release exceeds the reserved credit".into())
            })?;
        tx.execute(
            "UPDATE api_keys SET reserved_micro_usd = ?1 WHERE key_hash = ?2",
            params![reserved, key_hash.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// A provider's balance, or `None` if it has never been credited.
    pub fn get_provider_balance(
        &self,
        provider: &Address,
    ) -> Result<Option<ProviderBalance>, LedgerStoreError> {
        let row = self
            .conn()
            .query_row(
                "SELECT available_micro_usd, holdback_micro_usd, forfeited_micro_usd, updated_at
                 FROM provider_balances WHERE provider = ?1",
                params![format_hex(provider)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(available, holdback, forfeited, updated)| {
            Ok(ProviderBalance {
                available_micro_usd: to_u64(available)?,
                holdback_micro_usd: to_u64(holdback)?,
                forfeited_micro_usd: to_u64(forfeited)?,
                updated_at: to_u64(updated)?,
            })
        })
        .transpose()
    }

    /// Atomically reserve a ciphertext across sessions, restarts and epochs.
    pub(crate) fn claim_sealed_job(&self, hash: &Bytes32) -> Result<bool, LedgerStoreError> {
        let inserted = self.conn().execute(
            "INSERT OR IGNORE INTO sealed_jobs(job_hash)
             SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM receipts WHERE job_hash=?1)",
            params![format_hex(hash)],
        )?;
        Ok(inserted == 1)
    }

    /// The recorded receipt for `job_hash`, if any.
    pub fn get_receipt_by_job_hash(
        &self,
        job_hash: &Bytes32,
    ) -> Result<Option<StoredReceipt>, LedgerStoreError> {
        let row = self
            .conn()
            .query_row(
                &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE job_hash = ?1"),
                params![format_hex(job_hash)],
                read_receipt_row,
            )
            .optional()?;
        row.map(decode_receipt_row).transpose()
    }

    /// The receipts recorded for `epoch`, in ascending order of their struct hash.
    pub fn list_receipts_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<Vec<StoredReceipt>, LedgerStoreError> {
        let rows = receipts_of_epoch(&self.conn(), epoch)?;
        Ok(rows.into_iter().map(|(_, stored)| stored).collect())
    }

    /// The receipts recorded for every epoch up to and including `max_epoch`, in ascending
    /// order of epoch and then of struct hash.
    pub fn list_receipts_up_to_epoch(
        &self,
        max_epoch: u64,
    ) -> Result<Vec<StoredReceipt>, LedgerStoreError> {
        let mut rows = query_receipts(
            &self.conn(),
            &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE epoch <= ?1"),
            epoch_bound(max_epoch),
        )?;
        rows.sort_unstable_by_key(|(hash, stored)| (stored.receipt.epoch, *hash));
        Ok(rows.into_iter().map(|(_, stored)| stored).collect())
    }

    /// The receipt root of `epoch` and the cumulative payout tree over epochs `0..=epoch`.
    ///
    /// Each provider's cumulative amount is the sum of `available + holdback` over its
    /// receipts. When `fee_address` is not the zero address, its cumulative amount gains the
    /// fee of every receipt; if it is also a provider, it has one leaf with both sums. An
    /// account whose sum is zero has no leaf.
    ///
    /// An epoch with no receipt has the root of an empty tree and still carries the cumulative
    /// payout tree of the epochs before it. An epoch that is still open can gain receipts, so
    /// its summary can still change.
    pub fn epoch_summary(
        &self,
        epoch: u64,
        fee_address: Address,
    ) -> Result<EpochSummary, LedgerStoreError> {
        Ok(self.epoch_view(epoch, fee_address)?.summary(epoch))
    }

    /// Reads the receipts of `epoch` and the cumulative payout tree through it while holding
    /// the connection, so both come from the same state of the ledger.
    pub(crate) fn epoch_view(
        &self,
        epoch: u64,
        fee_address: Address,
    ) -> Result<EpochView, LedgerStoreError> {
        let mut conn = self.conn();
        // One read transaction: both queries see one snapshot, even when another connection
        // writes to the same file between them.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let receipts = receipts_of_epoch(&tx, epoch)?;
        let payouts = cumulative_payouts(&tx, epoch, fee_address)?;
        tx.commit()?;
        Ok(EpochView { receipts, payouts })
    }

    /// Records a completed job in one transaction.
    ///
    /// The order is: both signatures verify, the price is for the receipt's model, the split is
    /// computed, the job hash was never recorded, the key belongs to the receipt's consumer, the
    /// cost is within the reservation, and every new balance fits. Only then do the receipt row,
    /// the consumer debit, the reservation release and the provider credit commit.
    pub fn record_completed_job(
        &self,
        job: &CompletedJob<'_>,
    ) -> Result<StoredReceipt, LedgerStoreError> {
        let checked = check_completed_job(job)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = apply_completed_job(&tx, job, &checked, self.holdback_window_secs)?;
        tx.commit()?;
        Ok(stored)
    }
}

/// The parts of a completed job that are computed before its transaction starts.
struct CheckedJob {
    split: ReceiptSplit,
    job_hash: String,
    provider: String,
    receipt_json: String,
    now: i64,
}

/// Checks both signatures, the price and the reservation, and computes the split.
fn check_completed_job(job: &CompletedJob<'_>) -> Result<CheckedJob, LedgerStoreError> {
    let receipt = job.receipt;
    verify_dual_signed_receipt(
        job.domain,
        receipt,
        job.provider_signature,
        job.coordinator_signature,
    )?;
    if job.price.model_id != receipt.model_id {
        return Err(LedgerStoreError::PriceModel {
            price: job.price.model_id.to_string(),
            receipt: receipt.model_id.to_string(),
        });
    }
    let split = split_receipt(
        job.fee_bps,
        job.holdback_bps,
        job.price,
        receipt.input_tokens,
        receipt.output_tokens,
    )?;
    let receipt_json = serde_json::to_string(receipt)
        .map_err(|e| LedgerStoreError::Corrupt(format!("receipt json: {e}")))?;
    if split.amount > job.reserved_micro_usd {
        return Err(LedgerStoreError::ReservationExceeded {
            amount: split.amount,
            reserved: job.reserved_micro_usd,
        });
    }
    Ok(CheckedJob {
        split,
        job_hash: format_hex(&receipt.job_hash),
        provider: format_hex(&receipt.provider),
        receipt_json,
        now: to_i64(job.now)?,
    })
}

/// Writes the receipt row, the consumer debit, the reservation release, the provider credit
/// and the holdback lot inside `tx`. The caller commits.
fn apply_completed_job(
    tx: &Connection,
    job: &CompletedJob<'_>,
    checked: &CheckedJob,
    holdback_window_secs: u64,
) -> Result<StoredReceipt, LedgerStoreError> {
    let receipt = job.receipt;
    let CheckedJob {
        split,
        job_hash,
        provider,
        receipt_json,
        now,
    } = checked;
    let (split, now) = (*split, *now);

    let seen: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM receipts WHERE job_hash = ?1",
            params![job_hash],
            |r| r.get(0),
        )
        .optional()?;
    if seen.is_some() {
        return Err(LedgerStoreError::DuplicateJobHash(job_hash.clone()));
    }

    let inserted = tx.execute(
        "INSERT INTO receipts (job_hash, epoch, provider, consumer_id, coordinator, model_id,
             privacy_class, input_tokens, output_tokens, started_at, completed_at, receipt_json,
             provider_sig, coordinator_sig, amount_micro_usd, fee_micro_usd,
             available_micro_usd, holdback_micro_usd, created_at, chain_id,
             verifying_contract)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
             ?18, ?19, ?20, ?21)",
        params![
            job_hash,
            to_i64(receipt.epoch)?,
            provider,
            receipt.consumer_id,
            format_hex(&receipt.coordinator),
            receipt.model_id.as_str(),
            receipt.privacy_class.as_str(),
            to_i64(receipt.input_tokens)?,
            to_i64(receipt.output_tokens)?,
            to_i64(receipt.started_at)?,
            to_i64(receipt.completed_at)?,
            receipt_json,
            format_hex_slice(job.provider_signature),
            format_hex_slice(job.coordinator_signature),
            to_i64(split.amount)?,
            to_i64(split.fee)?,
            to_i64(split.available)?,
            to_i64(split.holdback)?,
            now,
            to_i64(job.domain.chain_id)?,
            format_hex(&job.domain.verifying_contract),
        ],
    );
    match inserted {
        Ok(_) => {}
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            return Err(LedgerStoreError::DuplicateJobHash(job_hash.clone()));
        }
        Err(e) => return Err(e.into()),
    }

    let key: Option<(String, i64, i64)> = tx
        .query_row(
            "SELECT consumer_id, credit_balance_micro_usd, reserved_micro_usd
             FROM api_keys WHERE key_hash = ?1",
            params![job.key_hash.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((consumer_id, balance, reserved)) = key else {
        return Err(LedgerStoreError::KeyConsumer);
    };
    if consumer_id != receipt.consumer_id {
        return Err(LedgerStoreError::KeyConsumer);
    }
    let balance = balance
        .checked_sub(to_i64(split.amount)?)
        .ok_or(LedgerStoreError::IntegerRange)?;
    let reserved = reserved
        .checked_sub(to_i64(job.reserved_micro_usd)?)
        .filter(|r| *r >= 0)
        .ok_or_else(|| LedgerStoreError::Corrupt("the job's reservation is not held".into()))?;
    tx.execute(
        "UPDATE api_keys SET credit_balance_micro_usd = ?1, reserved_micro_usd = ?2
         WHERE key_hash = ?3",
        params![balance, reserved, job.key_hash.as_str()],
    )?;

    let held: Option<(i64, i64)> = tx
        .query_row(
            "SELECT available_micro_usd, holdback_micro_usd
             FROM provider_balances WHERE provider = ?1",
            params![provider],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (available, holdback) = held.unwrap_or((0, 0));
    let available = available
        .checked_add(to_i64(split.available)?)
        .ok_or(LedgerStoreError::IntegerRange)?;
    let holdback = holdback
        .checked_add(to_i64(split.holdback)?)
        .ok_or(LedgerStoreError::IntegerRange)?;
    tx.execute(
        "INSERT INTO provider_balances (provider, available_micro_usd, holdback_micro_usd, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(provider) DO UPDATE SET
             available_micro_usd = excluded.available_micro_usd,
             holdback_micro_usd = excluded.holdback_micro_usd,
             updated_at = excluded.updated_at",
        params![provider, available, holdback, now],
    )?;

    if split.holdback > 0 {
        // The window runs from the signed completion time, not from when it was recorded.
        let unlocks_at = unlock_time(receipt.completed_at, holdback_window_secs);
        tx.execute(
            "INSERT INTO holdback_lots
                 (provider, job_hash, amount_micro_usd, created_at, unlocks_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'locked')",
            params![provider, job_hash, to_i64(split.holdback)?, now, unlocks_at],
        )?;
    }

    Ok(StoredReceipt {
        receipt: receipt.clone(),
        domain: *job.domain,
        provider_signature: job.provider_signature.to_vec(),
        coordinator_signature: job.coordinator_signature.to_vec(),
        split,
        created_at: job.now,
    })
}

/// The result of one [`LedgerStore::release_matured_holdbacks`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HoldbackRelease {
    /// The number of lots released.
    pub lots: u64,
    /// The total released from holdback into available credit, in micro-USD.
    pub released_micro_usd: u64,
}

/// The state of a holdback lot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldbackLotStatus {
    /// The lot is still held back.
    Locked,
    /// The lot moved into the provider's available credit.
    Released,
    /// The provider lost the lot after a failed spot-check.
    Forfeited,
}

impl HoldbackLotStatus {
    fn parse(text: &str) -> Result<Self, LedgerStoreError> {
        match text {
            "locked" => Ok(Self::Locked),
            "released" => Ok(Self::Released),
            "forfeited" => Ok(Self::Forfeited),
            other => Err(LedgerStoreError::Corrupt(format!("lot status {other:?}"))),
        }
    }
}

/// One receipt's holdback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldbackLot {
    /// The lot identifier.
    pub lot_id: u64,
    /// The provider that earned the lot.
    pub provider: Address,
    /// The job hash of the receipt the lot comes from.
    pub job_hash: Bytes32,
    /// The amount, in micro-USD.
    pub amount_micro_usd: u64,
    /// When the receipt was recorded, in Unix seconds.
    pub created_at: u64,
    /// When the lot can be released, in Unix seconds.
    pub unlocks_at: u64,
    /// The lot's state.
    pub status: HoldbackLotStatus,
    /// When the lot left `locked`, in Unix seconds.
    pub settled_at: Option<u64>,
}

/// One spot-check result to record.
#[derive(Debug, Clone, Copy)]
pub struct NewCanaryAudit<'a> {
    /// The identifier of the canary that was sent.
    pub canary_id: &'a str,
    /// The provider that was checked.
    pub provider: Address,
    /// The model that was checked.
    pub model: &'a ModelId,
    /// The verdict.
    pub verdict: &'a CanaryVerdict,
    /// Whether the provider's locked holdback is forfeited in the same transaction.
    pub forfeit: bool,
    /// When the check ended, in Unix seconds.
    pub checked_at: u64,
}

/// One recorded spot-check.
#[derive(Debug, Clone, PartialEq)]
pub struct CanaryAudit {
    /// The audit identifier.
    pub audit_id: u64,
    /// The identifier of the canary that was sent.
    pub canary_id: String,
    /// The provider that was checked.
    pub provider: Address,
    /// The model that was checked.
    pub model_id: String,
    /// Whether the provider passed.
    pub passed: bool,
    /// The verdict.
    pub verdict: CanaryVerdict,
    /// The holdback the provider forfeited because of this check, in micro-USD.
    pub forfeited_micro_usd: u64,
    /// When the check ended, in Unix seconds.
    pub checked_at: u64,
}

/// The most canary audits one listing returns.
pub const MAX_CANARY_AUDIT_LIST: usize = 1000;

/// The state of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStatus {
    /// Items are queued or running.
    InProgress,
    /// The batch was cancelled and its running items are still finishing.
    Cancelling,
    /// Every item ended.
    Completed,
    /// The batch was cancelled and no item runs any more.
    Cancelled,
}

impl BatchStatus {
    /// The status as stored and as published.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Cancelling => "cancelling",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(text: &str) -> Result<Self, LedgerStoreError> {
        match text {
            "in_progress" => Ok(Self::InProgress),
            "cancelling" => Ok(Self::Cancelling),
            "completed" => Ok(Self::Completed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(LedgerStoreError::Corrupt(format!("batch status {other:?}"))),
        }
    }
}

/// The state of a batch item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchItemStatus {
    /// The item waits for capacity.
    Queued,
    /// The item is dispatched.
    Running,
    /// The item finished and its receipt is recorded.
    Succeeded,
    /// The item failed. Its reservation was released.
    Failed,
    /// The item was cancelled before it ran. Its reservation was released.
    Cancelled,
}

impl BatchItemStatus {
    /// The status as stored and as published.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(text: &str) -> Result<Self, LedgerStoreError> {
        match text {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(LedgerStoreError::Corrupt(format!("item status {other:?}"))),
        }
    }

    /// Whether the item has ended.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// One item of a new batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBatchItem {
    /// The consumer's identifier for the item, unique within the batch.
    pub custom_id: String,
    /// The chat request, as forwarded to a provider.
    pub prompt_json: String,
    /// The bytes of message content in the request.
    pub prompt_bytes: u64,
    /// The number of messages in the request.
    pub message_count: u64,
    /// The request's `max_tokens`, if set.
    pub max_tokens: Option<u32>,
    /// The worst-case cost of the item, reserved on the key at submission.
    pub reservation_micro_usd: u64,
}

/// Everything [`LedgerStore::create_batch`] needs.
#[derive(Debug, Clone, Copy)]
pub struct NewBatch<'a> {
    /// The batch identifier.
    pub batch_id: &'a str,
    /// The key that pays.
    pub key_hash: &'a KeyHash,
    /// The consumer that owns the batch. It must own the key.
    pub consumer_id: &'a str,
    /// The model of every item.
    pub model: &'a ModelId,
    /// The privacy class of every item.
    pub privacy_class: PrivacyClass,
    /// The items, in order.
    pub items: &'a [NewBatchItem],
    /// The current time, in Unix seconds.
    pub now: u64,
}

/// The number of items of a batch in each state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchCounts {
    /// Every item.
    pub total: u64,
    /// Items waiting for capacity.
    pub queued: u64,
    /// Items dispatched.
    pub running: u64,
    /// Items finished with a recorded receipt.
    pub succeeded: u64,
    /// Items that failed.
    pub failed: u64,
    /// Items cancelled before they ran.
    pub cancelled: u64,
}

/// A stored batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRecord {
    /// The batch identifier.
    pub batch_id: String,
    /// The consumer that owns the batch.
    pub consumer_id: String,
    /// The model of every item.
    pub model_id: ModelId,
    /// The privacy class of every item.
    pub privacy_class: PrivacyClass,
    /// The batch's state.
    pub status: BatchStatus,
    /// When the batch was stored, in Unix seconds.
    pub created_at: u64,
    /// When the last item ended, in Unix seconds.
    pub completed_at: Option<u64>,
    /// When the batch was cancelled, in Unix seconds.
    pub cancelled_at: Option<u64>,
    /// The credit still reserved for the batch's unfinished items, in micro-USD.
    pub reserved_micro_usd: u64,
    /// The number of items in each state.
    pub counts: BatchCounts,
}

/// One stored batch item and its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchItemRecord {
    /// The item's position in the batch, from 0.
    pub item_index: u64,
    /// The consumer's identifier for the item.
    pub custom_id: String,
    /// The item's state.
    pub status: BatchItemStatus,
    /// The number of dispatch attempts that ended without a result.
    pub attempts: u32,
    /// The chat completion body, when the item succeeded.
    pub response_json: Option<String>,
    /// The job hash of the item's receipt, as 0x and 64 hex digits, when the item succeeded.
    pub receipt_job_hash: Option<String>,
    /// The machine-readable error code, when the item failed or was cancelled.
    pub error_code: Option<String>,
    /// The error message, when the item failed or was cancelled.
    pub error_message: Option<String>,
}

/// One batch item claimed by the batch worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchWorkItem {
    /// The batch identifier.
    pub batch_id: String,
    /// The item's position in the batch.
    pub item_index: u64,
    /// The key that pays.
    pub key_hash: KeyHash,
    /// The consumer that owns the batch.
    pub consumer_id: String,
    /// The model.
    pub model: ModelId,
    /// The privacy class.
    pub privacy_class: PrivacyClass,
    /// The chat request, as forwarded to a provider.
    pub prompt_json: String,
    /// The bytes of message content in the request.
    pub prompt_bytes: u64,
    /// The number of messages in the request.
    pub message_count: u64,
    /// The request's `max_tokens`, if set.
    pub max_tokens: Option<u32>,
    /// The credit reserved for the item, in micro-USD.
    pub reservation_micro_usd: u64,
    /// The number of earlier attempts that ended without a result.
    pub attempts: u32,
}

/// A batch item's identity.
#[derive(Debug, Clone, Copy)]
pub struct BatchItemRef<'a> {
    /// The batch identifier.
    pub batch_id: &'a str,
    /// The item's position in the batch.
    pub item_index: u64,
}

/// An item failure to record.
#[derive(Debug, Clone, Copy)]
pub struct ItemError<'a> {
    /// The machine-readable error code.
    pub code: &'a str,
    /// The error message.
    pub message: &'a str,
}

impl LedgerStore {
    /// Releases every locked holdback lot whose window has ended at `now_unix`, in one
    /// transaction: each lot moves from the provider's holdback into its available credit.
    pub fn release_matured_holdbacks(
        &self,
        now_unix: u64,
    ) -> Result<HoldbackRelease, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let matured: Vec<(String, i64, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT provider, SUM(amount_micro_usd), COUNT(*) FROM holdback_lots
                 WHERE status = 'locked' AND unlocks_at <= ?1 GROUP BY provider",
            )?;
            let rows = stmt.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut out = HoldbackRelease::default();
        for (provider, amount, lots) in matured {
            let (available, holdback): (i64, i64) = tx
                .query_row(
                    "SELECT available_micro_usd, holdback_micro_usd
                     FROM provider_balances WHERE provider = ?1",
                    params![provider],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or_else(|| {
                    LedgerStoreError::Corrupt("a holdback lot has no provider balance".into())
                })?;
            let holdback = holdback
                .checked_sub(amount)
                .filter(|h| *h >= 0)
                .ok_or_else(|| {
                    LedgerStoreError::Corrupt("the locked lots exceed the holdback".into())
                })?;
            let available = available
                .checked_add(amount)
                .ok_or(LedgerStoreError::IntegerRange)?;
            tx.execute(
                "UPDATE provider_balances
                 SET available_micro_usd = ?1, holdback_micro_usd = ?2, updated_at = ?3
                 WHERE provider = ?4",
                params![available, holdback, now, provider],
            )?;
            out.lots = out
                .lots
                .checked_add(to_u64(lots)?)
                .ok_or(LedgerStoreError::IntegerRange)?;
            out.released_micro_usd = out
                .released_micro_usd
                .checked_add(to_u64(amount)?)
                .ok_or(LedgerStoreError::IntegerRange)?;
        }
        tx.execute(
            "UPDATE holdback_lots SET status = 'released', settled_at = ?1
             WHERE status = 'locked' AND unlocks_at <= ?1",
            params![now],
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// Forfeits a provider's whole holdback in one transaction: every locked lot becomes
    /// `forfeited`, the holdback balance becomes zero, and the amount is added to the
    /// provider's forfeited total. Returns the amount forfeited; a second call returns zero.
    pub fn forfeit_provider_holdback(
        &self,
        provider: &Address,
        now_unix: u64,
    ) -> Result<u64, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let amount = forfeit_in_tx(&tx, provider, now)?;
        tx.commit()?;
        Ok(amount)
    }

    /// The holdback lots of a provider, oldest first.
    pub fn list_holdback_lots(
        &self,
        provider: &Address,
    ) -> Result<Vec<HoldbackLot>, LedgerStoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT lot_id, provider, job_hash, amount_micro_usd, created_at, unlocks_at, status,
                    settled_at
             FROM holdback_lots WHERE provider = ?1 ORDER BY lot_id",
        )?;
        let rows = stmt.query_map(params![format_hex(provider)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<i64>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, provider, job_hash, amount, created, unlocks, status, settled) = row?;
            out.push(HoldbackLot {
                lot_id: to_u64(id)?,
                provider: parse_hex_fixed(&provider)
                    .map_err(|e| LedgerStoreError::Corrupt(format!("provider: {e}")))?,
                job_hash: parse_hex_fixed(&job_hash)
                    .map_err(|e| LedgerStoreError::Corrupt(format!("job hash: {e}")))?,
                amount_micro_usd: to_u64(amount)?,
                created_at: to_u64(created)?,
                unlocks_at: to_u64(unlocks)?,
                status: HoldbackLotStatus::parse(&status)?,
                settled_at: settled.map(to_u64).transpose()?,
            });
        }
        Ok(out)
    }

    /// Records one spot-check. When `audit.forfeit` is set, the provider's holdback is
    /// forfeited in the same transaction and the amount is stored with the audit.
    pub fn record_canary_audit(
        &self,
        audit: &NewCanaryAudit<'_>,
    ) -> Result<CanaryAudit, LedgerStoreError> {
        if audit.canary_id.is_empty() || audit.canary_id.len() > 128 {
            return Err(LedgerStoreError::Invalid(
                "the canary identifier must be 1 to 128 bytes",
            ));
        }
        let verdict_json = serde_json::to_string(audit.verdict)
            .map_err(|e| LedgerStoreError::Corrupt(format!("verdict json: {e}")))?;
        let now = to_i64(audit.checked_at)?;
        let passed = audit.verdict.is_pass();
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let forfeited = if audit.forfeit {
            forfeit_in_tx(&tx, &audit.provider, now)?
        } else {
            0
        };
        tx.execute(
            "INSERT INTO canary_audits
                 (canary_id, provider, model_id, passed, verdict_json, forfeited_micro_usd,
                  checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                audit.canary_id,
                format_hex(&audit.provider),
                audit.model.as_str(),
                i64::from(passed),
                verdict_json,
                to_i64(forfeited)?,
                now
            ],
        )?;
        let audit_id = to_u64(tx.last_insert_rowid())?;
        tx.commit()?;
        Ok(CanaryAudit {
            audit_id,
            canary_id: audit.canary_id.to_owned(),
            provider: audit.provider,
            model_id: audit.model.to_string(),
            passed,
            verdict: audit.verdict.clone(),
            forfeited_micro_usd: forfeited,
            checked_at: audit.checked_at,
        })
    }

    /// The most recent spot-checks, newest first: of one provider, or of all providers. At
    /// most `limit` rows, and never more than [`MAX_CANARY_AUDIT_LIST`].
    pub fn list_canary_audits(
        &self,
        provider: Option<&Address>,
        limit: usize,
    ) -> Result<Vec<CanaryAudit>, LedgerStoreError> {
        let limit = to_i64(limit.min(MAX_CANARY_AUDIT_LIST) as u64)?;
        let conn = self.conn();
        let columns = "audit_id, canary_id, provider, model_id, passed, verdict_json,
                       forfeited_micro_usd, checked_at";
        let read = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        };
        let rows: Vec<_> = match provider {
            Some(p) => conn
                .prepare(&format!(
                    "SELECT {columns} FROM canary_audits WHERE provider = ?1
                     ORDER BY audit_id DESC LIMIT ?2"
                ))?
                .query_map(params![format_hex(p), limit], read)?
                .collect::<Result<_, _>>()?,
            None => conn
                .prepare(&format!(
                    "SELECT {columns} FROM canary_audits ORDER BY audit_id DESC LIMIT ?1"
                ))?
                .query_map(params![limit], read)?
                .collect::<Result<_, _>>()?,
        };
        rows.into_iter()
            .map(
                |(id, canary_id, provider, model_id, passed, verdict, forfeited, checked)| {
                    Ok(CanaryAudit {
                        audit_id: to_u64(id)?,
                        canary_id,
                        provider: parse_hex_fixed(&provider)
                            .map_err(|e| LedgerStoreError::Corrupt(format!("provider: {e}")))?,
                        model_id,
                        passed: passed == 1,
                        verdict: serde_json::from_str(&verdict)
                            .map_err(|e| LedgerStoreError::Corrupt(format!("verdict: {e}")))?,
                        forfeited_micro_usd: to_u64(forfeited)?,
                        checked_at: to_u64(checked)?,
                    })
                },
            )
            .collect()
    }

    /// Stores a batch and its items and reserves the worst-case cost of every item on the
    /// key, in one transaction.
    ///
    /// Refused with [`LedgerStoreError::InsufficientCredit`] unless the key's unreserved credit
    /// is above zero and covers the sum of the item reservations.
    pub fn create_batch(&self, batch: &NewBatch<'_>) -> Result<BatchRecord, LedgerStoreError> {
        if batch.items.is_empty() {
            return Err(LedgerStoreError::Invalid("a batch must hold an item"));
        }
        let mut seen = std::collections::HashSet::new();
        if !batch
            .items
            .iter()
            .all(|i| seen.insert(i.custom_id.as_str()))
        {
            return Err(LedgerStoreError::Invalid("a custom_id appears twice"));
        }
        let total = batch.items.iter().try_fold(0u64, |acc, item| {
            acc.checked_add(item.reservation_micro_usd)
                .ok_or(LedgerStoreError::IntegerRange)
        })?;
        let total_i = to_i64(total)?;
        let now = to_i64(batch.now)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT consumer_id FROM api_keys WHERE key_hash = ?1",
                params![batch.key_hash.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        match owner {
            None => return Err(LedgerStoreError::UnknownKey),
            Some(c) if c != batch.consumer_id => return Err(LedgerStoreError::KeyConsumer),
            Some(_) => {}
        }
        let (balance, reserved) = key_amounts(&tx, batch.key_hash)?;
        let unreserved = balance
            .checked_sub(reserved)
            .ok_or(LedgerStoreError::IntegerRange)?;
        if unreserved <= 0 || unreserved < total_i {
            return Err(LedgerStoreError::InsufficientCredit);
        }
        let reserved = reserved
            .checked_add(total_i)
            .ok_or(LedgerStoreError::IntegerRange)?;
        tx.execute(
            "UPDATE api_keys SET reserved_micro_usd = ?1 WHERE key_hash = ?2",
            params![reserved, batch.key_hash.as_str()],
        )?;
        tx.execute(
            "INSERT INTO batches (batch_id, consumer_id, key_hash, model_id, privacy_class, status,
                 item_count, reserved_micro_usd, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'in_progress', ?6, ?7, ?8)",
            params![
                batch.batch_id,
                batch.consumer_id,
                batch.key_hash.as_str(),
                batch.model.as_str(),
                batch.privacy_class.as_str(),
                to_i64(batch.items.len() as u64)?,
                total_i,
                now
            ],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO batch_items (batch_id, item_index, custom_id, prompt_json,
                     prompt_bytes, message_count, max_tokens, reservation_micro_usd,
                     reservation_held, status, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, 'queued', ?9)",
            )?;
            for (index, item) in batch.items.iter().enumerate() {
                stmt.execute(params![
                    batch.batch_id,
                    to_i64(index as u64)?,
                    item.custom_id,
                    item.prompt_json,
                    to_i64(item.prompt_bytes)?,
                    to_i64(item.message_count)?,
                    item.max_tokens,
                    to_i64(item.reservation_micro_usd)?,
                    now
                ])?;
            }
        }
        let record = read_batch(&tx, batch.batch_id, batch.consumer_id)?
            .ok_or_else(|| LedgerStoreError::Corrupt("the stored batch is missing".into()))?;
        tx.commit()?;
        Ok(record)
    }

    /// The batch `batch_id` if `consumer_id` owns it, else `None`.
    pub fn get_batch(
        &self,
        batch_id: &str,
        consumer_id: &str,
    ) -> Result<Option<BatchRecord>, LedgerStoreError> {
        read_batch(&self.conn(), batch_id, consumer_id)
    }

    /// The items of the batch `batch_id`, in order, if `consumer_id` owns it, else `None`.
    pub fn list_batch_items(
        &self,
        batch_id: &str,
        consumer_id: &str,
    ) -> Result<Option<Vec<BatchItemRecord>>, LedgerStoreError> {
        let conn = self.conn();
        if !owns_batch(&conn, batch_id, consumer_id)? {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT item_index, custom_id, status, attempts, response_json, receipt_job_hash,
                    error_code, error_message
             FROM batch_items WHERE batch_id = ?1 ORDER BY item_index",
        )?;
        let rows = stmt.query_map(params![batch_id], read_item_row)?;
        let out = rows
            .map(|row| decode_item_row(row?))
            .collect::<Result<_, _>>()?;
        Ok(Some(out))
    }

    /// Cancels the batch `batch_id` if `consumer_id` owns it, in one transaction: every queued
    /// item is cancelled and its reservation released. Running items finish and settle as
    /// usual; one that would be queued again is cancelled instead. A batch that is already
    /// `cancelling` has any queued item cancelled the same way. Returns `None` if the consumer
    /// does not own the batch.
    pub fn cancel_batch(
        &self,
        batch_id: &str,
        consumer_id: &str,
        now_unix: u64,
    ) -> Result<Option<BatchRecord>, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(batch) = read_batch(&tx, batch_id, consumer_id)? else {
            return Ok(None);
        };
        if !matches!(
            batch.status,
            BatchStatus::InProgress | BatchStatus::Cancelling
        ) {
            return Ok(Some(batch));
        }
        let held: i64 = tx.query_row(
            "SELECT COALESCE(SUM(reservation_micro_usd), 0) FROM batch_items
             WHERE batch_id = ?1 AND status = 'queued' AND reservation_held = 1",
            params![batch_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE batch_items
             SET status = 'cancelled', reservation_held = 0, error_code = 'cancelled',
                 error_message = ?3, lease_until = NULL, updated_at = ?2
             WHERE batch_id = ?1 AND status = 'queued'",
            params![batch_id, now, CANCELLED_MESSAGE],
        )?;
        release_batch_credit(&tx, batch_id, held)?;
        tx.execute(
            "UPDATE batches SET status = 'cancelling', cancelled_at = ?2
             WHERE batch_id = ?1 AND status = 'in_progress'",
            params![batch_id, now],
        )?;
        finish_batch_if_done(&tx, batch_id, now)?;
        let batch = read_batch(&tx, batch_id, consumer_id)?
            .ok_or_else(|| LedgerStoreError::Corrupt("the batch is missing".into()))?;
        tx.commit()?;
        Ok(Some(batch))
    }

    /// The distinct `(model, class)` lanes that have queued items in batches in progress.
    pub fn queued_batch_lanes(&self) -> Result<Vec<(ModelId, PrivacyClass)>, LedgerStoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT b.model_id, b.privacy_class
             FROM batch_items i JOIN batches b ON b.batch_id = i.batch_id
             WHERE i.status = 'queued' AND b.status = 'in_progress'
             ORDER BY b.model_id, b.privacy_class",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (model, class) = row?;
            out.push((
                ModelId::new(model)
                    .map_err(|e| LedgerStoreError::Corrupt(format!("model: {e}")))?,
                parse_class(&class)?,
            ));
        }
        Ok(out)
    }

    /// Claims the oldest queued item of the lane `(model, class)`: the item becomes `running`
    /// with a lease until `now_unix + lease_secs`. Only an item whose lease has ended can be
    /// recovered by [`LedgerStore::recover_running_batch_items`].
    pub fn claim_next_batch_item(
        &self,
        model: &ModelId,
        class: PrivacyClass,
        now_unix: u64,
        lease_secs: u64,
    ) -> Result<Option<BatchWorkItem>, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let lease_until = to_i64(now_unix.saturating_add(lease_secs).min(i64::MAX as u64))?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT i.batch_id, i.item_index, b.key_hash, b.consumer_id, i.prompt_json,
                        i.prompt_bytes, i.message_count, i.max_tokens, i.reservation_micro_usd,
                        i.attempts
                 FROM batch_items i JOIN batches b ON b.batch_id = i.batch_id
                 WHERE i.status = 'queued' AND i.reservation_held = 1
                   AND b.status = 'in_progress' AND b.model_id = ?1 AND b.privacy_class = ?2
                 ORDER BY b.created_at, b.batch_id, i.item_index LIMIT 1",
                params![model.as_str(), class.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<u32>>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((batch_id, index, key_hash, consumer_id, prompt, bytes, messages, max, res, att)) =
            row
        else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE batch_items SET status = 'running', lease_until = ?4, updated_at = ?3
             WHERE batch_id = ?1 AND item_index = ?2 AND status = 'queued'",
            params![batch_id, index, now, lease_until],
        )?;
        tx.commit()?;
        Ok(Some(BatchWorkItem {
            batch_id,
            item_index: to_u64(index)?,
            key_hash: KeyHash(key_hash),
            consumer_id,
            model: model.clone(),
            privacy_class: class,
            prompt_json: prompt,
            prompt_bytes: to_u64(bytes)?,
            message_count: to_u64(messages)?,
            max_tokens: max,
            reservation_micro_usd: to_u64(res)?,
            attempts: u32::try_from(att).map_err(|_| LedgerStoreError::IntegerRange)?,
        }))
    }

    /// Puts a running item back in the queue without counting an attempt, for an item that
    /// found no capacity. If its batch is being cancelled, the item is cancelled instead and
    /// its reservation released, in the same transaction. Returns `false` if the item was not
    /// running.
    pub fn requeue_batch_item(
        &self,
        item: BatchItemRef<'_>,
        now_unix: u64,
    ) -> Result<bool, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let index = to_i64(item.item_index)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let running = tx
            .prepare(
                "SELECT 1 FROM batch_items
                 WHERE batch_id = ?1 AND item_index = ?2 AND status = 'running'
                   AND reservation_held = 1",
            )?
            .exists(params![item.batch_id, index])?;
        if !running {
            return Ok(false);
        }
        requeue_in_tx(&tx, item.batch_id, index, None, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// Counts a failed attempt of a running item. Below `max_attempts` the item is queued
    /// again, or cancelled if its batch is being cancelled; at the cap it fails. A failed or
    /// cancelled item's reservation is released in the same transaction. Returns the item's
    /// new state, or `None` if the item was not running.
    pub fn retry_or_fail_batch_item(
        &self,
        item: BatchItemRef<'_>,
        max_attempts: u32,
        error: ItemError<'_>,
        now_unix: u64,
    ) -> Result<Option<BatchItemStatus>, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let index = to_i64(item.item_index)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempts: Option<i64> = tx
            .query_row(
                "SELECT attempts FROM batch_items
                 WHERE batch_id = ?1 AND item_index = ?2 AND status = 'running'
                   AND reservation_held = 1",
                params![item.batch_id, index],
                |r| r.get(0),
            )
            .optional()?;
        let Some(attempts) = attempts else {
            return Ok(None);
        };
        let attempts = attempts
            .checked_add(1)
            .ok_or(LedgerStoreError::IntegerRange)?;
        tx.execute(
            "UPDATE batch_items SET attempts = ?3 WHERE batch_id = ?1 AND item_index = ?2",
            params![item.batch_id, index, attempts],
        )?;
        let status = if attempts >= i64::from(max_attempts) {
            fail_item_in_tx(&tx, item.batch_id, index, error, now)?;
            BatchItemStatus::Failed
        } else {
            requeue_in_tx(&tx, item.batch_id, index, Some(error), now)?
        };
        tx.commit()?;
        Ok(Some(status))
    }

    /// Fails a running item and releases its reservation, in one transaction. Returns `false`
    /// if the item was not running.
    pub fn fail_batch_item(
        &self,
        item: BatchItemRef<'_>,
        error: ItemError<'_>,
        now_unix: u64,
    ) -> Result<bool, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let index = to_i64(item.item_index)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let running: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM batch_items
                 WHERE batch_id = ?1 AND item_index = ?2 AND status = 'running'
                   AND reservation_held = 1",
                params![item.batch_id, index],
                |r| r.get(0),
            )
            .optional()?;
        if running.is_none() {
            return Ok(false);
        }
        fail_item_in_tx(&tx, item.batch_id, index, error, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// Records the receipt of a running batch item exactly as
    /// [`LedgerStore::record_completed_job`] does, and in the same transaction marks the item
    /// `succeeded` with its response and releases its reservation from the batch.
    ///
    /// `job.reserved_micro_usd` must equal the item's reservation and `job.key_hash` the
    /// batch's key.
    pub fn record_completed_batch_item(
        &self,
        job: &CompletedJob<'_>,
        item: BatchItemRef<'_>,
        response_json: &str,
    ) -> Result<StoredReceipt, LedgerStoreError> {
        let checked = check_completed_job(job)?;
        let index = to_i64(item.item_index)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(i64, String)> = tx
            .query_row(
                "SELECT i.reservation_micro_usd, b.key_hash
                 FROM batch_items i JOIN batches b ON b.batch_id = i.batch_id
                 WHERE i.batch_id = ?1 AND i.item_index = ?2 AND i.status = 'running'
                   AND i.reservation_held = 1",
                params![item.batch_id, index],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((reservation, key_hash)) = row else {
            return Err(LedgerStoreError::Invalid("the batch item is not running"));
        };
        if to_u64(reservation)? != job.reserved_micro_usd || key_hash != job.key_hash.as_str() {
            return Err(LedgerStoreError::Invalid(
                "the job's reservation is not the batch item's",
            ));
        }
        let stored = apply_completed_job(&tx, job, &checked, self.holdback_window_secs)?;
        tx.execute(
            "UPDATE batch_items
             SET status = 'succeeded', reservation_held = 0, response_json = ?3,
                 receipt_job_hash = ?4, error_code = NULL, error_message = NULL,
                 attempts = attempts + 1, lease_until = NULL, updated_at = ?5
             WHERE batch_id = ?1 AND item_index = ?2",
            params![
                item.batch_id,
                index,
                response_json,
                checked.job_hash,
                checked.now
            ],
        )?;
        let left: i64 = tx.query_row(
            "SELECT reserved_micro_usd FROM batches WHERE batch_id = ?1",
            params![item.batch_id],
            |r| r.get(0),
        )?;
        let left = left
            .checked_sub(reservation)
            .filter(|l| *l >= 0)
            .ok_or_else(|| LedgerStoreError::Corrupt("the batch reservation is short".into()))?;
        tx.execute(
            "UPDATE batches SET reserved_micro_usd = ?2 WHERE batch_id = ?1",
            params![item.batch_id, left],
        )?;
        finish_batch_if_done(&tx, item.batch_id, checked.now)?;
        tx.commit()?;
        Ok(stored)
    }

    /// Puts back in the queue every running item whose lease ended at or before `now_unix`,
    /// in one transaction. An item of a batch that is being cancelled is cancelled instead and
    /// its reservation released. Items whose lease still runs belong to a live worker and are
    /// left alone. A recovered item's reservation is still held and no receipt was recorded for
    /// it, so running it again is safe. Returns the number of items recovered.
    pub fn recover_running_batch_items(&self, now_unix: u64) -> Result<u64, LedgerStoreError> {
        let now = to_i64(now_unix)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stale: Vec<(String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT batch_id, item_index FROM batch_items
                 WHERE status = 'running' AND reservation_held = 1
                   AND (lease_until IS NULL OR lease_until <= ?1)
                 ORDER BY batch_id, item_index",
            )?;
            let rows = stmt.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        for (batch_id, index) in &stale {
            requeue_in_tx(&tx, batch_id, *index, None, now)?;
        }
        tx.commit()?;
        Ok(stale.len() as u64)
    }

    /// Up to `limit` finished items of the batch `batch_id` after `after_index`, in item
    /// order. The caller checks first that the consumer owns the batch.
    pub fn finished_batch_items_page(
        &self,
        batch_id: &str,
        after_index: Option<u64>,
        limit: usize,
    ) -> Result<Vec<BatchItemRecord>, LedgerStoreError> {
        let after = match after_index {
            None => -1,
            Some(i) => to_i64(i)?,
        };
        let limit = to_i64(limit as u64)?;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT item_index, custom_id, status, attempts, response_json, receipt_job_hash,
                    error_code, error_message
             FROM batch_items
             WHERE batch_id = ?1 AND item_index > ?2
               AND status IN ('succeeded', 'failed', 'cancelled')
             ORDER BY item_index LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![batch_id, after, limit], read_item_row)?;
        rows.map(|row| decode_item_row(row?)).collect()
    }
}

/// Forfeits a provider's whole holdback inside `tx`. Returns the amount.
fn forfeit_in_tx(tx: &Connection, provider: &Address, now: i64) -> Result<u64, LedgerStoreError> {
    let provider = format_hex(provider);
    let row: Option<(i64, i64)> = tx
        .query_row(
            "SELECT holdback_micro_usd, forfeited_micro_usd
             FROM provider_balances WHERE provider = ?1",
            params![provider],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    tx.execute(
        "UPDATE holdback_lots SET status = 'forfeited', settled_at = ?2
         WHERE provider = ?1 AND status = 'locked'",
        params![provider, now],
    )?;
    let Some((holdback, forfeited)) = row else {
        return Ok(0);
    };
    if holdback < 0 {
        return Err(LedgerStoreError::Corrupt("a negative holdback".into()));
    }
    if holdback == 0 {
        return Ok(0);
    }
    let forfeited = forfeited
        .checked_add(holdback)
        .ok_or(LedgerStoreError::IntegerRange)?;
    tx.execute(
        "UPDATE provider_balances
         SET holdback_micro_usd = 0, forfeited_micro_usd = ?2, updated_at = ?3
         WHERE provider = ?1",
        params![provider, forfeited, now],
    )?;
    to_u64(holdback)
}

fn parse_class(text: &str) -> Result<PrivacyClass, LedgerStoreError> {
    PrivacyClass::parse(text)
        .ok_or_else(|| LedgerStoreError::Corrupt(format!("privacy class {text:?}")))
}

fn owns_batch(
    conn: &Connection,
    batch_id: &str,
    consumer_id: &str,
) -> Result<bool, LedgerStoreError> {
    Ok(conn
        .prepare("SELECT 1 FROM batches WHERE batch_id = ?1 AND consumer_id = ?2")?
        .exists(params![batch_id, consumer_id])?)
}

/// Reads a batch and its item counts, if `consumer_id` owns it.
fn read_batch(
    conn: &Connection,
    batch_id: &str,
    consumer_id: &str,
) -> Result<Option<BatchRecord>, LedgerStoreError> {
    let row = conn
        .query_row(
            "SELECT model_id, privacy_class, status, created_at, completed_at, cancelled_at,
                    reserved_micro_usd, item_count
             FROM batches WHERE batch_id = ?1 AND consumer_id = ?2",
            params![batch_id, consumer_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((model, class, status, created, completed, cancelled, reserved, total)) = row else {
        return Ok(None);
    };
    let mut counts = BatchCounts {
        total: to_u64(total)?,
        ..BatchCounts::default()
    };
    let mut stmt = conn
        .prepare("SELECT status, COUNT(*) FROM batch_items WHERE batch_id = ?1 GROUP BY status")?;
    let rows = stmt.query_map(params![batch_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (status, n) = row?;
        let n = to_u64(n)?;
        match BatchItemStatus::parse(&status)? {
            BatchItemStatus::Queued => counts.queued = n,
            BatchItemStatus::Running => counts.running = n,
            BatchItemStatus::Succeeded => counts.succeeded = n,
            BatchItemStatus::Failed => counts.failed = n,
            BatchItemStatus::Cancelled => counts.cancelled = n,
        }
    }
    Ok(Some(BatchRecord {
        batch_id: batch_id.to_owned(),
        consumer_id: consumer_id.to_owned(),
        model_id: ModelId::new(model)
            .map_err(|e| LedgerStoreError::Corrupt(format!("model: {e}")))?,
        privacy_class: parse_class(&class)?,
        status: BatchStatus::parse(&status)?,
        created_at: to_u64(created)?,
        completed_at: completed.map(to_u64).transpose()?,
        cancelled_at: cancelled.map(to_u64).transpose()?,
        reserved_micro_usd: to_u64(reserved)?,
        counts,
    }))
}

/// Gives `amount` of a batch's reservation back to its key, inside `tx`.
fn release_batch_credit(
    tx: &Connection,
    batch_id: &str,
    amount: i64,
) -> Result<(), LedgerStoreError> {
    if amount == 0 {
        return Ok(());
    }
    let (key_hash, left): (String, i64) = tx.query_row(
        "SELECT key_hash, reserved_micro_usd FROM batches WHERE batch_id = ?1",
        params![batch_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let left = left
        .checked_sub(amount)
        .filter(|l| *l >= 0)
        .ok_or_else(|| LedgerStoreError::Corrupt("the batch reservation is short".into()))?;
    let key_hash = KeyHash(key_hash);
    let (_, reserved) = key_amounts(tx, &key_hash)?;
    let reserved = reserved
        .checked_sub(amount)
        .filter(|r| *r >= 0)
        .ok_or_else(|| LedgerStoreError::Corrupt("a release exceeds the reserved credit".into()))?;
    tx.execute(
        "UPDATE api_keys SET reserved_micro_usd = ?1 WHERE key_hash = ?2",
        params![reserved, key_hash.as_str()],
    )?;
    tx.execute(
        "UPDATE batches SET reserved_micro_usd = ?2 WHERE batch_id = ?1",
        params![batch_id, left],
    )?;
    Ok(())
}

/// Fails an item whose reservation is held and releases it, inside `tx`.
fn fail_item_in_tx(
    tx: &Connection,
    batch_id: &str,
    index: i64,
    error: ItemError<'_>,
    now: i64,
) -> Result<(), LedgerStoreError> {
    let reservation: i64 = tx.query_row(
        "SELECT reservation_micro_usd FROM batch_items
         WHERE batch_id = ?1 AND item_index = ?2 AND reservation_held = 1",
        params![batch_id, index],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE batch_items
         SET status = 'failed', reservation_held = 0, error_code = ?3, error_message = ?4,
             lease_until = NULL, updated_at = ?5
         WHERE batch_id = ?1 AND item_index = ?2",
        params![batch_id, index, error.code, error.message, now],
    )?;
    release_batch_credit(tx, batch_id, reservation)?;
    finish_batch_if_done(tx, batch_id, now)
}

/// Ends a batch whose items have all ended: `completed`, or `cancelled` if it was cancelled.
fn finish_batch_if_done(tx: &Connection, batch_id: &str, now: i64) -> Result<(), LedgerStoreError> {
    let open: i64 = tx.query_row(
        "SELECT COUNT(*) FROM batch_items
         WHERE batch_id = ?1 AND status IN ('queued', 'running')",
        params![batch_id],
        |r| r.get(0),
    )?;
    if open > 0 {
        return Ok(());
    }
    tx.execute(
        "UPDATE batches SET
             status = CASE status WHEN 'cancelling' THEN 'cancelled' ELSE 'completed' END,
             completed_at = ?2
         WHERE batch_id = ?1 AND status IN ('in_progress', 'cancelling')",
        params![batch_id, now],
    )?;
    Ok(())
}

/// The error message of an item cancelled with its batch.
const CANCELLED_MESSAGE: &str = "the batch was cancelled before this item ran";

/// Returns a running item to the queue inside `tx`, recording `error` when given. If the
/// item's batch is `cancelling` or `cancelled`, the item is cancelled instead: its reservation
/// goes back to the key and the batch ends once no item is queued or running. Returns the
/// item's new state.
fn requeue_in_tx(
    tx: &Connection,
    batch_id: &str,
    index: i64,
    error: Option<ItemError<'_>>,
    now: i64,
) -> Result<BatchItemStatus, LedgerStoreError> {
    let batch_status: String = tx.query_row(
        "SELECT status FROM batches WHERE batch_id = ?1",
        params![batch_id],
        |r| r.get(0),
    )?;
    if matches!(
        BatchStatus::parse(&batch_status)?,
        BatchStatus::Cancelling | BatchStatus::Cancelled
    ) {
        let reservation: i64 = tx.query_row(
            "SELECT CASE reservation_held WHEN 1 THEN reservation_micro_usd ELSE 0 END
             FROM batch_items WHERE batch_id = ?1 AND item_index = ?2",
            params![batch_id, index],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE batch_items
             SET status = 'cancelled', reservation_held = 0, error_code = 'cancelled',
                 error_message = ?3, lease_until = NULL, updated_at = ?4
             WHERE batch_id = ?1 AND item_index = ?2",
            params![batch_id, index, CANCELLED_MESSAGE, now],
        )?;
        release_batch_credit(tx, batch_id, reservation)?;
        finish_batch_if_done(tx, batch_id, now)?;
        return Ok(BatchItemStatus::Cancelled);
    }
    match error {
        Some(e) => tx.execute(
            "UPDATE batch_items SET status = 'queued', error_code = ?3, error_message = ?4,
                 lease_until = NULL, updated_at = ?5
             WHERE batch_id = ?1 AND item_index = ?2",
            params![batch_id, index, e.code, e.message, now],
        )?,
        None => tx.execute(
            "UPDATE batch_items SET status = 'queued', lease_until = NULL, updated_at = ?3
             WHERE batch_id = ?1 AND item_index = ?2",
            params![batch_id, index, now],
        )?,
    };
    Ok(BatchItemStatus::Queued)
}

/// The columns of one `batch_items` row as [`read_item_row`] reads them.
type ItemRow = (
    i64,
    String,
    String,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn read_item_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ItemRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    ))
}

fn decode_item_row(row: ItemRow) -> Result<BatchItemRecord, LedgerStoreError> {
    let (index, custom_id, status, attempts, response, receipt, code, message) = row;
    Ok(BatchItemRecord {
        item_index: to_u64(index)?,
        custom_id,
        status: BatchItemStatus::parse(&status)?,
        attempts: u32::try_from(attempts).map_err(|_| LedgerStoreError::IntegerRange)?,
        response_json: response,
        receipt_job_hash: receipt,
        error_code: code,
        error_message: message,
    })
}

/// One row of the `receipts` table, in the order of [`RECEIPT_COLUMNS`].
type ReceiptRow = (
    String,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
    i64,
);

fn read_receipt_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReceiptRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
    ))
}

fn decode_receipt_row(row: ReceiptRow) -> Result<StoredReceipt, LedgerStoreError> {
    let (json, psig, csig, amount, fee, available, holdback, created, chain_id, contract, epoch) =
        row;
    let (Some(chain_id), Some(contract)) = (chain_id, contract) else {
        return Err(LedgerStoreError::Corrupt(
            "the receipt has no recorded domain".into(),
        ));
    };
    let domain = Eip712Domain {
        chain_id: to_u64(chain_id)?,
        verifying_contract: parse_hex_fixed(&contract)
            .map_err(|e| LedgerStoreError::Corrupt(format!("verifying contract: {e}")))?,
    };
    let receipt: Receipt = serde_json::from_str(&json)
        .map_err(|e| LedgerStoreError::Corrupt(format!("receipt json: {e}")))?;
    if to_u64(epoch)? != receipt.epoch {
        return Err(LedgerStoreError::Corrupt(format!(
            "the receipt names epoch {}, but its row is in epoch {epoch}",
            receipt.epoch
        )));
    }
    let provider_signature = parse_hex_vec(&psig)
        .map_err(|e| LedgerStoreError::Corrupt(format!("provider signature: {e}")))?;
    let coordinator_signature = parse_hex_vec(&csig)
        .map_err(|e| LedgerStoreError::Corrupt(format!("coordinator signature: {e}")))?;
    let amount = to_u64(amount)?;
    let fee = to_u64(fee)?;
    Ok(StoredReceipt {
        receipt,
        domain,
        provider_signature,
        coordinator_signature,
        split: ReceiptSplit {
            amount,
            fee,
            credit: amount.saturating_sub(fee),
            holdback: to_u64(holdback)?,
            available: to_u64(available)?,
        },
        created_at: to_u64(created)?,
    })
}

/// The epoch to compare rows with. No row holds an epoch above `i64::MAX`, so a higher bound
/// selects the same rows.
fn epoch_bound(epoch: u64) -> i64 {
    i64::try_from(epoch).unwrap_or(i64::MAX)
}

/// Runs a receipt query with one epoch parameter and pairs each receipt with its struct hash.
fn query_receipts(
    conn: &Connection,
    sql: &str,
    epoch: i64,
) -> Result<Vec<(Bytes32, StoredReceipt)>, LedgerStoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![epoch], read_receipt_row)?;
    let mut out = Vec::new();
    for row in rows {
        let stored = decode_receipt_row(row?)?;
        out.push((stored.receipt.struct_hash(), stored));
    }
    Ok(out)
}

/// The receipts of one epoch with their struct hashes, ascending by struct hash.
fn receipts_of_epoch(
    conn: &Connection,
    epoch: u64,
) -> Result<Vec<(Bytes32, StoredReceipt)>, LedgerStoreError> {
    let Ok(epoch) = i64::try_from(epoch) else {
        return Ok(Vec::new());
    };
    let mut rows = query_receipts(
        conn,
        &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE epoch = ?1"),
        epoch,
    )?;
    rows.sort_unstable_by_key(|(hash, _)| *hash);
    if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(LedgerStoreError::Corrupt(
            "two receipts of one epoch have the same struct hash".into(),
        ));
    }
    Ok(rows)
}

/// The cumulative payout tree over epochs `0..=epoch`.
///
/// SQLite sums each column per provider and reports an error if a sum leaves the 64-bit range.
/// The sums are then added in `u128`.
fn cumulative_payouts(
    conn: &Connection,
    epoch: u64,
    fee_address: Address,
) -> Result<PayoutTree, LedgerStoreError> {
    let mut stmt = conn.prepare(
        "SELECT provider, SUM(available_micro_usd), SUM(holdback_micro_usd), SUM(fee_micro_usd)
         FROM receipts WHERE epoch <= ?1 GROUP BY provider",
    )?;
    let rows = stmt.query_map(params![epoch_bound(epoch)], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    let pays_fee = fee_address != [0u8; 20];
    let mut amounts: BTreeMap<Address, u128> = BTreeMap::new();
    for row in rows {
        let (provider, available, holdback, fee) = row?;
        let provider: Address = parse_hex_fixed(&provider)
            .map_err(|e| LedgerStoreError::Corrupt(format!("provider: {e}")))?;
        let earned = u128::from(to_u64(available)?) + u128::from(to_u64(holdback)?);
        *amounts.entry(provider).or_default() += earned;
        if pays_fee {
            *amounts.entry(fee_address).or_default() += u128::from(to_u64(fee)?);
        }
    }
    let leaves = amounts.into_iter().filter(|(_, amount)| *amount != 0).map(
        |(account, cumulative_amount)| PayoutLeaf {
            account,
            cumulative_amount,
        },
    );
    Ok(PayoutTree::build(leaves)?)
}

/// The balance and reserved credit of a key, read inside a transaction.
fn key_amounts(conn: &Connection, key_hash: &KeyHash) -> Result<(i64, i64), LedgerStoreError> {
    conn.query_row(
        "SELECT credit_balance_micro_usd, reserved_micro_usd FROM api_keys WHERE key_hash = ?1",
        params![key_hash.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .ok_or(LedgerStoreError::UnknownKey)
}

/// Creates the schema and upgrades an older ledger, in one `IMMEDIATE` transaction: missing
/// columns are added and receipts recorded before holdback lots existed gain their lot. Two
/// processes that open one ledger at once apply the upgrade once.
fn migrate(conn: &mut Connection, holdback_window_secs: u64) -> Result<(), LedgerStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    // Ledgers created before these columns existed gain them here.
    ensure_column(
        &tx,
        "api_keys",
        "reserved_micro_usd",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column(&tx, "receipts", "chain_id", "INTEGER")?;
    ensure_column(&tx, "receipts", "verifying_contract", "TEXT")?;
    ensure_column(
        &tx,
        "provider_balances",
        "forfeited_micro_usd",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column(&tx, "batch_items", "lease_until", "INTEGER")?;
    backfill_holdback_lots(&tx, holdback_window_secs)?;
    tx.commit()?;
    Ok(())
}

/// When a holdback recorded at `completed_at` unlocks, as a database integer.
fn unlock_time(completed_at: u64, holdback_window_secs: u64) -> i64 {
    i64::try_from(completed_at.saturating_add(holdback_window_secs)).unwrap_or(i64::MAX)
}

/// Gives every receipt with a holdback but no lot a `locked` lot that unlocks
/// `holdback_window_secs` after the receipt's `completed_at`, inside `tx`. A provider's locked
/// lots never exceed its holdback balance, so a lot that does not fit is not created. Returns
/// the number of lots created.
fn backfill_holdback_lots(
    tx: &Connection,
    holdback_window_secs: u64,
) -> Result<u64, LedgerStoreError> {
    let missing: Vec<(String, String, i64, i64, i64)> = {
        let mut stmt = tx.prepare(
            "SELECT r.provider, r.job_hash, r.holdback_micro_usd, r.created_at, r.completed_at
             FROM receipts r
             WHERE r.holdback_micro_usd > 0
               AND NOT EXISTS (SELECT 1 FROM holdback_lots l WHERE l.job_hash = r.job_hash)
             ORDER BY r.provider, r.completed_at, r.job_hash",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let mut room: HashMap<String, i64> = HashMap::new();
    let mut created = 0u64;
    for (provider, job_hash, amount, created_at, completed_at) in missing {
        let left = match room.get(&provider) {
            Some(left) => *left,
            None => tx.query_row(
                "SELECT
                     COALESCE((SELECT holdback_micro_usd FROM provider_balances
                               WHERE provider = ?1), 0)
                   - COALESCE((SELECT SUM(amount_micro_usd) FROM holdback_lots
                               WHERE provider = ?1 AND status = 'locked'), 0)",
                params![provider],
                |r| r.get(0),
            )?,
        };
        if amount > left {
            room.insert(provider, left);
            continue;
        }
        tx.execute(
            "INSERT INTO holdback_lots
                 (provider, job_hash, amount_micro_usd, created_at, unlocks_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'locked')",
            params![
                provider,
                job_hash,
                amount,
                created_at,
                unlock_time(to_u64(completed_at)?, holdback_window_secs)
            ],
        )?;
        room.insert(provider, left - amount);
        created += 1;
    }
    Ok(created)
}

/// Adds a column to a table that was created without it. A column that another connection
/// added first is accepted.
fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    declaration: &str,
) -> Result<(), LedgerStoreError> {
    let present = conn
        .prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?
        .exists(params![table, column])?;
    if present {
        return Ok(());
    }
    match conn.execute_batch(&format!(
        "ALTER TABLE {table} ADD COLUMN {column} {declaration}"
    )) {
        Ok(()) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(_, Some(msg)))
            if msg.contains("duplicate column name") =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn to_i64(v: u64) -> Result<i64, LedgerStoreError> {
    i64::try_from(v).map_err(|_| LedgerStoreError::IntegerRange)
}

fn to_u64(v: i64) -> Result<u64, LedgerStoreError> {
    u64::try_from(v).map_err(|_| LedgerStoreError::Corrupt(format!("negative amount {v}")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn sealed_claim_is_atomic_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let first = LedgerStore::open(&path).unwrap();
        let second = LedgerStore::open(&path).unwrap();
        let results = std::thread::scope(|scope| {
            let a = scope.spawn(move || first.claim_sealed_job(&[7; 32]).unwrap());
            let b = scope.spawn(move || second.claim_sealed_job(&[7; 32]).unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(results.0, results.1);
        assert!(!LedgerStore::open(&path)
            .unwrap()
            .claim_sealed_job(&[7; 32])
            .unwrap());
    }
    use super::*;
    use flotilla_protocol::{ModelId, SigningKey};

    struct Fixture {
        store: LedgerStore,
        domain: Eip712Domain,
        provider: SigningKey,
        coordinator: SigningKey,
        price: ModelPrice,
        key_hash: KeyHash,
    }

    fn key(n: u8) -> SigningKey {
        let mut b = [0u8; 32];
        b[31] = n;
        SigningKey::from_bytes(&b).unwrap()
    }

    fn fixture() -> Fixture {
        let store = LedgerStore::open_in_memory().unwrap();
        let rec = store
            .seed_api_key("sk-test", "consumer-1", PrivacyClass::P0, 1_000_000)
            .unwrap();
        Fixture {
            store,
            domain: Eip712Domain {
                chain_id: 137,
                verifying_contract: [0x11; 20],
            },
            provider: key(7),
            coordinator: key(9),
            price: ModelPrice {
                model_id: ModelId::new("m-1").unwrap(),
                input_micro_usd_per_million: 1_000_000,
                output_micro_usd_per_million: 2_000_000,
            },
            key_hash: rec.key_hash,
        }
    }

    impl Fixture {
        fn receipt(&self, job: u8, epoch: u64) -> Receipt {
            Receipt {
                epoch,
                job_hash: [job; 32],
                model_id: self.price.model_id.clone(),
                privacy_class: PrivacyClass::P0,
                input_tokens: 1000,
                output_tokens: 500,
                provider: self.provider.address(),
                consumer_id: "consumer-1".into(),
                coordinator: self.coordinator.address(),
                started_at: 100,
                completed_at: 110,
            }
        }

        fn sigs(&self, r: &Receipt) -> (Vec<u8>, Vec<u8>) {
            (
                self.provider
                    .sign_receipt(&self.domain, r)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
                self.coordinator
                    .sign_countersignature(&self.domain, r)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
        }

        fn cost(&self, r: &Receipt) -> u64 {
            split_receipt(0, 0, &self.price, r.input_tokens, r.output_tokens)
                .unwrap()
                .amount
        }

        /// Reserves the exact cost of `r`, then records it.
        fn record(&self, r: &Receipt) -> Result<StoredReceipt, LedgerStoreError> {
            let cost = self.cost(r);
            self.store.reserve_credit(&self.key_hash, cost)?;
            self.record_reserved(r, cost)
        }

        fn record_reserved(
            &self,
            r: &Receipt,
            reserved: u64,
        ) -> Result<StoredReceipt, LedgerStoreError> {
            let (p, c) = self.sigs(r);
            self.store.record_completed_job(&CompletedJob {
                domain: &self.domain,
                receipt: r,
                provider_signature: &p,
                coordinator_signature: &c,
                key_hash: &self.key_hash,
                price: &self.price,
                reserved_micro_usd: reserved,
                fee_bps: 1000,
                holdback_bps: 2000,
                now: 120,
            })
        }

        fn reserved(&self) -> i64 {
            self.store
                .lookup_api_key("sk-test")
                .unwrap()
                .unwrap()
                .reserved_micro_usd
        }

        fn balance(&self) -> i64 {
            self.store
                .lookup_api_key("sk-test")
                .unwrap()
                .unwrap()
                .credit_balance_micro_usd
        }
    }

    #[test]
    fn stores_only_the_hash_of_a_key() {
        let f = fixture();
        let conn = f.store.conn();
        let stored: String = conn
            .query_row("SELECT key_hash FROM api_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, hex::encode(sha256(b"sk-test")));
        assert_ne!(stored, "sk-test");
    }

    #[test]
    fn looks_up_keys_by_token() {
        let f = fixture();
        let rec = f.store.lookup_api_key("sk-test").unwrap().unwrap();
        assert_eq!(rec.consumer_id, "consumer-1");
        assert_eq!(rec.default_privacy_class, PrivacyClass::P0);
        assert_eq!(rec.credit_balance_micro_usd, 1_000_000);
        assert!(f.store.lookup_api_key("sk-other").unwrap().is_none());
    }

    #[test]
    fn seeding_an_existing_key_does_not_refill_it() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        let before = f.balance();
        let again = f
            .store
            .seed_api_key("sk-test", "consumer-1", PrivacyClass::P1, 9_999_999)
            .unwrap();
        assert_eq!(again.credit_balance_micro_usd, before);
        assert_eq!(again.default_privacy_class, PrivacyClass::P0);
    }

    #[test]
    fn seeding_refuses_bad_arguments() {
        let f = fixture();
        assert!(f.store.seed_api_key("", "c", PrivacyClass::P0, 1).is_err());
        assert!(f.store.seed_api_key("t", "", PrivacyClass::P0, 1).is_err());
        assert!(f
            .store
            .seed_api_key("t", &"c".repeat(129), PrivacyClass::P0, 1)
            .is_err());
    }

    #[test]
    fn records_a_job_and_moves_credit() {
        let f = fixture();
        let r = f.receipt(1, 1);
        let stored = f.record(&r).unwrap();
        // 1000 * 1.0 + 500 * 2.0 = 2000 micro-USD; fee 10%; holdback 20% of the rest.
        assert_eq!(stored.split.amount, 2000);
        assert_eq!(stored.split.fee, 200);
        assert_eq!(stored.split.holdback, 360);
        assert_eq!(stored.split.available, 1440);
        assert_eq!(f.balance(), 1_000_000 - 2000);
        let bal = f
            .store
            .get_provider_balance(&f.provider.address())
            .unwrap()
            .unwrap();
        assert_eq!(bal.available_micro_usd, 1440);
        assert_eq!(bal.holdback_micro_usd, 360);

        let back = f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .unwrap();
        assert_eq!(back, stored);
        verify_dual_signed_receipt(
            &f.domain,
            &back.receipt,
            &back.provider_signature,
            &back.coordinator_signature,
        )
        .unwrap();
    }

    #[test]
    fn credits_accumulate_per_provider() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.record(&f.receipt(2, 1)).unwrap();
        let bal = f
            .store
            .get_provider_balance(&f.provider.address())
            .unwrap()
            .unwrap();
        assert_eq!(bal.available_micro_usd, 2880);
        assert_eq!(bal.holdback_micro_usd, 720);
    }

    #[test]
    fn refuses_a_replayed_job_hash_in_any_epoch() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        let balance = f.balance();

        assert!(matches!(
            f.record(&f.receipt(1, 1)),
            Err(LedgerStoreError::DuplicateJobHash(_))
        ));
        assert!(matches!(
            f.record(&f.receipt(1, 2)),
            Err(LedgerStoreError::DuplicateJobHash(_))
        ));
        assert_eq!(f.balance(), balance);
        let bal = f
            .store
            .get_provider_balance(&f.provider.address())
            .unwrap()
            .unwrap();
        assert_eq!(bal.available_micro_usd, 1440);
    }

    #[test]
    fn the_job_hash_column_is_unique_on_its_own() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        let conn = f.store.conn();
        let err = conn
            .execute(
                "INSERT INTO receipts SELECT * FROM receipts WHERE job_hash = ?1",
                params![format_hex(&[1u8; 32])],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::ConstraintViolation
        ));
    }

    #[test]
    fn refuses_a_bad_countersignature_and_changes_nothing() {
        let f = fixture();
        let r = f.receipt(1, 1);
        let (p, _) = f.sigs(&r);
        let wrong = key(42)
            .sign_digest(&r.countersignature_digest(&f.domain))
            .unwrap()
            .to_bytes();
        let res = f.store.record_completed_job(&CompletedJob {
            domain: &f.domain,
            receipt: &r,
            provider_signature: &p,
            coordinator_signature: &wrong,
            key_hash: &f.key_hash,
            price: &f.price,
            reserved_micro_usd: 2000,
            fee_bps: 0,
            holdback_bps: 0,
            now: 1,
        });
        assert!(matches!(res, Err(LedgerStoreError::Verify(_))));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.balance(), 1_000_000);
    }

    #[test]
    fn refuses_a_key_of_another_consumer_and_rolls_back() {
        let f = fixture();
        let other = f
            .store
            .seed_api_key("sk-other", "consumer-2", PrivacyClass::P0, 5)
            .unwrap();
        let r = f.receipt(1, 1);
        let (p, c) = f.sigs(&r);
        let res = f.store.record_completed_job(&CompletedJob {
            domain: &f.domain,
            receipt: &r,
            provider_signature: &p,
            coordinator_signature: &c,
            key_hash: &other.key_hash,
            price: &f.price,
            reserved_micro_usd: 2000,
            fee_bps: 0,
            holdback_bps: 0,
            now: 1,
        });
        assert!(matches!(res, Err(LedgerStoreError::KeyConsumer)));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert!(f
            .store
            .get_provider_balance(&f.provider.address())
            .unwrap()
            .is_none());
    }

    #[test]
    fn refuses_a_price_for_another_model() {
        let f = fixture();
        let mut r = f.receipt(1, 1);
        r.model_id = ModelId::new("m-2").unwrap();
        assert!(matches!(
            f.record(&r),
            Err(LedgerStoreError::PriceModel { .. })
        ));
    }

    #[test]
    fn seeding_refuses_tokens_the_http_api_cannot_carry() {
        let f = fixture();
        for bad in [" sk", "sk ", "sk\t", "s\u{e9}k", &"k".repeat(513)] {
            assert!(
                f.store.seed_api_key(bad, "c", PrivacyClass::P0, 1).is_err(),
                "{bad:?}"
            );
        }
        assert!(f
            .store
            .seed_api_key(&"k".repeat(512), "c", PrivacyClass::P0, 1)
            .is_ok());
        assert!(is_valid_api_token("sk with space"));
        assert!(!is_valid_api_token(""));
    }

    #[test]
    fn reservations_refuse_an_overdraft() {
        let f = fixture();
        f.store.reserve_credit(&f.key_hash, 600_000).unwrap();
        assert!(matches!(
            f.store.reserve_credit(&f.key_hash, 600_000),
            Err(LedgerStoreError::InsufficientCredit)
        ));
        assert_eq!(f.reserved(), 600_000);
        f.store.release_reservation(&f.key_hash, 600_000).unwrap();
        assert_eq!(f.reserved(), 0);
        f.store.reserve_credit(&f.key_hash, 1_000_000).unwrap();
        assert!(matches!(
            f.store.reserve_credit(&f.key_hash, 0),
            Err(LedgerStoreError::InsufficientCredit)
        ));
        assert_eq!(f.balance(), 1_000_000);
    }

    #[test]
    fn a_release_cannot_exceed_the_reserved_credit() {
        let f = fixture();
        f.store.reserve_credit(&f.key_hash, 10).unwrap();
        assert!(f.store.release_reservation(&f.key_hash, 11).is_err());
        assert_eq!(f.reserved(), 10);
        assert!(matches!(
            f.store.reserve_credit(&KeyHash::of_token("sk-none"), 1),
            Err(LedgerStoreError::UnknownKey)
        ));
    }

    #[test]
    fn recording_debits_the_cost_and_releases_the_whole_reservation() {
        let f = fixture();
        f.store.reserve_credit(&f.key_hash, 5000).unwrap();
        f.record_reserved(&f.receipt(1, 1), 5000).unwrap();
        assert_eq!(f.balance(), 1_000_000 - 2000);
        assert_eq!(f.reserved(), 0);
    }

    #[test]
    fn refuses_a_cost_above_the_reservation() {
        let f = fixture();
        f.store.reserve_credit(&f.key_hash, 1999).unwrap();
        let r = f.receipt(1, 1);
        assert!(matches!(
            f.record_reserved(&r, 1999),
            Err(LedgerStoreError::ReservationExceeded {
                amount: 2000,
                reserved: 1999
            })
        ));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.balance(), 1_000_000);
        assert_eq!(f.reserved(), 1999);
    }

    #[test]
    fn refuses_a_reservation_that_is_not_held() {
        let f = fixture();
        let r = f.receipt(1, 1);
        assert!(matches!(
            f.record_reserved(&r, 2000),
            Err(LedgerStoreError::Corrupt(_))
        ));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.balance(), 1_000_000);
    }

    #[test]
    fn a_provider_credit_overflow_changes_nothing() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.store
            .conn()
            .execute(
                "UPDATE provider_balances SET available_micro_usd = ?1",
                params![i64::MAX - 10],
            )
            .unwrap();
        let before = f.balance();
        let r = f.receipt(2, 1);
        assert!(matches!(f.record(&r), Err(LedgerStoreError::IntegerRange)));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.balance(), before);
        let stored: (String, i64) = f
            .store
            .conn()
            .query_row(
                "SELECT typeof(available_micro_usd), available_micro_usd FROM provider_balances",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored, ("integer".to_owned(), i64::MAX - 10));
    }

    #[test]
    fn a_consumer_debit_underflow_changes_nothing() {
        let f = fixture();
        f.store
            .conn()
            .execute(
                "UPDATE api_keys SET credit_balance_micro_usd = ?1, reserved_micro_usd = 2000",
                params![i64::MIN + 1],
            )
            .unwrap();
        let r = f.receipt(1, 1);
        assert!(matches!(
            f.record_reserved(&r, 2000),
            Err(LedgerStoreError::IntegerRange)
        ));
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.balance(), i64::MIN + 1);
    }

    #[test]
    fn a_receipt_keeps_the_domain_it_was_signed_under() {
        let mut f = fixture();
        f.domain = Eip712Domain {
            chain_id: 80_002,
            verifying_contract: [0x22; 20],
        };
        let r = f.receipt(1, 1);
        f.record(&r).unwrap();
        let back = f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .unwrap();
        assert_eq!(back.domain, f.domain);
    }

    #[test]
    fn opening_an_older_ledger_adds_the_new_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE api_keys (key_hash TEXT PRIMARY KEY, consumer_id TEXT NOT NULL,
                     default_privacy_class TEXT NOT NULL, credit_balance_micro_usd INTEGER NOT NULL);
                 INSERT INTO api_keys VALUES ('h', 'c', 'p0', 7);
                 CREATE TABLE receipts (job_hash TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
                     provider TEXT NOT NULL, consumer_id TEXT NOT NULL, coordinator TEXT NOT NULL,
                     model_id TEXT NOT NULL, privacy_class TEXT NOT NULL,
                     input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
                     started_at INTEGER NOT NULL, completed_at INTEGER NOT NULL,
                     receipt_json TEXT NOT NULL, provider_sig TEXT NOT NULL,
                     coordinator_sig TEXT NOT NULL, amount_micro_usd INTEGER NOT NULL,
                     fee_micro_usd INTEGER NOT NULL, available_micro_usd INTEGER NOT NULL,
                     holdback_micro_usd INTEGER NOT NULL, created_at INTEGER NOT NULL);",
            )
            .unwrap();
        }
        let store = LedgerStore::open(&path).unwrap();
        let rec = store.get_api_key(&KeyHash("h".into())).unwrap().unwrap();
        assert_eq!(rec.reserved_micro_usd, 0);
        assert_eq!(rec.credit_balance_micro_usd, 7);
        drop(store);
        // Opening again finds the columns and changes nothing.
        LedgerStore::open(&path).unwrap();
    }

    #[test]
    fn a_file_ledger_uses_wal_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let job_hash = {
            let mut f = fixture();
            f.store = LedgerStore::open(&path).unwrap();
            f.key_hash = f
                .store
                .seed_api_key("sk-test", "consumer-1", PrivacyClass::P0, 10_000)
                .unwrap()
                .key_hash;
            assert_eq!(f.store.journal_mode().unwrap(), "wal");
            assert!(f.store.foreign_keys_enabled().unwrap());
            let r = f.receipt(3, 1);
            f.record(&r).unwrap();
            r.job_hash
        };
        let store = LedgerStore::open(&path).unwrap();
        assert!(store.get_receipt_by_job_hash(&job_hash).unwrap().is_some());
        assert_eq!(
            store
                .lookup_api_key("sk-test")
                .unwrap()
                .unwrap()
                .credit_balance_micro_usd,
            8_000
        );
    }

    impl Fixture {
        /// Records a job that `provider` ran, with the fixture's 10% fee and 20% holdback.
        fn record_by(
            &self,
            provider: &SigningKey,
            job: u8,
            epoch: u64,
            tokens: (u64, u64),
        ) -> StoredReceipt {
            let r = Receipt {
                provider: provider.address(),
                input_tokens: tokens.0,
                output_tokens: tokens.1,
                ..self.receipt(job, epoch)
            };
            let reserved = self.cost(&r);
            self.store.reserve_credit(&self.key_hash, reserved).unwrap();
            let p = provider.sign_receipt(&self.domain, &r).unwrap().to_bytes();
            let c = self
                .coordinator
                .sign_countersignature(&self.domain, &r)
                .unwrap()
                .to_bytes();
            self.store
                .record_completed_job(&CompletedJob {
                    domain: &self.domain,
                    receipt: &r,
                    provider_signature: &p,
                    coordinator_signature: &c,
                    key_hash: &self.key_hash,
                    price: &self.price,
                    reserved_micro_usd: reserved,
                    fee_bps: 1000,
                    holdback_bps: 2000,
                    now: 120,
                })
                .unwrap()
        }
    }

    /// The payout tree a reader builds from `(account, amount)` pairs.
    fn tree_of(leaves: &[(Address, u128)]) -> PayoutTree {
        PayoutTree::build(
            leaves
                .iter()
                .map(|(account, cumulative_amount)| PayoutLeaf {
                    account: *account,
                    cumulative_amount: *cumulative_amount,
                }),
        )
        .unwrap()
    }

    const NO_FEE_ADDRESS: Address = [0u8; 20];
    /// 1000 prompt tokens and 500 generated tokens cost 2000 micro-USD: fee 200, credit 1800.
    const JOB: (u64, u64) = (1000, 500);

    #[test]
    fn lists_the_receipts_of_one_epoch_in_struct_hash_order() {
        let f = fixture();
        let mut recorded: Vec<StoredReceipt> = (1..=5)
            .map(|job| f.record_by(&f.provider, job, 1, JOB))
            .collect();
        f.record_by(&f.provider, 6, 2, JOB);

        let listed = f.store.list_receipts_for_epoch(1).unwrap();
        recorded.sort_by_key(|s| s.receipt.struct_hash());
        assert_eq!(listed, recorded);
        let hashes: Vec<Bytes32> = listed.iter().map(|s| s.receipt.struct_hash()).collect();
        assert!(hashes.windows(2).all(|pair| pair[0] < pair[1]));
        // Recording order is not hash order, so the sort is doing work.
        let by_job: Vec<u8> = listed.iter().map(|s| s.receipt.job_hash[0]).collect();
        assert_ne!(by_job, vec![1, 2, 3, 4, 5]);

        assert_eq!(f.store.list_receipts_for_epoch(2).unwrap().len(), 1);
        assert!(f.store.list_receipts_for_epoch(0).unwrap().is_empty());
        assert!(f.store.list_receipts_for_epoch(3).unwrap().is_empty());
        assert!(f
            .store
            .list_receipts_for_epoch(u64::MAX)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn lists_the_receipts_up_to_an_epoch_by_epoch_then_struct_hash() {
        let f = fixture();
        for (job, epoch) in [(1, 2), (2, 0), (3, 1), (4, 0), (5, 1), (6, 3)] {
            f.record_by(&f.provider, job, epoch, JOB);
        }
        let listed = f.store.list_receipts_up_to_epoch(1).unwrap();
        assert_eq!(listed.len(), 4);
        let keys: Vec<(u64, Bytes32)> = listed
            .iter()
            .map(|s| (s.receipt.epoch, s.receipt.struct_hash()))
            .collect();
        assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(listed.iter().all(|s| s.receipt.epoch <= 1));

        assert_eq!(f.store.list_receipts_up_to_epoch(0).unwrap().len(), 2);
        assert_eq!(f.store.list_receipts_up_to_epoch(3).unwrap().len(), 6);
        assert_eq!(
            f.store.list_receipts_up_to_epoch(u64::MAX).unwrap().len(),
            6
        );
        for stored in &listed {
            let by_hash = f.store.get_receipt_by_job_hash(&stored.receipt.job_hash);
            assert_eq!(by_hash.unwrap().as_ref(), Some(stored));
        }
    }

    #[test]
    fn the_receipt_root_is_over_the_sorted_struct_hashes() {
        let f = fixture();
        let mut hashes: Vec<Bytes32> = (1..=5)
            .map(|job| f.record_by(&f.provider, job, 4, JOB).receipt.struct_hash())
            .collect();
        let unsorted_root = MerkleTree::from_leaves(&hashes).root();
        hashes.sort_unstable();
        let tree = MerkleTree::from_leaves(&hashes);

        let summary = f.store.epoch_summary(4, NO_FEE_ADDRESS).unwrap();
        assert_eq!(summary.epoch, 4);
        assert_eq!(summary.receipt_count, 5);
        assert_eq!(summary.receipt_root, tree.root());
        assert_ne!(summary.receipt_root, unsorted_root);
        for (index, hash) in hashes.iter().enumerate() {
            let proof = tree.proof(index as u64).unwrap();
            assert!(flotilla_protocol::ledger::verify_proof(
                &summary.receipt_root,
                summary.receipt_count,
                hash,
                &proof
            ));
        }
    }

    #[test]
    fn cumulative_payouts_grow_across_epochs() {
        let f = fixture();
        let (a, b) = (key(7), key(8));
        f.record_by(&a, 1, 0, JOB);
        f.record_by(&a, 2, 1, JOB);
        f.record_by(&b, 3, 1, JOB);
        f.record_by(&b, 4, 2, (2000, 1000));

        let expect = [
            (0, vec![(a.address(), 1800)]),
            (1, vec![(a.address(), 3600), (b.address(), 1800)]),
            (2, vec![(a.address(), 3600), (b.address(), 5400)]),
        ];
        let mut last_total = 0;
        for (epoch, leaves) in expect {
            let tree = tree_of(&leaves);
            let summary = f.store.epoch_summary(epoch, NO_FEE_ADDRESS).unwrap();
            assert_eq!(summary.cumulative_payout_root, tree.root(), "epoch {epoch}");
            assert_eq!(summary.cumulative_leaf_count, tree.leaf_count());
            assert_eq!(summary.cumulative_total, tree.total());
            assert!(summary.cumulative_total > last_total);
            last_total = summary.cumulative_total;
        }
        assert_eq!(last_total, 9000);
    }

    #[test]
    fn cumulative_payouts_equal_the_sums_over_the_listed_receipts() {
        let f = fixture();
        let (a, b) = (key(7), key(8));
        let fee_address = [0xfe; 20];
        for (job, epoch, provider) in [(1, 0, &a), (2, 0, &b), (3, 2, &a), (4, 5, &b)] {
            f.record_by(provider, job, epoch, (100 * u64::from(job), 7));
        }
        for epoch in 0..=6 {
            let mut sums: BTreeMap<Address, u128> = BTreeMap::new();
            for stored in f.store.list_receipts_up_to_epoch(epoch).unwrap() {
                let split = stored.split;
                *sums.entry(stored.receipt.provider).or_default() +=
                    u128::from(split.available) + u128::from(split.holdback);
                *sums.entry(fee_address).or_default() += u128::from(split.fee);
            }
            let leaves: Vec<(Address, u128)> = sums.into_iter().filter(|l| l.1 != 0).collect();
            let tree = tree_of(&leaves);
            let summary = f.store.epoch_summary(epoch, fee_address).unwrap();
            assert_eq!(summary.cumulative_payout_root, tree.root(), "epoch {epoch}");
            assert_eq!(summary.cumulative_total, tree.total());
        }
    }

    #[test]
    fn an_empty_epoch_has_the_empty_receipt_root_and_carries_earlier_payouts() {
        let f = fixture();
        f.record_by(&f.provider, 1, 1, JOB);
        let with_receipt = f.store.epoch_summary(1, NO_FEE_ADDRESS).unwrap();
        assert_eq!(with_receipt.receipt_count, 1);
        assert_ne!(
            with_receipt.receipt_root,
            flotilla_protocol::ledger::empty_root()
        );

        for epoch in [2, 3, u64::MAX] {
            let empty = f.store.epoch_summary(epoch, NO_FEE_ADDRESS).unwrap();
            assert_eq!(empty.epoch, epoch);
            assert_eq!(empty.receipt_count, 0);
            assert_eq!(empty.receipt_root, flotilla_protocol::ledger::empty_root());
            assert_eq!(
                empty.cumulative_payout_root,
                with_receipt.cumulative_payout_root
            );
            assert_eq!(empty.cumulative_leaf_count, 1);
            assert_eq!(empty.cumulative_total, 1800);
        }
    }

    #[test]
    fn an_epoch_before_any_receipt_has_both_empty_roots() {
        let f = fixture();
        f.record_by(&f.provider, 1, 3, JOB);
        for (store, epoch) in [(&f.store, 2), (&fixture().store, 0)] {
            let summary = store.epoch_summary(epoch, [0xfe; 20]).unwrap();
            assert_eq!(
                summary,
                EpochSummary {
                    epoch,
                    receipt_count: 0,
                    receipt_root: flotilla_protocol::ledger::empty_root(),
                    cumulative_payout_root: flotilla_protocol::ledger::empty_payout_root(),
                    cumulative_leaf_count: 0,
                    cumulative_total: 0,
                }
            );
        }
    }

    #[test]
    fn a_fee_address_earns_the_fee_of_every_receipt() {
        let f = fixture();
        let (a, b) = (key(7), key(8));
        let fee_address = [0xfe; 20];
        f.record_by(&a, 1, 0, JOB);
        f.record_by(&b, 2, 1, JOB);

        let without = f.store.epoch_summary(1, NO_FEE_ADDRESS).unwrap();
        assert_eq!(without.cumulative_leaf_count, 2);
        assert_eq!(without.cumulative_total, 3600);

        let with = f.store.epoch_summary(1, fee_address).unwrap();
        let tree = tree_of(&[(a.address(), 1800), (b.address(), 1800), (fee_address, 400)]);
        assert_eq!(with.cumulative_payout_root, tree.root());
        assert_eq!(with.cumulative_leaf_count, 3);
        // With a fee address, the tree pays out every micro-USD the consumers were charged.
        assert_eq!(with.cumulative_total, 4000);
        // The fee address does not change what the epoch's receipts commit to.
        assert_eq!(with.receipt_root, without.receipt_root);

        let first = f.store.epoch_summary(0, fee_address).unwrap();
        let tree = tree_of(&[(a.address(), 1800), (fee_address, 200)]);
        assert_eq!(first.cumulative_payout_root, tree.root());
    }

    #[test]
    fn a_fee_address_that_is_a_provider_has_one_merged_leaf() {
        let f = fixture();
        let (a, b) = (key(7), key(8));
        f.record_by(&a, 1, 0, JOB);
        f.record_by(&b, 2, 0, JOB);
        f.record_by(&b, 3, 1, JOB);

        let summary = f.store.epoch_summary(1, a.address()).unwrap();
        // a: its 1800 credit and the 200 fee of each of the three receipts.
        let tree = tree_of(&[(a.address(), 1800 + 600), (b.address(), 3600)]);
        assert_eq!(summary.cumulative_payout_root, tree.root());
        assert_eq!(summary.cumulative_leaf_count, 2);
        assert_eq!(summary.cumulative_total, 6000);
    }

    #[test]
    fn accounts_with_no_earnings_have_no_leaf() {
        let f = fixture();
        let (a, b) = (key(7), key(8));
        let fee_address = [0xfe; 20];
        f.record_by(&a, 1, 0, (0, 0));
        let free = f.store.epoch_summary(0, fee_address).unwrap();
        assert_eq!(free.receipt_count, 1);
        assert_eq!(free.cumulative_leaf_count, 0);
        assert_eq!(free.cumulative_total, 0);
        assert_eq!(
            free.cumulative_payout_root,
            flotilla_protocol::ledger::empty_payout_root()
        );

        f.record_by(&b, 2, 1, JOB);
        let paid = f.store.epoch_summary(1, fee_address).unwrap();
        let tree = tree_of(&[(b.address(), 1800), (fee_address, 200)]);
        assert_eq!(paid.cumulative_payout_root, tree.root());
        assert_eq!(paid.cumulative_leaf_count, 2);
    }

    #[test]
    fn a_row_in_another_epoch_than_its_receipt_names_is_refused() {
        let f = fixture();
        f.record_by(&f.provider, 1, 1, JOB);
        f.store
            .conn()
            .execute("UPDATE receipts SET epoch = 9", [])
            .unwrap();
        for result in [
            f.store.list_receipts_for_epoch(9),
            f.store.list_receipts_up_to_epoch(9),
        ] {
            assert!(matches!(result, Err(LedgerStoreError::Corrupt(_))));
        }
        assert!(matches!(
            f.store.epoch_summary(9, NO_FEE_ADDRESS),
            Err(LedgerStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_ledger_created_without_the_epoch_index_gains_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        drop(LedgerStore::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute_batch("DROP INDEX receipts_epoch")
            .unwrap();
        let store = LedgerStore::open(&path).unwrap();
        let present: i64 = store
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'receipts_epoch'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(present, 1);
    }

    // ---- holdback lots ----

    const WINDOW: u64 = DEFAULT_HOLDBACK_WINDOW_SECS;

    fn balance_of(f: &Fixture) -> ProviderBalance {
        f.store
            .get_provider_balance(&f.provider.address())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn a_recorded_holdback_becomes_a_locked_lot() {
        let f = fixture();
        let r = f.receipt(1, 1);
        f.record(&r).unwrap();
        let lots = f.store.list_holdback_lots(&f.provider.address()).unwrap();
        assert_eq!(lots.len(), 1);
        assert_eq!(lots[0].amount_micro_usd, 360);
        assert_eq!(lots[0].job_hash, r.job_hash);
        assert_eq!(lots[0].created_at, 120);
        assert_eq!(lots[0].unlocks_at, 110 + WINDOW);
        assert_eq!(lots[0].status, HoldbackLotStatus::Locked);
        assert_eq!(lots[0].settled_at, None);
    }

    #[test]
    fn a_receipt_without_holdback_makes_no_lot() {
        let f = fixture();
        let r = f.receipt(1, 1);
        let cost = f.cost(&r);
        f.store.reserve_credit(&f.key_hash, cost).unwrap();
        let (p, c) = f.sigs(&r);
        f.store
            .record_completed_job(&CompletedJob {
                domain: &f.domain,
                receipt: &r,
                provider_signature: &p,
                coordinator_signature: &c,
                key_hash: &f.key_hash,
                price: &f.price,
                reserved_micro_usd: cost,
                fee_bps: 1000,
                holdback_bps: 0,
                now: 120,
            })
            .unwrap();
        assert!(f
            .store
            .list_holdback_lots(&f.provider.address())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_holdback_window_is_configurable_and_bounded() {
        let mut f = fixture();
        f.store.set_holdback_window_secs(60).unwrap();
        assert!(f
            .store
            .set_holdback_window_secs(MAX_HOLDBACK_WINDOW_SECS + 1)
            .is_err());
        assert_eq!(f.store.holdback_window_secs(), 60);
        f.record(&f.receipt(1, 1)).unwrap();
        let lots = f.store.list_holdback_lots(&f.provider.address()).unwrap();
        assert_eq!(lots[0].unlocks_at, 170);
    }

    #[test]
    fn matured_lots_are_released_once() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.record(&f.receipt(2, 1)).unwrap();
        let before = balance_of(&f);
        assert_eq!(before.holdback_micro_usd, 720);

        let early = f.store.release_matured_holdbacks(110 + WINDOW - 1).unwrap();
        assert_eq!(early, HoldbackRelease::default());
        assert_eq!(balance_of(&f), before);

        let r = f.store.release_matured_holdbacks(110 + WINDOW).unwrap();
        assert_eq!(
            r,
            HoldbackRelease {
                lots: 2,
                released_micro_usd: 720
            }
        );
        let after = balance_of(&f);
        assert_eq!(after.holdback_micro_usd, 0);
        assert_eq!(after.available_micro_usd, before.available_micro_usd + 720);
        assert!(
            f.store
                .list_holdback_lots(&f.provider.address())
                .unwrap()
                .iter()
                .all(|l| l.status == HoldbackLotStatus::Released
                    && l.settled_at == Some(110 + WINDOW))
        );

        assert_eq!(
            f.store.release_matured_holdbacks(u64::MAX / 4).unwrap(),
            HoldbackRelease::default()
        );
        assert_eq!(balance_of(&f), after);
    }

    #[test]
    fn forfeiture_takes_the_whole_holdback_once() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.record(&f.receipt(2, 1)).unwrap();
        let available = balance_of(&f).available_micro_usd;
        assert_eq!(
            f.store
                .forfeit_provider_holdback(&f.provider.address(), 500)
                .unwrap(),
            720
        );
        let b = balance_of(&f);
        assert_eq!(b.holdback_micro_usd, 0);
        assert_eq!(b.forfeited_micro_usd, 720);
        assert_eq!(b.available_micro_usd, available);
        assert_eq!(
            f.store
                .forfeit_provider_holdback(&f.provider.address(), 600)
                .unwrap(),
            0
        );
        assert_eq!(balance_of(&f).forfeited_micro_usd, 720);

        // A forfeited lot is never released.
        assert_eq!(
            f.store.release_matured_holdbacks(u64::MAX / 4).unwrap(),
            HoldbackRelease::default()
        );
        assert_eq!(balance_of(&f).available_micro_usd, available);
        assert!(f
            .store
            .list_holdback_lots(&f.provider.address())
            .unwrap()
            .iter()
            .all(|l| l.status == HoldbackLotStatus::Forfeited && l.settled_at == Some(500)));

        // New work after a forfeiture is held back again.
        f.record(&f.receipt(3, 2)).unwrap();
        assert_eq!(balance_of(&f).holdback_micro_usd, 360);
        assert_eq!(
            f.store
                .forfeit_provider_holdback(&key(42).address(), 1)
                .unwrap(),
            0
        );
    }

    #[test]
    fn a_released_lot_cannot_be_forfeited() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.store.release_matured_holdbacks(110 + WINDOW).unwrap();
        assert_eq!(
            f.store
                .forfeit_provider_holdback(&f.provider.address(), 1)
                .unwrap(),
            0
        );
        assert_eq!(balance_of(&f).available_micro_usd, 1440 + 360);
    }

    #[test]
    fn holdback_steps_never_change_the_epoch_commitments() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        f.record(&f.receipt(2, 2)).unwrap();
        let fee = [0x33; 20];
        let before = (
            f.store.epoch_summary(1, fee).unwrap(),
            f.store.epoch_summary(2, fee).unwrap(),
        );
        f.store.release_matured_holdbacks(110 + WINDOW).unwrap();
        f.record(&f.receipt(3, 3)).unwrap();
        f.store
            .forfeit_provider_holdback(&f.provider.address(), 9)
            .unwrap();
        assert_eq!(
            (
                f.store.epoch_summary(1, fee).unwrap(),
                f.store.epoch_summary(2, fee).unwrap()
            ),
            before
        );
    }

    #[test]
    fn an_old_ledger_gains_the_forfeited_column() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE provider_balances (
                     provider TEXT PRIMARY KEY,
                     available_micro_usd INTEGER NOT NULL,
                     holdback_micro_usd INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL);
                 INSERT INTO provider_balances VALUES ('0x0101010101010101010101010101010101010101', 5, 7, 1);",
            )
            .unwrap();
        }
        let store = LedgerStore::open(&path).unwrap();
        let b = store.get_provider_balance(&[1; 20]).unwrap().unwrap();
        assert_eq!(
            (
                b.available_micro_usd,
                b.holdback_micro_usd,
                b.forfeited_micro_usd
            ),
            (5, 7, 0)
        );
        // Holdback recorded before lots existed is forfeited as well.
        assert_eq!(store.forfeit_provider_holdback(&[1; 20], 2).unwrap(), 7);
    }

    #[test]
    fn reserved_consumer_identifiers_cannot_get_a_key() {
        let f = fixture();
        for c in ["__flotilla_canary__", "__flotilla"] {
            assert!(f
                .store
                .seed_api_key("sk-x", c, PrivacyClass::P0, 1)
                .is_err());
        }
    }

    // ---- canary audits ----

    fn drift() -> CanaryVerdict {
        CanaryVerdict::TextMismatch {
            text_match_ratio: 0.1,
            min_required: 0.9,
        }
    }

    #[test]
    fn canary_audits_are_recorded_and_listed_newest_first() {
        let f = fixture();
        let m = ModelId::new("m-1").unwrap();
        let pass = CanaryVerdict::Pass {
            text_match_ratio: 1.0,
            max_logprob_delta: None,
        };
        let other = key(43).address();
        for (i, (who, verdict)) in [
            (f.provider.address(), &pass),
            (other, &drift()),
            (f.provider.address(), &drift()),
        ]
        .into_iter()
        .enumerate()
        {
            f.store
                .record_canary_audit(&NewCanaryAudit {
                    canary_id: "c-1",
                    provider: who,
                    model: &m,
                    verdict,
                    forfeit: false,
                    checked_at: 10 + i as u64,
                })
                .unwrap();
        }
        let all = f.store.list_canary_audits(None, 10).unwrap();
        assert_eq!(
            all.iter().map(|a| a.checked_at).collect::<Vec<_>>(),
            vec![12, 11, 10]
        );
        assert_eq!(all[2].verdict, pass);
        assert!(all[2].passed && !all[1].passed);
        let mine = f
            .store
            .list_canary_audits(Some(&f.provider.address()), 10)
            .unwrap();
        assert_eq!(mine.len(), 2);
        assert_eq!(f.store.list_canary_audits(None, 1).unwrap().len(), 1);
    }

    #[test]
    fn a_failed_canary_forfeits_in_the_same_transaction() {
        let f = fixture();
        f.record(&f.receipt(1, 1)).unwrap();
        let m = ModelId::new("m-1").unwrap();
        let audit = f
            .store
            .record_canary_audit(&NewCanaryAudit {
                canary_id: "c-1",
                provider: f.provider.address(),
                model: &m,
                verdict: &drift(),
                forfeit: true,
                checked_at: 50,
            })
            .unwrap();
        assert_eq!(audit.forfeited_micro_usd, 360);
        assert_eq!(balance_of(&f).forfeited_micro_usd, 360);
        let again = f
            .store
            .record_canary_audit(&NewCanaryAudit {
                canary_id: "c-1",
                provider: f.provider.address(),
                model: &m,
                verdict: &drift(),
                forfeit: true,
                checked_at: 51,
            })
            .unwrap();
        assert_eq!(again.forfeited_micro_usd, 0);
        assert_eq!(balance_of(&f).forfeited_micro_usd, 360);
        assert!(f
            .store
            .record_canary_audit(&NewCanaryAudit {
                canary_id: "",
                provider: f.provider.address(),
                model: &m,
                verdict: &drift(),
                forfeit: true,
                checked_at: 52,
            })
            .is_err());
    }

    // ---- batches ----

    const CONSUMER: &str = "consumer-1";

    fn items(n: usize, each: u64) -> Vec<NewBatchItem> {
        (0..n)
            .map(|i| NewBatchItem {
                custom_id: format!("r-{i}"),
                prompt_json: "{}".into(),
                prompt_bytes: 2,
                message_count: 1,
                max_tokens: Some(8),
                reservation_micro_usd: each,
            })
            .collect()
    }

    fn batch(
        f: &Fixture,
        id: &str,
        items: &[NewBatchItem],
    ) -> Result<BatchRecord, LedgerStoreError> {
        f.store.create_batch(&NewBatch {
            batch_id: id,
            key_hash: &f.key_hash,
            consumer_id: CONSUMER,
            model: &f.price.model_id,
            privacy_class: PrivacyClass::P0,
            items,
            now: 100,
        })
    }

    fn claim(f: &Fixture) -> Option<BatchWorkItem> {
        f.store
            .claim_next_batch_item(&f.price.model_id, PrivacyClass::P0, 101, 60)
            .unwrap()
    }

    fn at(item: &BatchWorkItem) -> BatchItemRef<'_> {
        BatchItemRef {
            batch_id: &item.batch_id,
            item_index: item.item_index,
        }
    }

    fn err() -> ItemError<'static> {
        ItemError {
            code: "provider_failed",
            message: "m",
        }
    }

    #[test]
    fn a_batch_reserves_every_item_up_front() {
        let f = fixture();
        let b = batch(&f, "batch_1", &items(3, 5000)).unwrap();
        assert_eq!(b.status, BatchStatus::InProgress);
        assert_eq!(b.reserved_micro_usd, 15_000);
        assert_eq!(b.counts.total, 3);
        assert_eq!(b.counts.queued, 3);
        assert_eq!(f.reserved(), 15_000);
        assert_eq!(f.balance(), 1_000_000);
    }

    #[test]
    fn a_batch_beyond_the_credit_is_refused_and_stores_nothing() {
        let f = fixture();
        assert!(matches!(
            batch(&f, "batch_1", &items(2, 600_000)),
            Err(LedgerStoreError::InsufficientCredit)
        ));
        assert_eq!(f.reserved(), 0);
        assert!(f.store.get_batch("batch_1", CONSUMER).unwrap().is_none());
        assert!(matches!(
            batch(&f, "batch_2", &[]),
            Err(LedgerStoreError::Invalid(_))
        ));
        let mut dup = items(2, 1);
        dup[1].custom_id = dup[0].custom_id.clone();
        assert!(matches!(
            batch(&f, "batch_3", &dup),
            Err(LedgerStoreError::Invalid(_))
        ));
        assert!(matches!(
            f.store.create_batch(&NewBatch {
                batch_id: "batch_4",
                key_hash: &f.key_hash,
                consumer_id: "someone-else",
                model: &f.price.model_id,
                privacy_class: PrivacyClass::P0,
                items: &items(1, 1),
                now: 1,
            }),
            Err(LedgerStoreError::KeyConsumer)
        ));
        assert_eq!(f.reserved(), 0);
    }

    #[test]
    fn batches_are_visible_to_their_owner_only() {
        let f = fixture();
        batch(&f, "batch_1", &items(1, 10)).unwrap();
        assert!(f.store.get_batch("batch_1", CONSUMER).unwrap().is_some());
        assert!(f.store.get_batch("batch_1", "intruder").unwrap().is_none());
        assert!(f
            .store
            .list_batch_items("batch_1", "intruder")
            .unwrap()
            .is_none());
        assert!(f
            .store
            .cancel_batch("batch_1", "intruder", 5)
            .unwrap()
            .is_none());
        assert_eq!(f.reserved(), 10);
        assert_eq!(
            f.store
                .get_batch("batch_1", CONSUMER)
                .unwrap()
                .unwrap()
                .status,
            BatchStatus::InProgress
        );
    }

    #[test]
    fn cancel_releases_queued_items_once_and_lets_running_items_finish() {
        let f = fixture();
        let r = f.receipt(1, 1);
        let cost = f.cost(&r);
        batch(&f, "batch_1", &items(3, cost)).unwrap();
        let running = claim(&f).unwrap();
        assert_eq!(running.item_index, 0);

        let b = f
            .store
            .cancel_batch("batch_1", CONSUMER, 200)
            .unwrap()
            .unwrap();
        assert_eq!(b.status, BatchStatus::Cancelling);
        assert_eq!(b.counts.cancelled, 2);
        assert_eq!(b.counts.running, 1);
        assert_eq!(b.reserved_micro_usd, cost);
        assert_eq!(f.reserved(), cost as i64);
        let again = f
            .store
            .cancel_batch("batch_1", CONSUMER, 201)
            .unwrap()
            .unwrap();
        assert_eq!(again.reserved_micro_usd, cost);
        assert_eq!(f.reserved(), cost as i64);
        assert!(claim(&f).is_none());

        // The running item settles and ends the batch.
        let (p, c) = f.sigs(&r);
        f.store
            .record_completed_batch_item(
                &CompletedJob {
                    domain: &f.domain,
                    receipt: &r,
                    provider_signature: &p,
                    coordinator_signature: &c,
                    key_hash: &f.key_hash,
                    price: &f.price,
                    reserved_micro_usd: cost,
                    fee_bps: 1000,
                    holdback_bps: 2000,
                    now: 300,
                },
                at(&running),
                r#"{"ok":true}"#,
            )
            .unwrap();
        let b = f.store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!(b.status, BatchStatus::Cancelled);
        assert_eq!(b.reserved_micro_usd, 0);
        assert_eq!(b.cancelled_at, Some(200));
        assert_eq!(b.completed_at, Some(300));
        assert_eq!(f.reserved(), 0);
        assert_eq!(f.balance(), 1_000_000 - cost as i64);
        let rows = f
            .store
            .list_batch_items("batch_1", CONSUMER)
            .unwrap()
            .unwrap();
        assert_eq!(rows[0].status, BatchItemStatus::Succeeded);
        assert_eq!(rows[0].receipt_job_hash, Some(format_hex(&r.job_hash)));
        assert_eq!(rows[1].status, BatchItemStatus::Cancelled);
        assert_eq!(rows[1].error_code.as_deref(), Some("cancelled"));
    }

    #[test]
    fn a_completed_item_is_recorded_with_its_receipt_atomically() {
        let f = fixture();
        let r = f.receipt(1, 1);
        let cost = f.cost(&r);
        batch(&f, "batch_1", &items(1, cost + 100)).unwrap();
        let item = claim(&f).unwrap();
        let (p, c) = f.sigs(&r);
        let job = |reserved| CompletedJob {
            domain: &f.domain,
            receipt: &r,
            provider_signature: &p,
            coordinator_signature: &c,
            key_hash: &f.key_hash,
            price: &f.price,
            reserved_micro_usd: reserved,
            fee_bps: 1000,
            holdback_bps: 2000,
            now: 300,
        };
        // A reservation that is not the item's is refused before any row changes.
        assert!(f
            .store
            .record_completed_batch_item(&job(cost), at(&item), "{}")
            .is_err());
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_none());

        f.store
            .record_completed_batch_item(&job(cost + 100), at(&item), "{}")
            .unwrap();
        assert!(f
            .store
            .get_receipt_by_job_hash(&r.job_hash)
            .unwrap()
            .is_some());
        assert_eq!(f.reserved(), 0);
        assert_eq!(f.balance(), 1_000_000 - cost as i64);
        assert_eq!(
            f.store
                .list_holdback_lots(&f.provider.address())
                .unwrap()
                .len(),
            1
        );
        let b = f.store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!(b.status, BatchStatus::Completed);
        assert_eq!(b.counts.succeeded, 1);

        // A second record for the same item is refused.
        let r2 = f.receipt(2, 1);
        let (p2, c2) = f.sigs(&r2);
        assert!(f
            .store
            .record_completed_batch_item(
                &CompletedJob {
                    receipt: &r2,
                    provider_signature: &p2,
                    coordinator_signature: &c2,
                    ..job(cost + 100)
                },
                at(&item),
                "{}"
            )
            .is_err());
        assert!(f
            .store
            .get_receipt_by_job_hash(&r2.job_hash)
            .unwrap()
            .is_none());
        assert_eq!(f.reserved(), 0);
    }

    #[test]
    fn failures_release_once_and_retries_stop_at_the_cap() {
        let f = fixture();
        batch(&f, "batch_1", &items(2, 1000)).unwrap();
        let first = claim(&f).unwrap();
        assert_eq!(
            f.store
                .retry_or_fail_batch_item(at(&first), 2, err(), 1)
                .unwrap(),
            Some(BatchItemStatus::Queued)
        );
        assert_eq!(f.reserved(), 2000);
        let again = claim(&f).unwrap();
        assert_eq!((again.item_index, again.attempts), (0, 1));
        assert_eq!(
            f.store
                .retry_or_fail_batch_item(at(&again), 2, err(), 2)
                .unwrap(),
            Some(BatchItemStatus::Failed)
        );
        assert_eq!(f.reserved(), 1000);
        assert_eq!(
            f.store
                .retry_or_fail_batch_item(at(&again), 2, err(), 3)
                .unwrap(),
            None
        );
        assert!(!f.store.fail_batch_item(at(&again), err(), 3).unwrap());
        assert_eq!(f.reserved(), 1000);

        let second = claim(&f).unwrap();
        assert_eq!(second.item_index, 1);
        assert!(f.store.requeue_batch_item(at(&second), 4).unwrap());
        let second = claim(&f).unwrap();
        assert_eq!(second.attempts, 0);
        assert!(f.store.fail_batch_item(at(&second), err(), 5).unwrap());
        assert_eq!(f.reserved(), 0);
        let b = f.store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!(b.status, BatchStatus::Completed);
        assert_eq!(b.counts.failed, 2);
        assert_eq!(b.reserved_micro_usd, 0);
        let rows = f
            .store
            .list_batch_items("batch_1", CONSUMER)
            .unwrap()
            .unwrap();
        assert_eq!(rows[0].attempts, 2);
        assert_eq!(rows[0].error_code.as_deref(), Some("provider_failed"));
    }

    #[test]
    fn claims_follow_submission_order_and_lanes() {
        let f = fixture();
        batch(&f, "batch_b", &items(1, 1)).unwrap();
        f.store
            .create_batch(&NewBatch {
                batch_id: "batch_a",
                key_hash: &f.key_hash,
                consumer_id: CONSUMER,
                model: &f.price.model_id,
                privacy_class: PrivacyClass::P1,
                items: &items(1, 1),
                now: 50,
            })
            .unwrap();
        assert_eq!(
            f.store.queued_batch_lanes().unwrap(),
            vec![
                (f.price.model_id.clone(), PrivacyClass::P0),
                (f.price.model_id.clone(), PrivacyClass::P1)
            ]
        );
        // A P0 claim never takes the P1 batch.
        assert_eq!(claim(&f).unwrap().batch_id, "batch_b");
        assert!(claim(&f).is_none());
        let p1 = f
            .store
            .claim_next_batch_item(&f.price.model_id, PrivacyClass::P1, 1, 60)
            .unwrap()
            .unwrap();
        assert_eq!(p1.batch_id, "batch_a");
        assert!(f.store.queued_batch_lanes().unwrap().is_empty());
    }

    #[test]
    fn batches_survive_a_restart_and_running_items_are_queued_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.sqlite");
        let key_hash = {
            let store = LedgerStore::open(&path).unwrap();
            let rec = store
                .seed_api_key("sk-test", CONSUMER, PrivacyClass::P0, 1_000_000)
                .unwrap();
            store
                .create_batch(&NewBatch {
                    batch_id: "batch_1",
                    key_hash: &rec.key_hash,
                    consumer_id: CONSUMER,
                    model: &ModelId::new("m-1").unwrap(),
                    privacy_class: PrivacyClass::P0,
                    items: &items(2, 7),
                    now: 1,
                })
                .unwrap();
            store
                .claim_next_batch_item(&ModelId::new("m-1").unwrap(), PrivacyClass::P0, 2, 60)
                .unwrap()
                .unwrap();
            rec.key_hash
        };
        let store = LedgerStore::open(&path).unwrap();
        let b = store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!((b.counts.running, b.counts.queued), (1, 1));
        // The lease taken at 2 runs to 62: a live worker still owns the item.
        assert_eq!(store.recover_running_batch_items(61).unwrap(), 0);
        let b = store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!((b.counts.running, b.counts.queued), (1, 1));
        assert_eq!(store.recover_running_batch_items(62).unwrap(), 1);
        let b = store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
        assert_eq!(b.counts.queued, 2);
        assert_eq!(
            store
                .get_api_key(&key_hash)
                .unwrap()
                .unwrap()
                .reserved_micro_usd,
            14
        );
    }

    #[test]
    fn a_running_item_of_a_cancelled_batch_is_cancelled_instead_of_queued() {
        // The three ways a running item goes back to the queue.
        for way in ["retry", "no_capacity", "restart"] {
            let f = fixture();
            batch(&f, "batch_1", &items(2, 1000)).unwrap();
            let running = claim(&f).unwrap();
            let b = f
                .store
                .cancel_batch("batch_1", CONSUMER, 200)
                .unwrap()
                .unwrap();
            assert_eq!(b.status, BatchStatus::Cancelling, "{way}");
            assert_eq!(f.reserved(), 1000, "{way}");

            match way {
                "retry" => assert_eq!(
                    f.store
                        .retry_or_fail_batch_item(at(&running), 3, err(), 201)
                        .unwrap(),
                    Some(BatchItemStatus::Cancelled)
                ),
                "no_capacity" => assert!(f.store.requeue_batch_item(at(&running), 201).unwrap()),
                _ => assert_eq!(f.store.recover_running_batch_items(10_000).unwrap(), 1),
            }

            let b = f.store.get_batch("batch_1", CONSUMER).unwrap().unwrap();
            assert_eq!(b.status, BatchStatus::Cancelled, "{way}");
            assert_eq!(b.reserved_micro_usd, 0, "{way}");
            assert_eq!((b.counts.cancelled, b.counts.queued), (2, 0), "{way}");
            assert_eq!(b.counts.running, 0, "{way}");
            assert_eq!(f.reserved(), 0, "{way}");
            assert_eq!(f.balance(), 1_000_000, "{way}");
            assert!(claim(&f).is_none(), "{way}");
            let rows = f
                .store
                .list_batch_items("batch_1", CONSUMER)
                .unwrap()
                .unwrap();
            assert_eq!(rows[0].status, BatchItemStatus::Cancelled, "{way}");
            assert_eq!(rows[0].error_code.as_deref(), Some("cancelled"), "{way}");
        }
    }

    #[test]
    fn cancelling_again_cancels_queued_items_left_in_a_cancelling_batch() {
        let f = fixture();
        batch(&f, "batch_1", &items(2, 1000)).unwrap();
        // A batch left `cancelling` with queued items, as an older version could leave it.
        f.store
            .conn()
            .execute(
                "UPDATE batches SET status = 'cancelling', cancelled_at = 150 WHERE batch_id = 'batch_1'",
                [],
            )
            .unwrap();
        assert_eq!(f.reserved(), 2000);
        let b = f
            .store
            .cancel_batch("batch_1", CONSUMER, 200)
            .unwrap()
            .unwrap();
        assert_eq!(b.status, BatchStatus::Cancelled);
        assert_eq!(b.cancelled_at, Some(150));
        assert_eq!(b.counts.cancelled, 2);
        assert_eq!(b.reserved_micro_usd, 0);
        assert_eq!(f.reserved(), 0);
    }

    #[test]
    fn finished_items_are_read_in_pages_after_an_index() {
        let f = fixture();
        batch(&f, "batch_1", &items(40, 1)).unwrap();
        let running = claim(&f).unwrap();
        assert_eq!(running.item_index, 0);
        f.store.cancel_batch("batch_1", CONSUMER, 200).unwrap();
        // Item 0 still runs, so it is not in the output.
        let first = f
            .store
            .finished_batch_items_page("batch_1", None, 16)
            .unwrap();
        let indices: Vec<u64> = first.iter().map(|i| i.item_index).collect();
        assert_eq!(indices, (1..=16).collect::<Vec<_>>());
        let second = f
            .store
            .finished_batch_items_page("batch_1", Some(16), 16)
            .unwrap();
        assert_eq!(second.first().map(|i| i.item_index), Some(17));
        assert_eq!(second.len(), 16);
        let last = f
            .store
            .finished_batch_items_page("batch_1", Some(32), 16)
            .unwrap();
        assert_eq!(last.len(), 7);
        assert!(f
            .store
            .finished_batch_items_page("batch_1", Some(39), 16)
            .unwrap()
            .is_empty());
        assert!(f
            .store
            .finished_batch_items_page("batch_other", None, 16)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn an_older_ledger_gains_holdback_lots_that_unlock_from_completed_at() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let r = {
            let mut f = fixture();
            f.store = LedgerStore::open(&path).unwrap();
            f.key_hash = f
                .store
                .seed_api_key("sk-test", "consumer-1", PrivacyClass::P0, 10_000)
                .unwrap()
                .key_hash;
            let r = f.receipt(3, 1);
            f.record(&r).unwrap();
            r
        };
        // A ledger written before holdback lots existed: the receipt and the holdback balance
        // are there, the lot is not.
        Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE holdback_lots;")
            .unwrap();

        let store = LedgerStore::open_with_holdback_window(&path, 1000).unwrap();
        let provider = r.provider;
        let lots = store.list_holdback_lots(&provider).unwrap();
        assert_eq!(lots.len(), 1);
        assert_eq!(lots[0].job_hash, r.job_hash);
        assert_eq!(lots[0].amount_micro_usd, 360);
        assert_eq!(lots[0].status, HoldbackLotStatus::Locked);
        assert_eq!(lots[0].created_at, 120);
        assert_eq!(lots[0].unlocks_at, r.completed_at + 1000);
        drop(store);

        // Opening again creates no second lot.
        let store = LedgerStore::open_with_holdback_window(&path, 5).unwrap();
        assert_eq!(store.list_holdback_lots(&provider).unwrap().len(), 1);
        assert_eq!(
            store
                .release_matured_holdbacks(r.completed_at + 999)
                .unwrap()
                .lots,
            0
        );
        let released = store
            .release_matured_holdbacks(r.completed_at + 1000)
            .unwrap();
        assert_eq!((released.lots, released.released_micro_usd), (1, 360));
        let balance = store.get_provider_balance(&provider).unwrap().unwrap();
        assert_eq!(balance.holdback_micro_usd, 0);
        drop(store);

        // A lot is never created beyond the provider's holdback balance.
        Connection::open(&path)
            .unwrap()
            .execute_batch("DELETE FROM holdback_lots;")
            .unwrap();
        let store = LedgerStore::open(&path).unwrap();
        assert!(store.list_holdback_lots(&provider).unwrap().is_empty());
        assert!(
            LedgerStore::open_with_holdback_window(&path, MAX_HOLDBACK_WINDOW_SECS + 1).is_err()
        );
    }

    #[test]
    fn opening_one_ledger_twice_at_once_upgrades_it_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE api_keys (key_hash TEXT PRIMARY KEY, consumer_id TEXT NOT NULL,
                     default_privacy_class TEXT NOT NULL, credit_balance_micro_usd INTEGER NOT NULL);",
            )
            .unwrap();
        let opens: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || LedgerStore::open(&path).map(drop))
            })
            .collect();
        for open in opens {
            open.join().unwrap().unwrap();
        }
        let store = LedgerStore::open(&path).unwrap();
        let rec = store
            .seed_api_key("sk-x", "c", PrivacyClass::P0, 5)
            .unwrap();
        assert_eq!(rec.reserved_micro_usd, 0);
    }
}
