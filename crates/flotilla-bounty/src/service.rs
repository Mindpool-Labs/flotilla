//! The bounty service: an atomic SQLite ledger over campaigns, tasks, leases and awards.
//!
//! ```text
//!  fundCampaign (chain) ──► POST deposits ──► available += amount
//!  POST tasks (sponsor-signed) ──► available -= bounty            [BEGIN IMMEDIATE]
//!  claim ──► lease (holder, generation, expires_at)               [BEGIN IMMEDIATE]
//!  submit ──► verification slot ──► host-measured verifier ──► pending_signature @ open epoch
//!  no signature by signature_expires_at ──► expired, bounty back to available
//!  close_epoch ──► unsigned pending receipts roll to the next epoch
//!  finalize (contributor-signed) ──► countersign + split ──► awarded   [BEGIN IMMEDIATE]
//!  forfeit ──► pending_anchor;  record_anchor (in time) ──► holdback back to available
//!  refund ──► available to the sponsor
//!  export ──► epoch tree ──► anchor (chain) ──► record_anchor ──► payout tree
//! ```
//!
//! Every state change runs inside one `BEGIN IMMEDIATE` transaction, so two writers can never
//! both spend one balance or both hold one lease. Campaigns are keyed by campaign hash and
//! tasks by task hash, so two sponsors can use the same identifiers. The ledger is bound to
//! its chain, vault, coordinator and rates on first use and refuses to open under others.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use flotilla_protocol::bounty::{
    campaign_hash, task_hash, BountyReceipt, CampaignRefund, Eip712Domain, ForfeitRecord,
    SkillCredential, TaskAuthorization, VerificationAttestation,
};
use flotilla_settlement_core::{
    format_hex, parse_hex_fixed, sha256, split_gross, Address, Bytes32, SigningKey,
};
use rusqlite::{params, Connection, OptionalExtension as _, Transaction, TransactionBehavior};
use tokio::sync::Semaphore;

use crate::api::{
    AwardView, CampaignView, ClaimTask, ContributorView, DepositOutcome, FinalizeTask, LeaseView,
    PublishTask, RecordAnchor, RecordDeposit, RecordForfeit, RegisterCampaign, RegisterContributor,
    SubmitArtifact, SubmitOutcome, TaskView,
};
use crate::bundler::{
    self, replay_payouts, EpochRecords, ForfeitLine, Manifest, PayoutProofs, PayoutReplay,
    ReceiptLine, RefundLine,
};
use crate::request::{
    campaign_subject, submit_subject, BountyRequest, ACTION_CLAIM, ACTION_REGISTER_CAMPAIGN,
    ACTION_REGISTER_CONTRIBUTOR, ACTION_SUBMIT,
};
use crate::verifier::{VerificationRequest, VerifierError, VerifierRunner};

/// The licenses a task may name by default.
pub const DEFAULT_LICENSES: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "MPL-2.0",
    "synthetic-clean-room",
];

/// The longest identifier, in bytes.
pub const MAX_ID_BYTES: usize = 128;
/// The longest task title, in bytes.
pub const MAX_TITLE_BYTES: usize = 200;
/// The longest task description, in bytes.
pub const MAX_DESCRIPTION_BYTES: usize = 16 * 1024;

/// A source of the current time in seconds.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch.
    fn now(&self) -> u64;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// A clock that a test sets.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock at `now`.
    pub fn new(now: u64) -> Self {
        Self(AtomicU64::new(now))
    }

    /// Sets the time.
    pub fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }

    /// Moves the time forward.
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The coordinator's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BountyConfig {
    /// The chain of the bounty vault.
    pub chain_id: u64,
    /// The bounty vault.
    pub vault_contract: Address,
    /// The fee rate every campaign uses.
    pub fee_bps: u64,
    /// The account that receives fees, or zero for none.
    pub fee_address: Address,
    /// The holdback rate every campaign uses.
    pub holdback_bps: u64,
    /// The holdback window every campaign uses.
    pub holdback_window_secs: u64,
    /// The account that signs skill credentials, if any.
    pub skill_issuer: Option<Address>,
    /// The most unexpired leases one contributor may hold.
    pub max_active_leases: u64,
    /// The lease length.
    pub lease_secs: u64,
    /// How far a signed request's time may be from the service clock.
    pub request_ttl_secs: u64,
    /// The largest artifact accepted, in bytes.
    pub max_artifact_bytes: usize,
    /// The licenses a task may name.
    pub licenses: Vec<String>,
    /// How long a passed submission waits for the contributor's signature.
    pub signature_ttl_secs: u64,
    /// The most verifications the host runs at once.
    pub max_concurrent_verifications: usize,
    /// The bundle directory.
    pub bundles_root: PathBuf,
}

impl BountyConfig {
    /// Settings with no fee, no holdback, and the default limits.
    pub fn new(chain_id: u64, vault_contract: Address, bundles_root: PathBuf) -> Self {
        Self {
            chain_id,
            vault_contract,
            fee_bps: 0,
            fee_address: [0; 20],
            holdback_bps: 0,
            holdback_window_secs: 0,
            skill_issuer: None,
            max_active_leases: 4,
            lease_secs: 3_600,
            request_ttl_secs: 300,
            max_artifact_bytes: 8 << 20,
            licenses: DEFAULT_LICENSES.iter().map(|s| (*s).to_owned()).collect(),
            signature_ttl_secs: 86_400,
            max_concurrent_verifications: 4,
            bundles_root,
        }
    }

    /// The EIP-712 domain of every bounty signature.
    pub fn domain(&self) -> Eip712Domain {
        Eip712Domain::flotilla_bounty(self.chain_id, self.vault_contract)
    }
}

/// A refused or failed operation.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The request is malformed or names wrong values.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// A signature or credential does not authenticate the request.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The named object does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// The request conflicts with the current state.
    #[error("conflict: {0}")]
    Conflict(String),
    /// The campaign's funded balance does not cover the request.
    #[error("the campaign's available balance is {available}, below the {required} required")]
    InsufficientFunds {
        /// The available balance.
        available: u64,
        /// The required amount.
        required: u64,
    },
    /// The host is at its verification limit; retry later.
    #[error("busy: {0}")]
    Busy(String),
    /// The ledger failed.
    #[error("ledger: {0}")]
    Store(String),
    /// A file operation failed.
    #[error("bundle I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Another internal failure.
    #[error("internal: {0}")]
    Internal(String),
}

impl From<rusqlite::Error> for ServiceError {
    fn from(e: rusqlite::Error) -> Self {
        ServiceError::Store(e.to_string())
    }
}

type Result<T> = std::result::Result<T, ServiceError>;

fn bad(msg: impl Into<String>) -> ServiceError {
    ServiceError::BadRequest(msg.into())
}

fn conflict(msg: impl Into<String>) -> ServiceError {
    ServiceError::Conflict(msg.into())
}

fn sq(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| bad(format!("{value} is too large")))
}

fn uq(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn hx<const N: usize>(bytes: &[u8; N]) -> String {
    format_hex(bytes)
}

fn word<const N: usize>(text: &str) -> Result<[u8; N]> {
    parse_hex_fixed::<N>(text).map_err(|e| ServiceError::Store(format!("stored hex: {e}")))
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| ServiceError::Store(format!("stored JSON: {e}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("a stored record serializes")
}

fn valid_id(kind: &str, id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'));
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "{kind} must be 1 to {MAX_ID_BYTES} characters of A-Z, a-z, 0-9, '.', '_', '-' or ':'"
        )))
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT OR IGNORE INTO meta (key, value) VALUES ('current_open_epoch', 0);
CREATE TABLE IF NOT EXISTS ledger_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaigns (
    campaign_hash TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    sponsor TEXT NOT NULL,
    fee_bps INTEGER NOT NULL,
    holdback_bps INTEGER NOT NULL,
    holdback_window_secs INTEGER NOT NULL,
    required_skill_gate_hash TEXT,
    max_concurrent_leases INTEGER NOT NULL,
    funded_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (funded_micro_usd >= 0),
    available_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (available_micro_usd >= 0),
    closed INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE (sponsor, campaign_id)
);
CREATE TABLE IF NOT EXISTS deposits (
    tx_hash TEXT NOT NULL,
    log_index INTEGER NOT NULL,
    campaign_hash TEXT NOT NULL,
    sponsor TEXT NOT NULL,
    amount_micro_usd INTEGER NOT NULL CHECK (amount_micro_usd > 0),
    finalized_block INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    UNIQUE (tx_hash, log_index)
);
CREATE TABLE IF NOT EXISTS contributors (
    address TEXT PRIMARY KEY,
    registered_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS skill_credentials (
    contributor TEXT NOT NULL,
    campaign_hash TEXT NOT NULL,
    skill_gate_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (contributor, campaign_hash, skill_gate_hash)
);
CREATE TABLE IF NOT EXISTS tasks (
    task_hash TEXT PRIMARY KEY,
    campaign_hash TEXT NOT NULL REFERENCES campaigns (campaign_hash),
    campaign_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    license TEXT NOT NULL,
    bounty_micro_usd INTEGER NOT NULL CHECK (bounty_micro_usd > 0),
    authorization_json TEXT NOT NULL,
    sponsor_signature TEXT NOT NULL,
    state TEXT NOT NULL,
    lease_holder TEXT,
    lease_generation INTEGER NOT NULL DEFAULT 0,
    lease_expires_at INTEGER,
    verifying_generation INTEGER,
    signature_expires_at INTEGER,
    pending_receipt_json TEXT,
    attestation_json TEXT,
    attestation_signature TEXT,
    exit_code INTEGER,
    stdout BLOB,
    stderr BLOB,
    created_at INTEGER NOT NULL,
    UNIQUE (campaign_hash, task_id)
);
CREATE INDEX IF NOT EXISTS tasks_by_campaign ON tasks (campaign_hash, state);
CREATE TABLE IF NOT EXISTS receipts (
    task_hash TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    campaign_hash TEXT NOT NULL,
    contributor TEXT NOT NULL,
    line_json TEXT NOT NULL,
    awarded_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_by_epoch ON receipts (epoch);
CREATE TABLE IF NOT EXISTS credits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account TEXT NOT NULL,
    kind TEXT NOT NULL,
    task_hash TEXT,
    campaign_hash TEXT NOT NULL,
    amount_micro_usd INTEGER NOT NULL,
    epoch INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS holdback_lots (
    task_hash TEXT PRIMARY KEY,
    contributor TEXT NOT NULL,
    campaign_hash TEXT NOT NULL,
    amount_micro_usd INTEGER NOT NULL,
    receipt_epoch INTEGER NOT NULL,
    state TEXT NOT NULL,
    resolved_epoch INTEGER
);
CREATE TABLE IF NOT EXISTS forfeits (
    task_hash TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    line_json TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending_anchor'
);
CREATE TABLE IF NOT EXISTS refunds (
    campaign_hash TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    amount_micro_usd INTEGER NOT NULL,
    line_json TEXT NOT NULL,
    PRIMARY KEY (campaign_hash, epoch)
);
CREATE TABLE IF NOT EXISTS epochs (
    epoch INTEGER PRIMARY KEY,
    closed_at INTEGER NOT NULL,
    receipt_root TEXT,
    leaf_count INTEGER,
    anchored_at INTEGER
);
CREATE TABLE IF NOT EXISTS used_requests (
    digest TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
";

struct CampaignRow {
    view: CampaignView,
}

struct TaskRow {
    task_id: String,
    campaign_id: String,
    task_hash: Bytes32,
    title: String,
    description: String,
    license: String,
    bounty: u64,
    authorization: TaskAuthorization,
    sponsor_signature: Vec<u8>,
    state: String,
    holder: Option<Address>,
    generation: u64,
    expires_at: Option<u64>,
    verifying_generation: Option<u64>,
    signature_expires_at: Option<u64>,
    pending: Option<BountyReceipt>,
    attestation: Option<VerificationAttestation>,
    attestation_signature: Option<Vec<u8>>,
}

impl TaskRow {
    fn campaign_hash(&self) -> Bytes32 {
        self.authorization.campaign_hash
    }

    fn view(&self) -> TaskView {
        TaskView {
            task_id: self.task_id.clone(),
            campaign_id: self.campaign_id.clone(),
            campaign_hash: self.campaign_hash(),
            task_hash: self.task_hash,
            title: self.title.clone(),
            description: self.description.clone(),
            license: self.license.clone(),
            bounty_micro_usd: self.bounty,
            authorization: self.authorization,
            state: self.state.clone(),
            signature_expires_at: self.signature_expires_at,
            lease: match (self.holder, self.expires_at) {
                (Some(holder), Some(expires_at))
                    if !matches!(self.state.as_str(), "cancelled" | "expired") =>
                {
                    Some(LeaseView {
                        task_id: self.task_id.clone(),
                        task_hash: self.task_hash,
                        holder,
                        lease_generation: self.generation,
                        expires_at,
                    })
                }
                _ => None,
            },
        }
    }
}

const TASK_COLUMNS: &str = "task_id, campaign_id, task_hash, title, description, license, \
    bounty_micro_usd, authorization_json, sponsor_signature, state, lease_holder, \
    lease_generation, lease_expires_at, verifying_generation, signature_expires_at, \
    pending_receipt_json, attestation_json, attestation_signature";

/// The stored columns of one task, before decoding.
struct RawTask {
    task_id: String,
    campaign_id: String,
    task_hash: String,
    title: String,
    description: String,
    license: String,
    bounty: i64,
    authorization: String,
    sponsor_signature: String,
    state: String,
    holder: Option<String>,
    generation: i64,
    expires_at: Option<i64>,
    verifying_generation: Option<i64>,
    signature_expires_at: Option<i64>,
    pending: Option<String>,
    attestation: Option<String>,
    attestation_signature: Option<String>,
}

fn raw_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawTask> {
    Ok(RawTask {
        task_id: row.get(0)?,
        campaign_id: row.get(1)?,
        task_hash: row.get(2)?,
        title: row.get(3)?,
        description: row.get(4)?,
        license: row.get(5)?,
        bounty: row.get(6)?,
        authorization: row.get(7)?,
        sponsor_signature: row.get(8)?,
        state: row.get(9)?,
        holder: row.get(10)?,
        generation: row.get(11)?,
        expires_at: row.get(12)?,
        verifying_generation: row.get(13)?,
        signature_expires_at: row.get(14)?,
        pending: row.get(15)?,
        attestation: row.get(16)?,
        attestation_signature: row.get(17)?,
    })
}

fn task_from_raw(raw: RawTask) -> Result<TaskRow> {
    Ok(TaskRow {
        task_id: raw.task_id,
        campaign_id: raw.campaign_id,
        task_hash: word(&raw.task_hash)?,
        title: raw.title,
        description: raw.description,
        license: raw.license,
        bounty: uq(raw.bounty),
        authorization: from_json(&raw.authorization)?,
        sponsor_signature: hex::decode(raw.sponsor_signature.trim_start_matches("0x"))
            .map_err(|e| ServiceError::Store(e.to_string()))?,
        state: raw.state,
        holder: raw.holder.map(|h| word(&h)).transpose()?,
        generation: uq(raw.generation),
        expires_at: raw.expires_at.map(uq),
        verifying_generation: raw.verifying_generation.map(uq),
        signature_expires_at: raw.signature_expires_at.map(uq),
        pending: raw.pending.map(|p| from_json(&p)).transpose()?,
        attestation: raw.attestation.map(|a| from_json(&a)).transpose()?,
        attestation_signature: raw
            .attestation_signature
            .map(|s| hex::decode(s.trim_start_matches("0x")))
            .transpose()
            .map_err(|e| ServiceError::Store(e.to_string()))?,
    })
}

fn find_task(tx: &Connection, task_hash: &Bytes32) -> Result<Option<TaskRow>> {
    tx.query_row(
        &format!("SELECT {TASK_COLUMNS} FROM tasks WHERE task_hash = ?1"),
        params![hx(task_hash)],
        raw_task,
    )
    .optional()?
    .map(task_from_raw)
    .transpose()
}

fn load_task(tx: &Connection, task_hash: &Bytes32) -> Result<TaskRow> {
    find_task(tx, task_hash)?
        .ok_or_else(|| ServiceError::NotFound(format!("task {}", hx(task_hash))))
}

fn find_campaign(tx: &Connection, campaign_hash: &Bytes32) -> Result<Option<CampaignRow>> {
    let row = tx
        .query_row(
            "SELECT campaign_id, campaign_hash, sponsor, fee_bps, holdback_bps, \
             holdback_window_secs, required_skill_gate_hash, max_concurrent_leases, \
             funded_micro_usd, available_micro_usd, closed FROM campaigns WHERE campaign_hash = ?1",
            params![hx(campaign_hash)],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()?;
    let Some((id, hash, sponsor, fee, hold, window, gate, max, funded, available, closed)) = row
    else {
        return Ok(None);
    };
    Ok(Some(CampaignRow {
        view: CampaignView {
            campaign_id: id,
            campaign_hash: word(&hash)?,
            sponsor: word(&sponsor)?,
            fee_bps: uq(fee),
            holdback_bps: uq(hold),
            holdback_window_secs: uq(window),
            required_skill_gate_hash: gate.map(|g| word(&g)).transpose()?,
            max_concurrent_leases: uq(max),
            funded_micro_usd: uq(funded),
            available_micro_usd: uq(available),
            closed: closed != 0,
        },
    }))
}

fn load_campaign(tx: &Connection, campaign_hash: &Bytes32) -> Result<CampaignView> {
    find_campaign(tx, campaign_hash)?
        .map(|c| c.view)
        .ok_or_else(|| ServiceError::NotFound(format!("campaign {}", hx(campaign_hash))))
}

fn set_available(tx: &Connection, campaign_hash: &Bytes32, available: u64) -> Result<()> {
    tx.execute(
        "UPDATE campaigns SET available_micro_usd = ?2 WHERE campaign_hash = ?1",
        params![hx(campaign_hash), sq(available)?],
    )?;
    Ok(())
}

/// Adds `amount` back to a campaign's available balance.
fn release_to_campaign(tx: &Connection, campaign_hash: &Bytes32, amount: u64) -> Result<()> {
    let c = load_campaign(tx, campaign_hash)?;
    let available = c
        .available_micro_usd
        .checked_add(amount)
        .ok_or_else(|| ServiceError::Internal("the balance overflows".into()))?;
    set_available(tx, campaign_hash, available)
}

/// Expires every `pending_signature` task whose signature window closed before `now`: the
/// task becomes `expired`, its lease generation moves on, and its reserved bounty returns to
/// its campaign. The state test in the update releases each bounty exactly once.
fn expire_pending_in(tx: &Connection, now: u64) -> Result<u64> {
    let due: Vec<(String, String, i64)> = tx
        .prepare(
            "SELECT task_hash, campaign_hash, bounty_micro_usd FROM tasks \
             WHERE state = 'pending_signature' AND signature_expires_at < ?1",
        )?
        .query_map(params![sq(now)?], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut expired = 0;
    for (task, campaign, bounty) in due {
        let changed = tx.execute(
            "UPDATE tasks SET state = 'expired', lease_generation = lease_generation + 1, \
             pending_receipt_json = NULL, verifying_generation = NULL \
             WHERE task_hash = ?1 AND state = 'pending_signature'",
            params![task],
        )?;
        if changed == 1 {
            release_to_campaign(tx, &word(&campaign)?, uq(bounty))?;
            expired += 1;
        }
    }
    Ok(expired)
}

/// Drops from `epoch`, before its first export, every pending forfeiture that can no longer
/// take effect: its holdback already vested, or its deadline has passed, so any anchor of the
/// epoch would be late. The holdback returns to `unvested`. An exported epoch is never changed.
fn exclude_unenforceable_forfeits(
    tx: &Connection,
    epoch: u64,
    now: u64,
    window: u64,
) -> Result<()> {
    if epoch_exported(tx, epoch)? {
        return Ok(());
    }
    let pending: Vec<(String, i64, String)> = tx
        .prepare(
            "SELECT f.task_hash, l.receipt_epoch, l.state FROM forfeits f \
             JOIN holdback_lots l ON l.task_hash = f.task_hash \
             WHERE f.epoch = ?1 AND f.state = 'pending_anchor'",
        )?
        .query_map(params![sq(epoch)?], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (task, receipt_epoch, lot_state) in pending {
        let late = epoch_anchor_time(tx, uq(receipt_epoch))?
            .is_some_and(|t| now >= t.saturating_add(window));
        if lot_state != "forfeit_pending" || late {
            tx.execute(
                "UPDATE forfeits SET state = 'excluded' WHERE task_hash = ?1",
                params![task],
            )?;
            tx.execute(
                "UPDATE holdback_lots SET state = 'unvested', resolved_epoch = NULL \
                 WHERE task_hash = ?1 AND state = 'forfeit_pending'",
                params![task],
            )?;
        }
    }
    Ok(())
}

/// Whether `epoch` has been exported, so its tree may already be anchored.
fn epoch_exported(tx: &Connection, epoch: u64) -> Result<bool> {
    Ok(tx
        .query_row(
            "SELECT receipt_root IS NOT NULL FROM epochs WHERE epoch = ?1",
            params![sq(epoch)?],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}

fn current_epoch(tx: &Connection) -> Result<u64> {
    Ok(uq(tx.query_row(
        "SELECT value FROM meta WHERE key = 'current_open_epoch'",
        [],
        |r| r.get::<_, i64>(0),
    )?))
}

fn epoch_anchor_time(tx: &Connection, epoch: u64) -> Result<Option<u64>> {
    Ok(tx
        .query_row(
            "SELECT anchored_at FROM epochs WHERE epoch = ?1",
            params![sq(epoch)?],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .map(uq))
}

/// Records the ledger's chain, vault, coordinator and rates on first use, and refuses a ledger
/// recorded under other values: its receipts, balances and epochs are signed under those.
fn bind_ledger(tx: &Connection, config: &BountyConfig, coordinator: &Address) -> Result<()> {
    let binding = [
        ("chain_id", config.chain_id.to_string()),
        ("verifying_contract", hx(&config.vault_contract)),
        ("coordinator", hx(coordinator)),
        ("fee_bps", config.fee_bps.to_string()),
        ("fee_address", hx(&config.fee_address)),
        ("holdback_bps", config.holdback_bps.to_string()),
        (
            "holdback_window_secs",
            config.holdback_window_secs.to_string(),
        ),
    ];
    for (key, value) in binding {
        tx.execute(
            "INSERT OR IGNORE INTO ledger_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        let stored: String = tx.query_row(
            "SELECT value FROM ledger_meta WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )?;
        if stored != value {
            return Err(conflict(format!(
                "the ledger is bound to {key} {stored}, not {value}; use the original settings or another ledger"
            )));
        }
    }
    Ok(())
}

/// The verification slot of one lease generation. Dropping it frees the slot, so a failed or
/// abandoned verification never blocks the generation.
struct VerifySlot<'a> {
    svc: &'a BountyService,
    task_hash: Bytes32,
    generation: u64,
    armed: bool,
}

impl Drop for VerifySlot<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let freed = self.svc.with_tx(|tx| {
            tx.execute(
                "UPDATE tasks SET verifying_generation = NULL \
                 WHERE task_hash = ?1 AND verifying_generation = ?2",
                params![hx(&self.task_hash), sq(self.generation)?],
            )?;
            Ok(())
        });
        if let Err(e) = freed {
            tracing::error!(task = %hx(&self.task_hash), error = %e, "a verification slot was not freed");
        }
    }
}

/// The bounty coordinator.
pub struct BountyService {
    config: BountyConfig,
    domain: Eip712Domain,
    coordinator: SigningKey,
    attestor: Option<SigningKey>,
    operator_token_hash: Bytes32,
    conn: Mutex<Connection>,
    runner: Arc<dyn VerifierRunner>,
    verifications: Semaphore,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BountyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BountyService")
            .field("config", &self.config)
            .field("coordinator", &hx(&self.coordinator.address()))
            .finish()
    }
}

/// The keys and collaborators of a [`BountyService`].
pub struct ServiceParts {
    /// The coordinator key, which countersigns awards and signs forfeitures and refunds.
    pub coordinator: SigningKey,
    /// The verifier attestor key, if this host attests verifications.
    pub attestor: Option<SigningKey>,
    /// The bearer token of operator endpoints.
    pub operator_token: String,
    /// The verifier runner.
    pub runner: Arc<dyn VerifierRunner>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
}

impl BountyService {
    /// Opens or creates the ledger at `path`.
    pub fn open(config: BountyConfig, path: &std::path::Path, parts: ServiceParts) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(config, conn, parts)
    }

    /// A service over an in-memory ledger.
    pub fn in_memory(config: BountyConfig, parts: ServiceParts) -> Result<Self> {
        Self::init(config, Connection::open_in_memory()?, parts)
    }

    fn init(config: BountyConfig, mut conn: Connection, parts: ServiceParts) -> Result<Self> {
        if config.fee_bps > 10_000 || config.holdback_bps > 10_000 {
            return Err(bad("a rate is above 10000 basis points"));
        }
        if config.fee_bps > 0 && config.fee_address == [0; 20] {
            return Err(bad("a nonzero fee rate needs a nonzero fee address"));
        }
        if config.max_concurrent_verifications == 0 {
            return Err(bad("max_concurrent_verifications must be at least 1"));
        }
        if parts.operator_token.len() < 16 {
            return Err(bad("the operator token must be at least 16 bytes"));
        }
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        bind_ledger(&tx, &config, &parts.coordinator.address())?;
        // No verification survives a restart, so no slot can stay taken.
        tx.execute(
            "UPDATE tasks SET verifying_generation = NULL WHERE verifying_generation IS NOT NULL",
            [],
        )?;
        tx.commit()?;
        std::fs::create_dir_all(&config.bundles_root)?;
        Ok(Self {
            domain: config.domain(),
            verifications: Semaphore::new(config.max_concurrent_verifications),
            config,
            coordinator: parts.coordinator,
            attestor: parts.attestor,
            operator_token_hash: sha256(parts.operator_token.as_bytes()),
            conn: Mutex::new(conn),
            runner: parts.runner,
            clock: parts.clock,
        })
    }

    /// The settings.
    pub fn config(&self) -> &BountyConfig {
        &self.config
    }

    /// The signing domain.
    pub fn domain(&self) -> &Eip712Domain {
        &self.domain
    }

    /// The coordinator account.
    pub fn coordinator_address(&self) -> Address {
        self.coordinator.address()
    }

    /// The verifier attestor account, if any.
    pub fn attestor_address(&self) -> Option<Address> {
        self.attestor.as_ref().map(SigningKey::address)
    }

    /// Whether `token` is the operator token.
    pub fn is_operator(&self, token: &str) -> bool {
        sha256(token.as_bytes()) == self.operator_token_hash
    }

    fn now(&self) -> u64 {
        self.clock.now()
    }

    fn with_tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ServiceError::Internal("the ledger lock is poisoned".into()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn with_read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ServiceError::Internal("the ledger lock is poisoned".into()))?;
        f(&conn)
    }

    /// Checks freshness and the signature of `request`, then records it so it runs once.
    fn accept_request(
        &self,
        tx: &Connection,
        request: &BountyRequest,
        signature: &[u8],
    ) -> Result<()> {
        let now = self.now();
        let ttl = self.config.request_ttl_secs;
        if request.issued_at > now.saturating_add(ttl)
            || now > request.issued_at.saturating_add(ttl)
        {
            return Err(ServiceError::Unauthorized(
                "the request time is outside the freshness window".into(),
            ));
        }
        if !request.verify(&self.domain, signature) {
            return Err(ServiceError::Unauthorized(format!(
                "the signature is not {}'s",
                hx(&request.signer)
            )));
        }
        tx.execute(
            "DELETE FROM used_requests WHERE expires_at < ?1",
            params![sq(now)?],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO used_requests (digest, expires_at) VALUES (?1, ?2)",
            params![
                hx(&request.digest(&self.domain)),
                sq(request.issued_at.saturating_add(ttl))?
            ],
        )?;
        if inserted == 0 {
            return Err(conflict("the signed request was already used"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------ campaigns

    /// Registers sponsor-signed campaign metadata. The spendable budget starts at zero.
    pub fn register_campaign(&self, req: &RegisterCampaign) -> Result<CampaignView> {
        valid_id("campaign_id", &req.campaign_id)?;
        if req.sponsor == [0; 20] {
            return Err(bad("the sponsor must not be the zero address"));
        }
        if (req.fee_bps, req.holdback_bps, req.holdback_window_secs)
            != (
                self.config.fee_bps,
                self.config.holdback_bps,
                self.config.holdback_window_secs,
            )
        {
            return Err(bad(format!(
                "this coordinator settles with fee_bps {}, holdback_bps {} and holdback_window_secs {}",
                self.config.fee_bps, self.config.holdback_bps, self.config.holdback_window_secs
            )));
        }
        if req.max_concurrent_leases == 0 {
            return Err(bad("max_concurrent_leases must be at least 1"));
        }
        let hash = campaign_hash(&req.sponsor, &req.campaign_id);
        let request = BountyRequest {
            signer: req.sponsor,
            action: ACTION_REGISTER_CAMPAIGN,
            subject: campaign_subject(
                &hash,
                req.fee_bps,
                req.holdback_bps,
                req.holdback_window_secs,
                req.required_skill_gate_hash,
                req.max_concurrent_leases,
            ),
            issued_at: req.issued_at,
        };
        self.with_tx(|tx| {
            if let Some(existing) = find_campaign(tx, &hash)? {
                let v = existing.view;
                let same = v.campaign_hash == hash
                    && v.required_skill_gate_hash == req.required_skill_gate_hash
                    && v.max_concurrent_leases == req.max_concurrent_leases;
                return if same && request.verify(&self.domain, &req.signature) {
                    Ok(v)
                } else {
                    Err(conflict(format!(
                        "campaign {} is already registered",
                        req.campaign_id
                    )))
                };
            }
            self.accept_request(tx, &request, &req.signature)?;
            tx.execute(
                "INSERT INTO campaigns (campaign_id, campaign_hash, sponsor, fee_bps, holdback_bps, \
                 holdback_window_secs, required_skill_gate_hash, max_concurrent_leases, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    req.campaign_id,
                    hx(&hash),
                    hx(&req.sponsor),
                    sq(req.fee_bps)?,
                    sq(req.holdback_bps)?,
                    sq(req.holdback_window_secs)?,
                    req.required_skill_gate_hash.as_ref().map(hx),
                    sq(req.max_concurrent_leases)?,
                    sq(self.now())?,
                ],
            )?;
            load_campaign(tx, &hash)
        })
    }

    /// A campaign, by campaign hash.
    pub fn campaign(&self, campaign_hash: &Bytes32) -> Result<CampaignView> {
        self.with_read(|c| load_campaign(c, campaign_hash))
    }

    /// Records a finalized on-chain deposit once and credits the campaign.
    pub fn record_deposit(
        &self,
        campaign_hash: &Bytes32,
        req: &RecordDeposit,
    ) -> Result<DepositOutcome> {
        if req.amount_micro_usd == 0 {
            return Err(bad("a deposit must be positive"));
        }
        self.with_tx(|tx| {
            let c = load_campaign(tx, campaign_hash)?;
            if c.campaign_hash != req.campaign_hash || c.sponsor != req.sponsor {
                return Err(bad(
                    "the deposit names another campaign hash or sponsor than the campaign",
                ));
            }
            let existing = tx
                .query_row(
                    "SELECT campaign_hash, sponsor, amount_micro_usd, finalized_block FROM deposits \
                     WHERE tx_hash = ?1 AND log_index = ?2",
                    params![hx(&req.tx_hash), sq(req.log_index)?],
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
            if let Some((hash, sponsor, amount, block)) = existing {
                let same = hash == hx(&req.campaign_hash)
                    && sponsor == hx(&req.sponsor)
                    && uq(amount) == req.amount_micro_usd
                    && uq(block) == req.finalized_block;
                return if same {
                    Ok(DepositOutcome {
                        credited: false,
                        campaign: c,
                    })
                } else {
                    Err(conflict("another deposit is recorded for this log"))
                };
            }
            let funded = c
                .funded_micro_usd
                .checked_add(req.amount_micro_usd)
                .ok_or_else(|| bad("the funded total overflows"))?;
            let available = c.available_micro_usd + req.amount_micro_usd;
            tx.execute(
                "INSERT INTO deposits (tx_hash, log_index, campaign_hash, sponsor, amount_micro_usd, \
                 finalized_block, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    hx(&req.tx_hash),
                    sq(req.log_index)?,
                    hx(&req.campaign_hash),
                    hx(&req.sponsor),
                    sq(req.amount_micro_usd)?,
                    sq(req.finalized_block)?,
                    sq(self.now())?,
                ],
            )?;
            tx.execute(
                "UPDATE campaigns SET funded_micro_usd = ?2, available_micro_usd = ?3 \
                 WHERE campaign_hash = ?1",
                params![hx(campaign_hash), sq(funded)?, sq(available)?],
            )?;
            Ok(DepositOutcome {
                credited: true,
                campaign: load_campaign(tx, campaign_hash)?,
            })
        })
    }

    // ---------------------------------------------------------------------- tasks

    /// Publishes a sponsor-authorized task and reserves its bounty from the funded balance.
    pub fn publish_task(&self, req: &PublishTask) -> Result<TaskView> {
        valid_id("campaign_id", &req.campaign_id)?;
        valid_id("task_id", &req.task_id)?;
        if req.title.is_empty() || req.title.len() > MAX_TITLE_BYTES {
            return Err(bad(format!(
                "the title must be 1 to {MAX_TITLE_BYTES} bytes"
            )));
        }
        if req.description.len() > MAX_DESCRIPTION_BYTES {
            return Err(bad(format!(
                "the description must be at most {MAX_DESCRIPTION_BYTES} bytes"
            )));
        }
        if !self.config.licenses.contains(&req.license) {
            return Err(bad(format!(
                "license {:?} is not allowed; use one of {}",
                req.license,
                self.config.licenses.join(", ")
            )));
        }
        let auth = &req.authorization;
        if req.bounty_micro_usd == 0 || req.bounty_micro_usd > auth.max_gross_micro_usd {
            return Err(bad(
                "the bounty must be positive and at most the authorized maximum",
            ));
        }
        if auth.verifier_hash == [0; 32] || !self.runner.has_verifier(&auth.verifier_hash) {
            return Err(bad(format!(
                "no verifier is installed for {}",
                hx(&auth.verifier_hash)
            )));
        }
        if auth.verifier_signer != [0; 20] && Some(auth.verifier_signer) != self.attestor_address()
        {
            return Err(bad(
                "the verifier signer is not this host's verifier attestor",
            ));
        }
        let now = self.now();
        if auth.expires_at <= now {
            return Err(bad("the authorization has expired"));
        }
        if auth.campaign_hash != campaign_hash(&auth.sponsor, &req.campaign_id) {
            return Err(bad(
                "the authorization's campaign hash is not this sponsor's campaign identifier",
            ));
        }
        self.with_tx(|tx| {
            let c = load_campaign(tx, &auth.campaign_hash)?;
            if c.closed {
                return Err(conflict("the campaign is closed"));
            }
            if c.campaign_id != req.campaign_id
                || auth.sponsor != c.sponsor
                || auth.task_hash != task_hash(&c.campaign_hash, &req.task_id)
            {
                return Err(bad(
                    "the authorization names another campaign, sponsor or task hash",
                ));
            }
            auth.verify(&self.domain, &c.sponsor, &req.sponsor_signature)
                .map_err(|_| {
                    ServiceError::Unauthorized(
                        "the authorization is not signed by the campaign sponsor".into(),
                    )
                })?;
            if let Some(existing) = find_task(tx, &auth.task_hash)? {
                return if existing.authorization == *auth
                    && existing.bounty == req.bounty_micro_usd
                    && existing.task_id == req.task_id
                {
                    Ok(existing.view())
                } else {
                    Err(conflict(format!("task {} already exists", req.task_id)))
                };
            }
            if c.available_micro_usd < req.bounty_micro_usd {
                return Err(ServiceError::InsufficientFunds {
                    available: c.available_micro_usd,
                    required: req.bounty_micro_usd,
                });
            }
            tx.execute(
                "INSERT INTO tasks (task_id, campaign_id, task_hash, title, description, license, \
                 bounty_micro_usd, authorization_json, sponsor_signature, state, created_at, \
                 campaign_hash) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10, ?11)",
                params![
                    req.task_id,
                    req.campaign_id,
                    hx(&auth.task_hash),
                    req.title,
                    req.description,
                    req.license,
                    sq(req.bounty_micro_usd)?,
                    to_json(auth),
                    hex::encode(&req.sponsor_signature),
                    sq(now)?,
                    hx(&c.campaign_hash),
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    conflict("the task hash is already published")
                }
                other => other.into(),
            })?;
            set_available(
                tx,
                &c.campaign_hash,
                c.available_micro_usd - req.bounty_micro_usd,
            )?;
            Ok(load_task(tx, &auth.task_hash)?.view())
        })
    }

    /// One task, by task hash.
    pub fn task(&self, task_hash: &Bytes32) -> Result<TaskView> {
        self.with_read(|c| Ok(load_task(c, task_hash)?.view()))
    }

    /// Tasks, optionally of one campaign and in one state.
    pub fn list_tasks(
        &self,
        campaign_hash: Option<&Bytes32>,
        state: Option<&str>,
    ) -> Result<Vec<TaskView>> {
        self.with_read(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {TASK_COLUMNS} FROM tasks WHERE (?1 IS NULL OR campaign_hash = ?1) \
                 AND (?2 IS NULL OR state = ?2) ORDER BY created_at, task_hash LIMIT 1000"
            ))?;
            let rows = stmt
                .query_map(params![campaign_hash.map(hx), state], raw_task)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter()
                .map(|r| Ok(task_from_raw(r)?.view()))
                .collect()
        })
    }

    // --------------------------------------------------------------- contributors

    /// Registers a self-signed contributor and stores issuer-signed skill credentials.
    pub fn register_contributor(&self, req: &RegisterContributor) -> Result<ContributorView> {
        if req.contributor == [0; 20] {
            return Err(bad("the contributor must not be the zero address"));
        }
        let now = self.now();
        for c in &req.skill_credentials {
            let issuer = self
                .config
                .skill_issuer
                .ok_or_else(|| bad("this coordinator has no skill issuer"))?;
            if c.credential.contributor != req.contributor {
                return Err(bad("a credential names another contributor"));
            }
            if c.credential.expires_at <= now {
                return Err(bad("a credential has expired"));
            }
            c.credential
                .verify(&self.domain, &issuer, &c.signature)
                .map_err(|_| {
                    ServiceError::Unauthorized(
                        "a credential is not signed by the skill issuer".into(),
                    )
                })?;
        }
        let request = BountyRequest {
            signer: req.contributor,
            action: ACTION_REGISTER_CONTRIBUTOR,
            subject: [0; 32],
            issued_at: req.issued_at,
        };
        self.with_tx(|tx| {
            self.accept_request(tx, &request, &req.signature)?;
            tx.execute(
                "INSERT OR IGNORE INTO contributors (address, registered_at) VALUES (?1, ?2)",
                params![hx(&req.contributor), sq(now)?],
            )?;
            for c in &req.skill_credentials {
                let k = &c.credential;
                tx.execute(
                    "INSERT OR REPLACE INTO skill_credentials (contributor, campaign_hash, \
                     skill_gate_hash, expires_at, signature) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        hx(&k.contributor),
                        hx(&k.campaign_hash),
                        hx(&k.skill_gate_hash),
                        sq(k.expires_at)?,
                        hex::encode(&c.signature),
                    ],
                )?;
            }
            self.contributor_in(tx, &req.contributor)
        })
    }

    fn contributor_in(&self, tx: &Connection, contributor: &Address) -> Result<ContributorView> {
        let mut stmt = tx.prepare(
            "SELECT campaign_hash, skill_gate_hash, expires_at FROM skill_credentials \
             WHERE contributor = ?1 ORDER BY campaign_hash, skill_gate_hash",
        )?;
        let rows = stmt
            .query_map(params![hx(contributor)], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ContributorView {
            contributor: *contributor,
            skill_credentials: rows
                .into_iter()
                .map(|(c, g, e)| {
                    Ok(SkillCredential {
                        contributor: *contributor,
                        campaign_hash: word(&c)?,
                        skill_gate_hash: word(&g)?,
                        expires_at: uq(e),
                    })
                })
                .collect::<Result<_>>()?,
        })
    }

    fn check_skill(
        &self,
        tx: &Connection,
        contributor: &Address,
        campaign: &CampaignView,
        now: u64,
    ) -> Result<()> {
        let Some(gate) = campaign.required_skill_gate_hash else {
            return Ok(());
        };
        let issuer = self
            .config
            .skill_issuer
            .ok_or_else(|| ServiceError::Internal("the campaign needs a skill issuer".into()))?;
        let row = tx
            .query_row(
                "SELECT expires_at, signature FROM skill_credentials WHERE contributor = ?1 \
                 AND campaign_hash = ?2 AND skill_gate_hash = ?3",
                params![hx(contributor), hx(&campaign.campaign_hash), hx(&gate)],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        let denied = || {
            ServiceError::Unauthorized(
                "the contributor holds no valid credential for the campaign's skill gate".into(),
            )
        };
        let (expires_at, sig) = row.ok_or_else(denied)?;
        let credential = SkillCredential {
            contributor: *contributor,
            campaign_hash: campaign.campaign_hash,
            skill_gate_hash: gate,
            expires_at: uq(expires_at),
        };
        let sig = hex::decode(sig).map_err(|e| ServiceError::Store(e.to_string()))?;
        if credential.expires_at <= now || credential.verify(&self.domain, &issuer, &sig).is_err() {
            return Err(denied());
        }
        Ok(())
    }

    // --------------------------------------------------------------------- leases

    /// Creates or renews an exclusive lease on a task for a registered contributor.
    pub fn claim(&self, task_hash: &Bytes32, req: &ClaimTask) -> Result<LeaseView> {
        let now = self.now();
        self.with_tx(|tx| {
            let task = load_task(tx, task_hash)?;
            let request = BountyRequest {
                signer: req.contributor,
                action: ACTION_CLAIM,
                subject: task.task_hash,
                issued_at: req.issued_at,
            };
            self.accept_request(tx, &request, &req.signature)?;
            let registered: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM contributors WHERE address = ?1)",
                params![hx(&req.contributor)],
                |r| r.get(0),
            )?;
            if !registered {
                return Err(ServiceError::Unauthorized(
                    "the contributor is not registered".into(),
                ));
            }
            let live = |t: &TaskRow| t.expires_at.is_some_and(|e| e > now);
            let generation = match task.state.as_str() {
                "open" => task.generation + 1,
                "leased" if task.holder == Some(req.contributor) && live(&task) => task.generation,
                "leased" if !live(&task) => task.generation + 1,
                "leased" => return Err(conflict("another contributor holds the lease")),
                other => return Err(conflict(format!("the task is {other}"))),
            };
            let campaign = load_campaign(tx, &task.campaign_hash())?;
            if campaign.closed {
                return Err(conflict("the campaign is closed"));
            }
            self.check_skill(tx, &req.contributor, &campaign, now)?;
            let in_campaign: i64 = tx.query_row(
                "SELECT COUNT(*) FROM tasks WHERE campaign_hash = ?1 AND state = 'leased' \
                 AND lease_expires_at > ?2 AND task_hash != ?3",
                params![hx(&campaign.campaign_hash), sq(now)?, hx(task_hash)],
                |r| r.get(0),
            )?;
            if uq(in_campaign) >= campaign.max_concurrent_leases {
                return Err(conflict("the campaign's lease limit is reached"));
            }
            let held: i64 = tx.query_row(
                "SELECT COUNT(*) FROM tasks WHERE lease_holder = ?1 AND state = 'leased' \
                 AND lease_expires_at > ?2 AND task_hash != ?3",
                params![hx(&req.contributor), sq(now)?, hx(task_hash)],
                |r| r.get(0),
            )?;
            if uq(held) >= self.config.max_active_leases {
                return Err(conflict("the contributor's lease limit is reached"));
            }
            let expires_at = now.saturating_add(self.config.lease_secs);
            tx.execute(
                "UPDATE tasks SET state = 'leased', lease_holder = ?2, lease_generation = ?3, \
                 lease_expires_at = ?4 WHERE task_hash = ?1",
                params![
                    hx(task_hash),
                    hx(&req.contributor),
                    sq(generation)?,
                    sq(expires_at)?
                ],
            )?;
            Ok(LeaseView {
                task_id: task.task_id.clone(),
                task_hash: task.task_hash,
                holder: req.contributor,
                lease_generation: generation,
                expires_at,
            })
        })
    }

    // ----------------------------------------------------------------- submission

    /// Pins the artifact, runs the host-measured verifier, and on a pass locks the task in
    /// `pending_signature` with an unsigned receipt for the open epoch.
    ///
    /// Before the verifier runs, the host takes one of its verification permits and, inside
    /// one `BEGIN IMMEDIATE` transaction, the lease generation's verification slot. A second
    /// submission for the same generation while the slot is taken is a conflict; a submission
    /// with no free permit is [`ServiceError::Busy`]. The slot is freed when the run ends.
    pub fn submit(&self, task_hash: &Bytes32, req: &SubmitArtifact) -> Result<SubmitOutcome> {
        if req.artifact.len() > self.config.max_artifact_bytes {
            return Err(bad(format!(
                "the artifact is larger than {} bytes",
                self.config.max_artifact_bytes
            )));
        }
        if sha256(&req.artifact) != req.artifact_hash {
            return Err(bad(
                "the artifact does not hash to the submitted artifact hash",
            ));
        }
        let _permit = self.verifications.try_acquire().map_err(|_| {
            ServiceError::Busy("every verification slot of this host is in use".into())
        })?;
        let submitted_at = self.now();
        let task = self.with_tx(|tx| {
            let task = load_task(tx, task_hash)?;
            let request = BountyRequest {
                signer: req.contributor,
                action: ACTION_SUBMIT,
                subject: submit_subject(&task.task_hash, &req.artifact_hash, req.lease_generation),
                issued_at: req.issued_at,
            };
            self.accept_request(tx, &request, &req.signature)?;
            self.check_lease(&task, &req.contributor, req.lease_generation)?;
            if task.expires_at.is_none_or(|e| e <= submitted_at) {
                return Err(conflict("the lease has expired"));
            }
            if task.verifying_generation == Some(req.lease_generation) {
                return Err(conflict(
                    "a verification is already running for this lease generation",
                ));
            }
            tx.execute(
                "UPDATE tasks SET verifying_generation = ?2 WHERE task_hash = ?1",
                params![hx(task_hash), sq(req.lease_generation)?],
            )?;
            Ok(task)
        })?;
        let mut slot = VerifySlot {
            svc: self,
            task_hash: *task_hash,
            generation: req.lease_generation,
            armed: true,
        };
        let auth = task.authorization;
        let outcome = self
            .runner
            .run(&VerificationRequest {
                task_hash: task.task_hash,
                verifier_hash: auth.verifier_hash,
                artifact_hash: req.artifact_hash,
                artifact: &req.artifact,
            })
            .map_err(|e| match e {
                VerifierError::ArtifactHashMismatch { .. } => bad(e.to_string()),
                other => ServiceError::Internal(other.to_string()),
            })?;
        if outcome.verifier_hash != auth.verifier_hash || outcome.artifact_hash != req.artifact_hash
        {
            return Err(ServiceError::Internal(
                "the runner reported another verifier or artifact".into(),
            ));
        }
        let verified_at = self.now().max(submitted_at);
        let signature_expires_at = verified_at
            .saturating_add(self.config.signature_ttl_secs)
            .min(auth.expires_at);
        let attestation = outcome.attestation(task.task_hash);
        let attestation_signature = if auth.verifier_signer == [0; 20] {
            None
        } else {
            let key = self
                .attestor
                .as_ref()
                .filter(|k| k.address() == auth.verifier_signer)
                .ok_or_else(|| ServiceError::Internal("no attestor key for the task".into()))?;
            Some(
                attestation
                    .sign(&self.domain, key)
                    .map_err(|e| ServiceError::Internal(e.to_string()))?
                    .to_bytes()
                    .to_vec(),
            )
        };
        let result = self.with_tx(|tx| {
            let current = load_task(tx, task_hash)?;
            self.check_lease(&current, &req.contributor, req.lease_generation)?;
            let campaign = load_campaign(tx, &current.campaign_hash())?;
            let receipt = outcome.passed.then(|| BountyReceipt {
                epoch: 0,
                task_hash: current.task_hash,
                campaign_hash: campaign.campaign_hash,
                verifier_hash: outcome.verifier_hash,
                artifact_hash: outcome.artifact_hash,
                evidence_hash: outcome.evidence_hash,
                gross_micro_usd: current.bounty,
                contributor: req.contributor,
                sponsor: campaign.sponsor,
                coordinator: self.coordinator.address(),
                submitted_at,
                verified_at,
            });
            let receipt = match receipt {
                Some(mut r) => {
                    r.epoch = current_epoch(tx)?;
                    Some(r)
                }
                None => None,
            };
            let signature_expires_at = receipt.is_some().then_some(signature_expires_at);
            tx.execute(
                "UPDATE tasks SET state = ?2, pending_receipt_json = ?3, attestation_json = ?4, \
                 attestation_signature = ?5, exit_code = ?6, stdout = ?7, stderr = ?8, \
                 signature_expires_at = ?9, verifying_generation = NULL WHERE task_hash = ?1",
                params![
                    hx(task_hash),
                    if receipt.is_some() {
                        "pending_signature"
                    } else {
                        "leased"
                    },
                    receipt.as_ref().map(to_json),
                    to_json(&attestation),
                    attestation_signature.as_ref().map(hex::encode),
                    outcome.exit_code,
                    outcome.stdout,
                    outcome.stderr,
                    signature_expires_at.map(sq).transpose()?,
                ],
            )?;
            Ok(SubmitOutcome {
                task_id: current.task_id.clone(),
                task_hash: current.task_hash,
                passed: outcome.passed,
                exit_code: outcome.exit_code,
                timed_out: outcome.timed_out,
                stdout: outcome.stdout.clone(),
                stderr: outcome.stderr.clone(),
                attestation,
                attestation_signature: attestation_signature.clone(),
                receipt,
                signature_expires_at,
            })
        });
        // On success the final transaction freed the slot with the result.
        slot.armed = result.is_err();
        result
    }

    fn check_lease(&self, task: &TaskRow, contributor: &Address, generation: u64) -> Result<()> {
        if task.state != "leased" {
            return Err(conflict(format!("the task is {}", task.state)));
        }
        if task.holder != Some(*contributor) || task.generation != generation {
            return Err(conflict(
                "the contributor does not hold this lease generation",
            ));
        }
        Ok(())
    }

    /// The pending, unsigned receipt of a task, as rolled to the open epoch.
    pub fn pending_receipt(&self, task_hash: &Bytes32) -> Result<BountyReceipt> {
        self.with_read(|c| {
            load_task(c, task_hash)?.pending.ok_or_else(|| {
                ServiceError::NotFound(format!("no pending receipt for {}", hx(task_hash)))
            })
        })
    }

    /// Expires every passed submission whose signature window has closed and returns its
    /// reserved bounty to its campaign. Returns the number of tasks expired.
    pub fn expire_pending_signatures(&self) -> Result<u64> {
        let now = self.now();
        self.with_tx(|tx| expire_pending_in(tx, now))
    }

    // ------------------------------------------------------------------- finalize

    /// Verifies the contributor's signature, countersigns, splits the award, and records it.
    /// A retry of a finalized task returns the stored dual-signed receipt.
    pub fn finalize(&self, task_hash: &Bytes32, req: &FinalizeTask) -> Result<AwardView> {
        let now = self.now();
        self.with_tx(|tx| {
            let task = load_task(tx, task_hash)?;
            let task_id = task.task_id.as_str();
            if task.state == "awarded" {
                let line = self.receipt_line(tx, &task.task_hash)?;
                let same = line.receipt == req.receipt
                    && req
                        .receipt
                        .verify(
                            &self.domain,
                            &req.receipt.contributor,
                            &req.contributor_signature,
                        )
                        .is_ok();
                return if same {
                    Ok(AwardView {
                        task_id: task_id.to_owned(),
                        line,
                    })
                } else {
                    Err(conflict("the task is awarded under another receipt"))
                };
            }
            if task.state != "pending_signature" {
                return Err(conflict(format!("the task is {}", task.state)));
            }
            if task.holder != Some(req.receipt.contributor)
                || task.generation != req.lease_generation
            {
                return Err(conflict(
                    "the receipt's contributor does not hold this lease generation",
                ));
            }
            let pending = task
                .pending
                .ok_or_else(|| ServiceError::Store("a pending task has no receipt".into()))?;
            let window = task.signature_expires_at.ok_or_else(|| {
                ServiceError::Store("a pending task has no signature deadline".into())
            })?;
            if now > window {
                return Err(conflict(
                    "the signature window of this receipt has closed; the task is expiring",
                ));
            }
            let open = current_epoch(tx)?;
            if req.receipt.epoch != open || pending.epoch != open {
                return Err(conflict(format!(
                    "epoch {} is closed; sign the receipt for open epoch {open}",
                    req.receipt.epoch
                )));
            }
            if req.receipt != pending {
                return Err(bad("the receipt is not the pending receipt"));
            }
            let campaign = load_campaign(tx, &task.campaign_hash())?;
            let auth = task.authorization;
            auth.verify(&self.domain, &campaign.sponsor, &task.sponsor_signature)
                .map_err(|_| {
                    ServiceError::Unauthorized("the authorization no longer verifies".into())
                })?;
            if auth.expires_at < now {
                return Err(conflict("the task authorization has expired"));
            }
            if req.receipt.gross_micro_usd > auth.max_gross_micro_usd
                || req.receipt.verifier_hash != auth.verifier_hash
            {
                return Err(bad("the receipt exceeds the authorization"));
            }
            req.receipt
                .verify(
                    &self.domain,
                    &req.receipt.contributor,
                    &req.contributor_signature,
                )
                .map_err(|_| {
                    ServiceError::Unauthorized(
                        "the receipt is not signed by its contributor".into(),
                    )
                })?;
            let counter = req
                .receipt
                .countersign(&self.domain, &self.coordinator)
                .map_err(|e| bad(e.to_string()))?;
            let split = split_gross(
                req.receipt.gross_micro_usd,
                self.config.fee_bps,
                self.config.holdback_bps,
            )
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
            debug_assert_eq!(split.fee + split.available + split.holdback, split.gross);
            let attestation = task
                .attestation
                .ok_or_else(|| ServiceError::Store("a pending task has no attestation".into()))?;
            let line = ReceiptLine {
                receipt: req.receipt,
                contributor_signature: req.contributor_signature.clone(),
                coordinator_signature: counter.to_bytes().to_vec(),
                authorization: auth,
                sponsor_signature: task.sponsor_signature.clone(),
                attestation,
                attestation_signature: task.attestation_signature.clone(),
                fee_micro_usd: split.fee,
                available_micro_usd: split.available,
                holdback_micro_usd: split.holdback,
            };
            let r = &line.receipt;
            tx.execute(
                "INSERT INTO receipts (task_hash, task_id, epoch, campaign_hash, contributor, \
                 line_json, awarded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    hx(&r.task_hash),
                    task_id,
                    sq(r.epoch)?,
                    hx(&r.campaign_hash),
                    hx(&r.contributor),
                    to_json(&line),
                    sq(now)?,
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    conflict("the task hash is already awarded")
                }
                other => other.into(),
            })?;
            let credit = |account: &Address, kind: &str, amount: u64| -> Result<()> {
                if amount > 0 && *account != [0; 20] {
                    tx.execute(
                        "INSERT INTO credits (account, kind, task_hash, campaign_hash, \
                         amount_micro_usd, epoch) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            hx(account),
                            kind,
                            hx(&r.task_hash),
                            hx(&r.campaign_hash),
                            sq(amount)?,
                            sq(r.epoch)?
                        ],
                    )?;
                }
                Ok(())
            };
            credit(&r.contributor, "available", split.available)?;
            credit(&self.config.fee_address, "fee", split.fee)?;
            tx.execute(
                "INSERT INTO holdback_lots (task_hash, contributor, campaign_hash, \
                 amount_micro_usd, receipt_epoch, state) VALUES (?1, ?2, ?3, ?4, ?5, 'unvested')",
                params![
                    hx(&r.task_hash),
                    hx(&r.contributor),
                    hx(&r.campaign_hash),
                    sq(split.holdback)?,
                    sq(r.epoch)?
                ],
            )?;
            tx.execute(
                "UPDATE tasks SET state = 'awarded', pending_receipt_json = NULL, \
                 signature_expires_at = NULL WHERE task_hash = ?1",
                params![hx(task_hash)],
            )?;
            Ok(AwardView {
                task_id: task_id.to_owned(),
                line,
            })
        })
    }

    fn receipt_line(&self, tx: &Connection, task_hash: &Bytes32) -> Result<ReceiptLine> {
        let json: String = tx
            .query_row(
                "SELECT line_json FROM receipts WHERE task_hash = ?1",
                params![hx(task_hash)],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ServiceError::NotFound(format!("receipt {}", hx(task_hash))))?;
        from_json(&json)
    }

    /// The dual-signed receipt of a task.
    pub fn bounty_receipt(&self, task_hash: &Bytes32) -> Result<AwardView> {
        self.with_read(|c| {
            let task_id: String = c
                .query_row(
                    "SELECT task_id FROM receipts WHERE task_hash = ?1",
                    params![hx(task_hash)],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| ServiceError::NotFound(format!("receipt {}", hx(task_hash))))?;
            Ok(AwardView {
                task_id,
                line: self.receipt_line(c, task_hash)?,
            })
        })
    }

    // ---------------------------------------------------------- forfeits, refunds

    /// Records the forfeiture of an unvested holdback before its deadline, in the open epoch.
    ///
    /// The holdback stays held while the forfeiture is `pending_anchor`. It returns to the
    /// campaign only in [`Self::record_anchor`], when the epoch that holds the forfeiture is
    /// anchored before the holdback deadline. A forfeiture that misses the deadline is void,
    /// and the holdback vests as if there were none.
    pub fn forfeit(&self, req: &RecordForfeit) -> Result<ForfeitLine> {
        let window = self.config.holdback_window_secs;
        if window == 0 {
            return Err(conflict(
                "with no holdback window, no holdback can be forfeited",
            ));
        }
        let now = self.now();
        self.with_tx(|tx| {
            let lot = tx
                .query_row(
                    "SELECT receipt_epoch, state FROM holdback_lots WHERE task_hash = ?1",
                    params![hx(&req.task_hash)],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
                .ok_or_else(|| {
                    ServiceError::NotFound(format!("holdback {}", hx(&req.task_hash)))
                })?;
            let (receipt_epoch, state) = lot;
            if state != "unvested" {
                return Err(conflict(format!("the holdback is {state}")));
            }
            if let Some(t) = epoch_anchor_time(tx, uq(receipt_epoch))? {
                if now >= t.saturating_add(window) {
                    return Err(conflict("the holdback deadline has passed"));
                }
            }
            let record = ForfeitRecord {
                epoch: current_epoch(tx)?,
                task_hash: req.task_hash,
                reason_code: req.reason,
                reason_hash: req.reason_hash,
            };
            let line = ForfeitLine {
                record,
                coordinator_signature: record
                    .sign(&self.domain, &self.coordinator)
                    .map_err(|e| ServiceError::Internal(e.to_string()))?
                    .to_bytes()
                    .to_vec(),
            };
            tx.execute(
                "INSERT INTO forfeits (task_hash, epoch, line_json, recorded_at, state) \
                 VALUES (?1, ?2, ?3, ?4, 'pending_anchor')",
                params![
                    hx(&req.task_hash),
                    sq(record.epoch)?,
                    to_json(&line),
                    sq(now)?
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    conflict("a forfeiture of this holdback is already recorded")
                }
                other => other.into(),
            })?;
            tx.execute(
                "UPDATE holdback_lots SET state = 'forfeit_pending', resolved_epoch = ?2 \
                 WHERE task_hash = ?1",
                params![hx(&req.task_hash), sq(record.epoch)?],
            )?;
            Ok(line)
        })
    }

    /// The state of a forfeiture: `pending_anchor`, `credited`, `void` or `excluded`.
    pub fn forfeit_state(&self, task_hash: &Bytes32) -> Result<String> {
        self.with_read(|c| {
            c.query_row(
                "SELECT state FROM forfeits WHERE task_hash = ?1",
                params![hx(task_hash)],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ServiceError::NotFound(format!("forfeit {}", hx(task_hash))))
        })
    }

    /// Closes a campaign, cancels its open tasks, and refunds the available balance to the
    /// sponsor. A later call refunds holdbacks forfeited since.
    ///
    /// Passed submissions whose signature window has closed are expired first, so a
    /// contributor who never signs cannot hold the refund.
    pub fn refund(&self, campaign_hash: &Bytes32) -> Result<Option<RefundLine>> {
        let now = self.now();
        self.with_tx(|tx| {
            expire_pending_in(tx, now)?;
            let c = load_campaign(tx, campaign_hash)?;
            let key = hx(campaign_hash);
            let busy: i64 = tx.query_row(
                "SELECT COUNT(*) FROM tasks WHERE campaign_hash = ?1 AND (state = 'pending_signature' \
                 OR (state = 'leased' AND lease_expires_at > ?2))",
                params![key, sq(now)?],
                |r| r.get(0),
            )?;
            if busy > 0 {
                return Err(conflict(
                    "the campaign has a live lease or an unsigned award",
                ));
            }
            let released: i64 = tx.query_row(
                "SELECT COALESCE(SUM(bounty_micro_usd), 0) FROM tasks WHERE campaign_hash = ?1 \
                 AND state IN ('open', 'leased')",
                params![key],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE tasks SET state = 'cancelled' WHERE campaign_hash = ?1 \
                 AND state IN ('open', 'leased')",
                params![key],
            )?;
            let amount = c
                .available_micro_usd
                .checked_add(uq(released))
                .ok_or_else(|| ServiceError::Internal("the balance overflows".into()))?;
            tx.execute(
                "UPDATE campaigns SET closed = 1, available_micro_usd = 0 WHERE campaign_hash = ?1",
                params![key],
            )?;
            if amount == 0 {
                return Ok(None);
            }
            let record = CampaignRefund {
                epoch: current_epoch(tx)?,
                campaign_hash: c.campaign_hash,
                sponsor: c.sponsor,
                amount_micro_usd: amount,
            };
            let line = RefundLine {
                record,
                coordinator_signature: record
                    .sign(&self.domain, &self.coordinator)
                    .map_err(|e| ServiceError::Internal(e.to_string()))?
                    .to_bytes()
                    .to_vec(),
            };
            tx.execute(
                "INSERT INTO refunds (campaign_hash, epoch, amount_micro_usd, line_json) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![key, sq(record.epoch)?, sq(amount)?, to_json(&line)],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    conflict("the campaign is already refunded in the open epoch")
                }
                other => other.into(),
            })?;
            Ok(Some(line))
        })
    }

    // --------------------------------------------------------------------- epochs

    /// The open epoch.
    pub fn current_open_epoch(&self) -> Result<u64> {
        self.with_read(current_epoch)
    }

    /// Closes the open epoch and rolls every unsigned pending receipt into the next one.
    /// Receipts whose signature window has closed expire instead, and forfeitures that can no
    /// longer take effect leave the epoch.
    pub fn close_epoch(&self, epoch: u64) -> Result<u64> {
        let now = self.now();
        self.with_tx(|tx| {
            let open = current_epoch(tx)?;
            if epoch != open {
                return Err(conflict(format!("the open epoch is {open}, not {epoch}")));
            }
            expire_pending_in(tx, now)?;
            exclude_unenforceable_forfeits(tx, epoch, now, self.config.holdback_window_secs)?;
            let next = epoch
                .checked_add(1)
                .ok_or_else(|| conflict("the epoch counter is exhausted"))?;
            let pending: Vec<(String, String)> = tx
                .prepare(
                    "SELECT task_hash, pending_receipt_json FROM tasks \
                     WHERE state = 'pending_signature'",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (task, json) in pending {
                let mut receipt: BountyReceipt = from_json(&json)?;
                if receipt.epoch == epoch {
                    receipt.epoch = next;
                    tx.execute(
                        "UPDATE tasks SET pending_receipt_json = ?2 WHERE task_hash = ?1",
                        params![task, to_json(&receipt)],
                    )?;
                }
            }
            tx.execute(
                "INSERT INTO epochs (epoch, closed_at) VALUES (?1, ?2)",
                params![sq(epoch)?, sq(now)?],
            )?;
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'current_open_epoch'",
                params![sq(next)?],
            )?;
            Ok(next)
        })
    }

    fn records(&self, tx: &Connection, epoch: u64) -> Result<EpochRecords> {
        let lines = |sql: &str| -> Result<Vec<String>> {
            Ok(tx
                .prepare(sql)?
                .query_map(params![sq(epoch)?], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        };
        let mut records = EpochRecords {
            receipts: lines("SELECT line_json FROM receipts WHERE epoch = ?1")?
                .iter()
                .map(|j| from_json(j))
                .collect::<Result<_>>()?,
            forfeits: lines(
                "SELECT line_json FROM forfeits WHERE epoch = ?1 AND state != 'excluded'",
            )?
            .iter()
            .map(|j| from_json(j))
            .collect::<Result<_>>()?,
            refunds: lines("SELECT line_json FROM refunds WHERE epoch = ?1")?
                .iter()
                .map(|j| from_json(j))
                .collect::<Result<_>>()?,
        };
        records.sort();
        Ok(records)
    }

    fn manifest_of(&self, epoch: u64, records: &EpochRecords) -> Manifest {
        let tree = records.tree();
        Manifest {
            schema_version: bundler::SCHEMA_VERSION,
            lane: bundler::LANE.to_owned(),
            epoch,
            chain_id: self.config.chain_id,
            vault_contract: self.config.vault_contract,
            coordinator: self.coordinator.address(),
            fee_address: self.config.fee_address,
            fee_bps: self.config.fee_bps,
            holdback_bps: self.config.holdback_bps,
            holdback_window_secs: self.config.holdback_window_secs,
            receipt_root: tree.root(),
            leaf_count: tree.leaf_count(),
            receipt_count: records.receipts.len() as u64,
            forfeit_count: records.forfeits.len() as u64,
            refund_count: records.refunds.len() as u64,
            anchored_at: None,
            cumulative_payout_root: None,
            cumulative_leaf_count: None,
            cumulative_total: None,
        }
    }

    /// Writes the record files and manifest of a closed epoch. The manifest's receipt root
    /// and leaf count are what the coordinator anchors.
    pub fn export_epoch(&self, epoch: u64) -> Result<Manifest> {
        let now = self.now();
        self.with_tx(|tx| {
            if epoch >= current_epoch(tx)? {
                return Err(conflict(format!("epoch {epoch} is not closed")));
            }
            exclude_unenforceable_forfeits(tx, epoch, now, self.config.holdback_window_secs)?;
            let records = self.records(tx, epoch)?;
            let manifest = self.manifest_of(epoch, &records);
            let stored = tx
                .query_row(
                    "SELECT receipt_root, anchored_at FROM epochs WHERE epoch = ?1",
                    params![sq(epoch)?],
                    |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?)),
                )
                .optional()?;
            if let Some((Some(root), anchored)) = stored {
                if root != hx(&manifest.receipt_root) {
                    return Err(ServiceError::Internal(format!(
                        "epoch {epoch} re-exports to another root"
                    )));
                }
                if anchored.is_some() {
                    // The epoch is anchored and its payout manifest is already written.
                    return bundler::read_manifest(&self.config.bundles_root, epoch)
                        .map_err(Into::into);
                }
            }
            bundler::write_records(&self.config.bundles_root, &manifest, &records)?;
            tx.execute(
                "UPDATE epochs SET receipt_root = ?2, leaf_count = ?3 WHERE epoch = ?1",
                params![
                    sq(epoch)?,
                    hx(&manifest.receipt_root),
                    sq(manifest.leaf_count)?
                ],
            )?;
            Ok(manifest)
        })
    }

    /// Records the on-chain anchor of an exported epoch, replays every epoch through it with
    /// the anchor times, and writes its payout proofs and payout manifest.
    pub fn record_anchor(&self, epoch: u64, anchor: &RecordAnchor) -> Result<Manifest> {
        self.with_tx(|tx| {
            let row = tx
                .query_row(
                    "SELECT receipt_root, leaf_count, anchored_at FROM epochs WHERE epoch = ?1",
                    params![sq(epoch)?],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, Option<i64>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((Some(root), Some(count), anchored)) = row else {
                return Err(conflict(format!("epoch {epoch} is not exported")));
            };
            if root != hx(&anchor.receipt_root) || uq(count) != anchor.receipt_count {
                return Err(bad("the anchor is not the exported root and count"));
            }
            if anchored.is_some_and(|t| uq(t) != anchor.anchored_at) {
                return Err(conflict("another anchor time is recorded"));
            }
            let mut anchors = Vec::new();
            let mut epochs = Vec::new();
            for e in 0..epoch {
                let t = epoch_anchor_time(tx, e)?
                    .ok_or_else(|| conflict(format!("epoch {e} has no recorded anchor")))?;
                anchors.push(t);
                epochs.push(self.records(tx, e)?);
            }
            anchors.push(anchor.anchored_at);
            let records = self.records(tx, epoch)?;
            epochs.push(records.clone());
            let replay = replay_payouts(
                &epochs,
                &anchors,
                self.config.fee_address,
                self.config.holdback_window_secs,
            )
            .map_err(|e| conflict(e.to_string()))?;
            self.settle_forfeits(tx, epoch, &replay)?;
            self.vest_holdbacks(tx, &replay)?;
            let mut manifest = self.manifest_of(epoch, &records);
            manifest.anchored_at = Some(anchor.anchored_at);
            manifest.cumulative_payout_root = Some(replay.tree.root());
            manifest.cumulative_leaf_count = Some(replay.tree.leaf_count());
            manifest.cumulative_total = Some(replay.tree.total());
            bundler::write_proofs(
                &self.config.bundles_root,
                &PayoutProofs::of(epoch, &replay.tree),
            )?;
            bundler::write_manifest(&self.config.bundles_root, &manifest)?;
            tx.execute(
                "UPDATE epochs SET anchored_at = ?2 WHERE epoch = ?1",
                params![sq(epoch)?, sq(anchor.anchored_at)?],
            )?;
            Ok(manifest)
        })
    }

    /// Settles every pending forfeiture of epochs through `epoch` against the replay with the
    /// anchor times. A forfeiture the replay applied in its own epoch, that is anchored before
    /// the holdback deadline, returns the holdback to the campaign now, once. Any other is void.
    fn settle_forfeits(&self, tx: &Connection, epoch: u64, replay: &PayoutReplay) -> Result<()> {
        let pending: Vec<(String, i64, String, i64)> = tx
            .prepare(
                "SELECT f.task_hash, f.epoch, l.campaign_hash, l.amount_micro_usd FROM forfeits f \
                 JOIN holdback_lots l ON l.task_hash = f.task_hash \
                 WHERE f.epoch <= ?1 AND f.state = 'pending_anchor'",
            )?
            .query_map(params![sq(epoch)?], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (task, forfeit_epoch, campaign, amount) in pending {
            let forfeit_epoch = uq(forfeit_epoch);
            let applied = replay
                .lots
                .get(&word::<32>(&task)?)
                .and_then(|l| l.resolved)
                == Some((forfeit_epoch, false));
            if applied {
                tx.execute(
                    "UPDATE holdback_lots SET state = 'forfeited', resolved_epoch = ?2 \
                     WHERE task_hash = ?1 AND state = 'forfeit_pending'",
                    params![task, sq(forfeit_epoch)?],
                )?;
                tx.execute(
                    "UPDATE forfeits SET state = 'credited' WHERE task_hash = ?1",
                    params![task],
                )?;
                release_to_campaign(tx, &word(&campaign)?, uq(amount))?;
            } else {
                tx.execute(
                    "UPDATE forfeits SET state = 'void' WHERE task_hash = ?1",
                    params![task],
                )?;
                tx.execute(
                    "UPDATE holdback_lots SET state = 'unvested', resolved_epoch = NULL \
                     WHERE task_hash = ?1 AND state = 'forfeit_pending'",
                    params![task],
                )?;
            }
        }
        Ok(())
    }

    /// Vests every holdback the replay vests and credits its contributor once. A pending
    /// forfeiture of a vested holdback in a later epoch can no longer take effect: it leaves
    /// that epoch if the epoch is not exported yet, and is void otherwise.
    fn vest_holdbacks(&self, tx: &Connection, replay: &PayoutReplay) -> Result<()> {
        for (task, lot) in &replay.lots {
            let Some((e, true)) = lot.resolved else {
                continue;
            };
            let state: Option<String> = tx
                .query_row(
                    "SELECT state FROM holdback_lots WHERE task_hash = ?1",
                    params![hx(task)],
                    |r| r.get(0),
                )
                .optional()?;
            match state.as_deref() {
                Some("unvested") | Some("forfeit_pending") => {}
                Some("forfeited") => {
                    return Err(ServiceError::Internal(format!(
                        "the replay vests the forfeited holdback of {}",
                        hx(task)
                    )))
                }
                _ => continue,
            }
            if state.as_deref() == Some("forfeit_pending") {
                let forfeit_epoch: i64 = tx.query_row(
                    "SELECT epoch FROM forfeits WHERE task_hash = ?1",
                    params![hx(task)],
                    |r| r.get(0),
                )?;
                let outcome = if epoch_exported(tx, uq(forfeit_epoch))? {
                    "void"
                } else {
                    "excluded"
                };
                tx.execute(
                    "UPDATE forfeits SET state = ?2 WHERE task_hash = ?1 AND state = 'pending_anchor'",
                    params![hx(task), outcome],
                )?;
            }
            tx.execute(
                "UPDATE holdback_lots SET state = 'vested', resolved_epoch = ?2 WHERE task_hash = ?1",
                params![hx(task), sq(e)?],
            )?;
            tx.execute(
                "INSERT INTO credits (account, kind, task_hash, campaign_hash, amount_micro_usd, \
                 epoch) SELECT contributor, 'holdback', task_hash, campaign_hash, \
                 amount_micro_usd, ?2 FROM holdback_lots WHERE task_hash = ?1 \
                 AND amount_micro_usd > 0",
                params![hx(task), sq(e)?],
            )?;
        }
        Ok(())
    }

    /// The published manifest of an epoch.
    pub fn epoch_manifest(&self, epoch: u64) -> Result<Manifest> {
        bundler::read_manifest(&self.config.bundles_root, epoch).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ServiceError::NotFound(format!("epoch {epoch} is not exported"))
            } else {
                e.into()
            }
        })
    }

    /// The state of a holdback lot: `unvested`, `forfeit_pending`, `vested` or `forfeited`.
    pub fn holdback_state(&self, task_hash: &Bytes32) -> Result<String> {
        self.with_read(|c| {
            c.query_row(
                "SELECT state FROM holdback_lots WHERE task_hash = ?1",
                params![hx(task_hash)],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ServiceError::NotFound(format!("holdback {}", hx(task_hash))))
        })
    }
}
