//! Request and response bodies of the HTTP API.

use flotilla_protocol::bounty::{
    BountyReceipt, ForfeitReason, SkillCredential, TaskAuthorization, VerificationAttestation,
};
use flotilla_settlement_core::{Address, Bytes32};
use serde::{Deserialize, Serialize};

use crate::bundler::ReceiptLine;
use crate::serde_util;

/// `POST /v1/campaigns`: campaign metadata, signed by the sponsor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterCampaign {
    /// The sponsor's campaign identifier.
    pub campaign_id: String,
    /// The sponsor account, which funds the campaign on chain.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub sponsor: Address,
    /// The fee rate. It must equal the coordinator's.
    pub fee_bps: u64,
    /// The holdback rate. It must equal the coordinator's.
    pub holdback_bps: u64,
    /// The holdback window. It must equal the coordinator's.
    pub holdback_window_secs: u64,
    /// The skill gate a contributor must hold a credential for, if any.
    #[serde(default, with = "serde_util::opt_word")]
    pub required_skill_gate_hash: Option<Bytes32>,
    /// The most unexpired leases the campaign allows at once.
    pub max_concurrent_leases: u64,
    /// When the sponsor signed the request.
    pub issued_at: u64,
    /// The sponsor's `BountyRequest` signature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub signature: Vec<u8>,
}

/// A campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignView {
    /// The sponsor's campaign identifier.
    pub campaign_id: String,
    /// `keccak256(abi.encode(sponsor, keccak256(campaign_id)))`.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// The sponsor.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub sponsor: Address,
    /// The fee rate.
    pub fee_bps: u64,
    /// The holdback rate.
    pub holdback_bps: u64,
    /// The holdback window.
    pub holdback_window_secs: u64,
    /// The required skill gate, if any.
    #[serde(with = "serde_util::opt_word")]
    pub required_skill_gate_hash: Option<Bytes32>,
    /// The lease limit.
    pub max_concurrent_leases: u64,
    /// The sum of recorded finalized deposits.
    pub funded_micro_usd: u64,
    /// The spendable balance: deposits less reservations, awards and refunds.
    pub available_micro_usd: u64,
    /// Whether the campaign is closed.
    pub closed: bool,
}

/// `POST /v1/campaigns/{campaign_hash}/deposits`: a finalized on-chain deposit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordDeposit {
    /// The funding transaction.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub tx_hash: Bytes32,
    /// The position of the `CampaignFunded` log in its block.
    pub log_index: u64,
    /// The campaign the log names.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// The sponsor the log names.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub sponsor: Address,
    /// The deposited amount, in micro-USD.
    pub amount_micro_usd: u64,
    /// The finalized block that holds the log.
    pub finalized_block: u64,
}

/// The result of recording a deposit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositOutcome {
    /// Whether this call credited the campaign; `false` for a repeated deposit.
    pub credited: bool,
    /// The campaign after the call.
    pub campaign: CampaignView,
}

/// `POST /v1/tasks`: a sponsor-authorized task. The authorization's campaign hash names the
/// campaign; it must be the hash of the authorization's sponsor and `campaign_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishTask {
    /// The sponsor's campaign identifier.
    pub campaign_id: String,
    /// The task identifier, unique in its campaign.
    pub task_id: String,
    /// A short title.
    pub title: String,
    /// The task description.
    #[serde(default)]
    pub description: String,
    /// The license of the task material and of every submission.
    pub license: String,
    /// The fixed award, in micro-USD.
    pub bounty_micro_usd: u64,
    /// The sponsor's authorization.
    pub authorization: TaskAuthorization,
    /// The sponsor's signature over the authorization.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub sponsor_signature: Vec<u8>,
}

/// A lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseView {
    /// The task.
    pub task_id: String,
    /// The task hash.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// The holder.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub holder: Address,
    /// The lease generation; a new holder increments it.
    pub lease_generation: u64,
    /// When the lease ends.
    pub expires_at: u64,
}

/// A task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskView {
    /// The task identifier.
    pub task_id: String,
    /// The sponsor's campaign identifier.
    pub campaign_id: String,
    /// The campaign hash.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// The task hash.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// The title.
    pub title: String,
    /// The description.
    pub description: String,
    /// The license.
    pub license: String,
    /// The fixed award.
    pub bounty_micro_usd: u64,
    /// The sponsor's authorization.
    pub authorization: TaskAuthorization,
    /// `open`, `leased`, `pending_signature`, `awarded`, `expired` or `cancelled`.
    pub state: String,
    /// While the task is `pending_signature`, the last second the contributor may finalize.
    pub signature_expires_at: Option<u64>,
    /// The current lease, if any.
    pub lease: Option<LeaseView>,
}

/// A skill credential with the issuer's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSkillCredential {
    /// The credential.
    pub credential: SkillCredential,
    /// The issuer's signature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub signature: Vec<u8>,
}

/// `POST /v1/contributors`: a contributor account, signed by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterContributor {
    /// The contributor account.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub contributor: Address,
    /// When the contributor signed the request.
    pub issued_at: u64,
    /// The contributor's `BountyRequest` signature.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub signature: Vec<u8>,
    /// Skill credentials to store.
    #[serde(default)]
    pub skill_credentials: Vec<SignedSkillCredential>,
}

/// A contributor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributorView {
    /// The contributor account.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub contributor: Address,
    /// The stored credentials.
    pub skill_credentials: Vec<SkillCredential>,
}

/// `POST /v1/tasks/{task_hash}/claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimTask {
    /// The contributor.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub contributor: Address,
    /// When the contributor signed the request.
    pub issued_at: u64,
    /// The contributor's `BountyRequest` signature; the subject is the task hash.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub signature: Vec<u8>,
}

/// `POST /v1/tasks/{task_hash}/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitArtifact {
    /// The contributor.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub contributor: Address,
    /// The lease generation the contributor holds.
    pub lease_generation: u64,
    /// The SHA-256 digest of the artifact.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub artifact_hash: Bytes32,
    /// The artifact bytes.
    #[serde(with = "serde_util::base64_bytes")]
    pub artifact: Vec<u8>,
    /// When the contributor signed the request.
    pub issued_at: u64,
    /// The contributor's `BountyRequest` signature; see [`crate::request::submit_subject`].
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub signature: Vec<u8>,
}

/// The result of a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitOutcome {
    /// The task identifier.
    pub task_id: String,
    /// The task hash.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// Whether the verifier passed.
    pub passed: bool,
    /// The host-captured exit code.
    pub exit_code: i32,
    /// Whether the host stopped the verifier at the timeout.
    pub timed_out: bool,
    /// The captured standard output.
    #[serde(with = "serde_util::base64_bytes")]
    pub stdout: Vec<u8>,
    /// The captured standard error.
    #[serde(with = "serde_util::base64_bytes")]
    pub stderr: Vec<u8>,
    /// The verification attestation.
    pub attestation: VerificationAttestation,
    /// The attestor's signature, when the task names an attestor.
    #[serde(with = "serde_util::opt_bytes")]
    pub attestation_signature: Option<Vec<u8>>,
    /// On a pass, the unsigned receipt for the contributor to sign.
    pub receipt: Option<BountyReceipt>,
    /// On a pass, the last second the contributor may finalize. After it, the task expires
    /// and its bounty returns to the campaign.
    pub signature_expires_at: Option<u64>,
}

/// `POST /v1/tasks/{task_hash}/finalize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizeTask {
    /// The lease generation that submitted.
    pub lease_generation: u64,
    /// The receipt, exactly as the coordinator returned it for the open epoch.
    pub receipt: BountyReceipt,
    /// The contributor's signature over the receipt.
    #[serde(with = "flotilla_settlement_core::serde_hex::vec")]
    pub contributor_signature: Vec<u8>,
}

/// An award.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardView {
    /// The task.
    pub task_id: String,
    /// The dual-signed bundle line.
    pub line: ReceiptLine,
}

/// `POST /v1/forfeits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordForfeit {
    /// The task whose holdback is forfeited.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub task_hash: Bytes32,
    /// The reason.
    pub reason: ForfeitReason,
    /// The digest of the supporting evidence.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub reason_hash: Bytes32,
}

/// `POST /v1/epochs/{epoch}/anchor`: the on-chain anchor of an exported epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordAnchor {
    /// The anchored root.
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The anchored count.
    pub receipt_count: u64,
    /// The anchor block time.
    pub anchored_at: u64,
}

/// The open epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochStatus {
    /// The epoch new awards, forfeitures and refunds go into.
    pub current_open_epoch: u64,
}
