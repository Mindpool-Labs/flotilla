//! The messages a provider and a coordinator exchange over the provider WebSocket.
//!
//! Each frame is one JSON object with a `type` field naming the message. Fixed-width bytes
//! (session identifiers, nonces, hashes, addresses) and signatures are `0x`-prefixed lowercase
//! hex text. Sealed ciphertexts and attestation blobs are standard base64 with padding. Every
//! object refuses fields it does not define.
//!
//! ```text
//! coordinator                               provider
//!     | server_hello  -------------------->     |
//!     |     <--------------------  register     |   signed SessionAuth
//!     | register_ack  -------------------->     |   signed SessionAck
//!     |     <-------------------  heartbeat     |   repeated
//!     | job_dispatch  -------------------->     |
//!     |     <-------------------  job_chunk     |   seq 0, 1, 2, ...
//!     |     <-----------  job_done | job_failed |   one terminal per job
//!     | job_cancel    -------------------->     |   optional
//! ```
//!
//! ## Privacy classes on the wire
//!
//! | message | P0 | P1 |
//! |---|---|---|
//! | `register` | no `attestation` | `hpke_pubkey` and `attestation` required |
//! | `job_dispatch` | `prompt_json` set, no `sealed_request` | `sealed_request` set, `prompt_json` empty |
//! | `job_chunk` | `delta_content` and `logprobs` | `sealed_chunk`, with `salt` on `seq` 0 only |
//!
//! A `job_dispatch` that carries a `sealed_request` may be up to
//! [`MAX_SEALED_WIRE_FRAME_BYTES`]; every other frame is bounded by [`MAX_WIRE_FRAME_BYTES`].

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::attestation::AttestationBundle;
use crate::canary::{TokenLogprob, MAX_CHUNK_LOGPROBS};
use crate::eip712::Receipt;
use crate::seal::{
    sealed_size_ok, SealedChunk, SealedRequest, CHUNK_BLOCK_BYTES, KEY_BYTES,
    MAX_CHUNK_FRAMED_BYTES, MAX_REQUEST_FRAMED_BYTES, TAG_BYTES,
};
use crate::types::{Address, Bytes32, ModelId, PrivacyClass};

/// The largest frame either side accepts, in bytes, except a `job_dispatch` that carries a
/// `sealed_request`.
pub const MAX_WIRE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// The largest `job_dispatch` frame that carries a `sealed_request`, in bytes. A 4 MiB sealed
/// request is about 5.4 MiB as base64.
pub const MAX_SEALED_WIRE_FRAME_BYTES: usize = 6 * 1024 * 1024;

/// The largest `register` frame a coordinator accepts, in bytes.
pub const MAX_REGISTER_FRAME_BYTES: usize = 128 * 1024;

/// Maximum base64 expansion of both vendors' staples plus normal registration.
pub const MAX_STAPLED_REGISTER_BYTES: usize =
    MAX_REGISTER_FRAME_BYTES + crate::attestation::MAX_STAPLED_CRL_BYTES.div_ceil(3) * 4 + 256;

/// The longest job identifier, in bytes.
pub const MAX_JOB_ID_BYTES: usize = 128;

/// Why a provider did not complete a job.
///
/// A retryable reason means the job never started on this provider and another provider may
/// run it. A terminal reason means the job must not be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobFailedReason {
    /// The model is not loaded on this provider. Retryable.
    ModelNotLoaded,
    /// The engine ran out of memory before the job started. Retryable.
    OutOfMemory,
    /// The local inference engine is not reachable. Retryable.
    EngineUnavailable,
    /// The owner's availability window is closed. Retryable.
    BudgetWindowClosed,
    /// The provider is running as many jobs as its owner allows. Retryable.
    AtCapacity,
    /// The job could not be opened. Terminal.
    CouldNotOpen,
    /// The job was addressed to another provider. Terminal.
    ProviderMismatch,
    /// The job's plaintext names a model, which it must not. Terminal.
    PlaintextCarriesModel,
    /// The job is not well formed. Terminal.
    Malformed,
    /// The job asks for parameters the provider does not support. Terminal.
    ParametersUnsupported,
    /// The job was cancelled before any output. Terminal.
    Cancelled,
    /// The engine failed while running the job. Terminal.
    RunFailed,
}

impl JobFailedReason {
    /// Every reason, the five retryable reasons first.
    pub const ALL: [JobFailedReason; 12] = [
        JobFailedReason::ModelNotLoaded,
        JobFailedReason::OutOfMemory,
        JobFailedReason::EngineUnavailable,
        JobFailedReason::BudgetWindowClosed,
        JobFailedReason::AtCapacity,
        JobFailedReason::CouldNotOpen,
        JobFailedReason::ProviderMismatch,
        JobFailedReason::PlaintextCarriesModel,
        JobFailedReason::Malformed,
        JobFailedReason::ParametersUnsupported,
        JobFailedReason::Cancelled,
        JobFailedReason::RunFailed,
    ];

    /// Whether another provider may run the job after this failure.
    pub fn is_retryable(self) -> bool {
        match self {
            JobFailedReason::ModelNotLoaded
            | JobFailedReason::OutOfMemory
            | JobFailedReason::EngineUnavailable
            | JobFailedReason::BudgetWindowClosed
            | JobFailedReason::AtCapacity => true,
            JobFailedReason::CouldNotOpen
            | JobFailedReason::ProviderMismatch
            | JobFailedReason::PlaintextCarriesModel
            | JobFailedReason::Malformed
            | JobFailedReason::ParametersUnsupported
            | JobFailedReason::Cancelled
            | JobFailedReason::RunFailed => false,
        }
    }

    /// The `snake_case` name this reason has on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            JobFailedReason::ModelNotLoaded => "model_not_loaded",
            JobFailedReason::OutOfMemory => "out_of_memory",
            JobFailedReason::EngineUnavailable => "engine_unavailable",
            JobFailedReason::BudgetWindowClosed => "budget_window_closed",
            JobFailedReason::AtCapacity => "at_capacity",
            JobFailedReason::CouldNotOpen => "could_not_open",
            JobFailedReason::ProviderMismatch => "provider_mismatch",
            JobFailedReason::PlaintextCarriesModel => "plaintext_carries_model",
            JobFailedReason::Malformed => "malformed",
            JobFailedReason::ParametersUnsupported => "parameters_unsupported",
            JobFailedReason::Cancelled => "cancelled",
            JobFailedReason::RunFailed => "run_failed",
        }
    }
}

/// What a provider says its hardware can do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityProfile {
    /// The most jobs the owner lets the provider run at once.
    pub max_concurrency: u32,
    /// The accelerator memory, in MiB.
    pub vram_mb: u64,
    /// The estimated prompt-processing rate, in tokens per second.
    pub est_prefill_tps: f64,
    /// The estimated generation rate, in tokens per second.
    pub est_decode_tps: f64,
}

/// One model a provider serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    /// The model identifier.
    pub model_id: ModelId,
    /// The context window, in tokens.
    pub context_window: u32,
}

/// A provider's periodic report of its load and health.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    /// Jobs waiting to start.
    pub queue_depth: u32,
    /// Jobs running now.
    pub inflight_jobs: u32,
    /// Memory pressure, 0 to 100.
    pub memory_pressure_pct: u8,
    /// Whether the hardware is slowing itself down to shed heat.
    pub thermal_throttled: bool,
    /// The generation rate measured over recent jobs, in tokens per second.
    pub observed_decode_tps: Option<f64>,
}

use crate::seal::{PaddingProfile, SealedRequestV3, SealedSuite};

/// A sealed request on the wire: the HPKE encapsulated key and the sealed frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRequestWire {
    /// The HPKE encapsulated key.
    #[serde(with = "crate::types::serde_hex::vec")]
    pub encapped_key: Vec<u8>,
    /// Present together on v3 dispatches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<SealedSuite>,
    /// Negotiated framing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_profile: Option<PaddingProfile>,
    /// The sealed frame and its tag, as standard base64. At most
    /// `MAX_REQUEST_FRAMED_BYTES + TAG_BYTES` bytes once decoded.
    pub ciphertext_b64: String,
}

impl SealedRequestWire {
    /// The wire form of a sealed request.
    pub fn from_sealed(sealed: &SealedRequest) -> Self {
        Self {
            encapped_key: sealed.enc.to_vec(),
            suite: None,
            padding_profile: None,
            ciphertext_b64: STANDARD.encode(&sealed.ciphertext),
        }
    }

    /// The sealed request this wire form holds, after the size and shape checks.
    pub fn to_sealed(&self) -> Result<SealedRequest, WireError> {
        if self.suite.is_some() || self.padding_profile.is_some() {
            return Err(WireError::Invalid("expected a v2 request"));
        }
        let sealed = self.decode_request()?;
        Ok(SealedRequest {
            enc: sealed
                .enc
                .try_into()
                .map_err(|_| WireError::Invalid("invalid X25519 key"))?,
            ciphertext: sealed.ciphertext,
        })
    }
    /// Check the KEM width and padding before dispatch or key exchange.
    pub fn decode_request(&self) -> Result<SealedRequestV3, WireError> {
        let (size, profile) = match (self.suite, self.padding_profile) {
            (None, None) => (32, PaddingProfile::Standard),
            (Some(SealedSuite::X25519Hpke), Some(p)) => (32, p),
            (Some(SealedSuite::XWingHybrid), Some(p)) => (1120, p),
            _ => {
                return Err(WireError::Invalid(
                    "suite and padding_profile must be specified together",
                ))
            }
        };
        if self.encapped_key.len() != size {
            return Err(WireError::Invalid("invalid encapsulation width"));
        }
        let ciphertext = decode_sealed(
            &self.ciphertext_b64,
            profile.request_block(),
            MAX_REQUEST_FRAMED_BYTES,
            SealedKind::Request,
        )?;
        Ok(SealedRequestV3 {
            enc: self.encapped_key.clone(),
            ciphertext,
        })
    }
}

/// A sealed response chunk on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedChunkWire {
    /// The response stream salt. Required on chunk 0 and refused on every later chunk.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_hex32"
    )]
    pub salt: Option<[u8; KEY_BYTES]>,
    /// The sealed frame and its tag, as standard base64. At most
    /// `MAX_CHUNK_FRAMED_BYTES + TAG_BYTES` bytes once decoded.
    pub ciphertext_b64: String,
}

impl SealedChunkWire {
    /// The wire form of a sealed chunk. Pass the stream salt for chunk 0 only.
    pub fn from_sealed(chunk: &SealedChunk, salt: Option<[u8; KEY_BYTES]>) -> Self {
        Self {
            salt,
            ciphertext_b64: STANDARD.encode(&chunk.ciphertext),
        }
    }

    /// The sealed chunk this wire form holds at `seq`, after the size and shape checks.
    pub fn to_sealed(&self, seq: u64, last: bool) -> Result<SealedChunk, WireError> {
        let ciphertext = decode_sealed(
            &self.ciphertext_b64,
            CHUNK_BLOCK_BYTES,
            MAX_CHUNK_FRAMED_BYTES,
            SealedKind::Chunk,
        )?;
        Ok(SealedChunk {
            seq,
            last,
            ciphertext,
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum SealedKind {
    Request,
    Chunk,
}

impl SealedKind {
    fn too_long(self) -> &'static str {
        match self {
            SealedKind::Request => "sealed_request ciphertext is too long",
            SealedKind::Chunk => "sealed_chunk ciphertext is too long",
        }
    }

    fn not_base64(self) -> &'static str {
        match self {
            SealedKind::Request => "sealed_request ciphertext is not base64",
            SealedKind::Chunk => "sealed_chunk ciphertext is not base64",
        }
    }

    fn wrong_size(self) -> &'static str {
        match self {
            SealedKind::Request => "sealed_request ciphertext is not the size of a sealed frame",
            SealedKind::Chunk => "sealed_chunk ciphertext is not the size of a sealed frame",
        }
    }
}

/// Decodes base64 ciphertext and checks it is a whole number of blocks plus a tag, within
/// the limit. The text length is checked before decoding.
fn decode_sealed(
    text: &str,
    block: usize,
    max_framed: usize,
    kind: SealedKind,
) -> Result<Vec<u8>, WireError> {
    let max_decoded = max_framed + TAG_BYTES;
    if text.len() > max_decoded.div_ceil(3) * 4 {
        return Err(WireError::Invalid(kind.too_long()));
    }
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| WireError::Invalid(kind.not_base64()))?;
    if !sealed_size_ok(bytes.len(), block, max_framed) {
        return Err(WireError::Invalid(kind.wrong_size()));
    }
    Ok(bytes)
}

mod optional_xwing {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&crate::format_hex_slice(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| crate::parse_hex_vec(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod optional_hex32 {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&crate::types::format_hex(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                crate::types::parse_hex_fixed::<32>(&text).map_err(serde::de::Error::custom)
            })
            .transpose()
    }
}

/// One frame on the provider WebSocket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireMessage {
    /// The coordinator opens a session and issues a one-time nonce.
    ServerHello {
        /// The session identifier.
        #[serde(with = "crate::types::serde_hex::fixed")]
        session_id: Bytes32,
        /// The one-time nonce the provider must sign.
        #[serde(with = "crate::types::serde_hex::fixed")]
        nonce: Bytes32,
        /// The coordinator account.
        #[serde(with = "crate::types::serde_hex::fixed")]
        coordinator: Address,
        /// The chain of the signing domain.
        chain_id: u64,
        /// The verifying contract of the signing domain.
        #[serde(with = "crate::types::serde_hex::fixed")]
        verifying_contract: Address,
        /// When the nonce was issued, in seconds since the Unix epoch.
        issued_at: u64,
    },
    /// The provider claims the session with a signed `SessionAuth`.
    Register {
        /// The session identifier from `server_hello`.
        #[serde(with = "crate::types::serde_hex::fixed")]
        session_id: Bytes32,
        /// The nonce from `server_hello`.
        #[serde(with = "crate::types::serde_hex::fixed")]
        nonce: Bytes32,
        /// The provider account.
        #[serde(with = "crate::types::serde_hex::fixed")]
        provider: Address,
        /// The highest class the provider claims to serve.
        class_claim: PrivacyClass,
        /// The provider's hardware.
        profile: CapabilityProfile,
        /// The models the provider serves.
        models: Vec<ModelSpec>,
        /// The provider's signature over the `SessionAuth`.
        #[serde(with = "crate::types::serde_hex::vec")]
        signature: Vec<u8>,
        /// The provider's X25519 HPKE job public key. Required for a P1 claim.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_hex32"
        )]
        hpke_pubkey: Option<Bytes32>,
        /// The X-Wing key bound by v3 hardware evidence.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_xwing"
        )]
        xwing_pubkey: Option<Vec<u8>>,
        /// The provider's hardware attestation. Required for a P1 claim, refused for P0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation: Option<Box<AttestationBundle>>,
    },
    /// The coordinator accepts the session with a signed `SessionAck`.
    RegisterAck {
        /// The session identifier.
        #[serde(with = "crate::types::serde_hex::fixed")]
        session_id: Bytes32,
        /// The nonce the provider signed.
        #[serde(with = "crate::types::serde_hex::fixed")]
        nonce: Bytes32,
        /// The highest class the session may serve.
        accepted_class: PrivacyClass,
        /// How often the provider must send a heartbeat, in seconds.
        heartbeat_interval_secs: u64,
        /// The coordinator's signature over the `SessionAck`.
        #[serde(with = "crate::types::serde_hex::vec")]
        signature: Vec<u8>,
    },
    /// The provider reports its load and health.
    Heartbeat(Heartbeat),
    /// The coordinator sends a job.
    JobDispatch {
        /// The job identifier, unique on this session.
        job_id: String,
        /// The settlement epoch the receipt must name.
        epoch: u64,
        /// The opaque consumer account identifier the receipt must name.
        consumer_id: String,
        /// The job hash the receipt must name.
        #[serde(with = "crate::types::serde_hex::fixed")]
        job_hash: Bytes32,
        /// The model to run.
        model: ModelId,
        /// The privacy class of the job.
        privacy_class: PrivacyClass,
        /// The chat request, as JSON text. Empty for a P1 job.
        prompt_json: String,
        /// The most tokens to generate.
        max_tokens: Option<u32>,
        /// Whether the consumer receives the output as a stream.
        stream: bool,
        /// The sealed chat request. Required for a P1 job, refused for P0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sealed_request: Option<SealedRequestWire>,
    },
    /// The provider sends one piece of output.
    JobChunk {
        /// The job identifier.
        job_id: String,
        /// The chunk's position, from 0.
        seq: u64,
        /// The generated text in this chunk.
        delta_content: String,
        /// Why generation stopped, on the chunk where it stopped.
        finish_reason: Option<String>,
        /// Whether this is the job's last chunk.
        last: bool,
        /// Optional per-token log-probabilities for this chunk when requested.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        logprobs: Option<Vec<TokenLogprob>>,
        /// The sealed output of a P1 job. When set, `delta_content` is empty, and `logprobs`
        /// and `finish_reason` are absent: the finish reason travels inside the sealed chunk.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sealed_chunk: Option<SealedChunkWire>,
    },
    /// The provider completed the job and signed its receipt.
    JobDone {
        /// The job identifier.
        job_id: String,
        /// The receipt.
        receipt: Receipt,
        /// The provider's signature over the receipt.
        #[serde(with = "crate::types::serde_hex::vec")]
        provider_signature: Vec<u8>,
    },
    /// The provider did not complete the job.
    JobFailed {
        /// The job identifier.
        job_id: String,
        /// Why.
        reason: JobFailedReason,
    },
    /// The coordinator asks the provider to stop a job.
    JobCancel {
        /// The job identifier.
        job_id: String,
    },
}

impl WireMessage {
    /// The `type` name of this message on the wire.
    pub fn kind(&self) -> &'static str {
        match self {
            WireMessage::ServerHello { .. } => "server_hello",
            WireMessage::Register { .. } => "register",
            WireMessage::RegisterAck { .. } => "register_ack",
            WireMessage::Heartbeat(_) => "heartbeat",
            WireMessage::JobDispatch { .. } => "job_dispatch",
            WireMessage::JobChunk { .. } => "job_chunk",
            WireMessage::JobDone { .. } => "job_done",
            WireMessage::JobFailed { .. } => "job_failed",
            WireMessage::JobCancel { .. } => "job_cancel",
        }
    }

    /// Checks the value rules JSON types cannot state.
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            WireMessage::Register {
                profile,
                class_claim,
                hpke_pubkey,
                xwing_pubkey,
                attestation,
                ..
            } => {
                if xwing_pubkey
                    .as_ref()
                    .is_some_and(|k| k.len() != 1216 || *class_claim != PrivacyClass::P1)
                {
                    return Err(WireError::Invalid("invalid X-Wing registration"));
                }
                check_rate(profile.est_prefill_tps)?;
                check_rate(profile.est_decode_tps)?;
                match class_claim {
                    PrivacyClass::P1 if hpke_pubkey.is_none() || attestation.is_none() => {
                        return Err(WireError::Invalid(
                            "a p1 register must carry hpke_pubkey and attestation",
                        ));
                    }
                    PrivacyClass::P0 if attestation.is_some() => {
                        return Err(WireError::Invalid(
                            "a p0 register must not carry an attestation",
                        ));
                    }
                    _ => {}
                }
                if let Some(bundle) = attestation {
                    bundle.check_bounds().map_err(|_| {
                        WireError::Invalid("the register attestation is out of bounds")
                    })?;
                }
                Ok(())
            }
            WireMessage::Heartbeat(beat) => {
                if beat.memory_pressure_pct > 100 {
                    return Err(WireError::Invalid("memory_pressure_pct is above 100"));
                }
                match beat.observed_decode_tps {
                    Some(rate) => check_rate(rate),
                    None => Ok(()),
                }
            }
            WireMessage::JobDispatch {
                job_id,
                consumer_id,
                privacy_class,
                prompt_json,
                sealed_request,
                ..
            } => {
                check_job_id(job_id)?;
                if consumer_id.is_empty() || consumer_id.len() > MAX_JOB_ID_BYTES {
                    return Err(WireError::Invalid("consumer_id must be 1 to 128 bytes"));
                }
                match (privacy_class, sealed_request) {
                    (PrivacyClass::P1, None) => Err(WireError::Invalid(
                        "a p1 job_dispatch must carry a sealed_request",
                    )),
                    (PrivacyClass::P1, Some(_)) if !prompt_json.is_empty() => Err(
                        WireError::Invalid("a p1 job_dispatch must not carry prompt_json"),
                    ),
                    (PrivacyClass::P1, Some(sealed)) => sealed.decode_request().map(|_| ()),
                    (PrivacyClass::P0, Some(_)) => Err(WireError::Invalid(
                        "a p0 job_dispatch must not carry a sealed_request",
                    )),
                    (PrivacyClass::P0, None) if prompt_json.is_empty() => Err(WireError::Invalid(
                        "a p0 job_dispatch must carry prompt_json",
                    )),
                    (PrivacyClass::P0, None) => Ok(()),
                }
            }
            WireMessage::JobChunk {
                job_id,
                seq,
                delta_content,
                finish_reason,
                logprobs,
                sealed_chunk,
                ..
            } => {
                check_job_id(job_id)?;
                if let Some(sealed) = sealed_chunk {
                    if !delta_content.is_empty() || logprobs.is_some() {
                        return Err(WireError::Invalid(
                            "a sealed job_chunk must not carry delta_content or logprobs",
                        ));
                    }
                    if finish_reason.is_some() {
                        return Err(WireError::Invalid(
                            "a sealed job_chunk must not carry a cleartext finish_reason",
                        ));
                    }
                    if (*seq == 0) != sealed.salt.is_some() {
                        return Err(WireError::Invalid(
                            "a sealed job_chunk carries a salt on seq 0 and only there",
                        ));
                    }
                    sealed.to_sealed(*seq, false)?;
                }
                if let Some(entries) = logprobs {
                    if entries.len() > MAX_CHUNK_LOGPROBS {
                        return Err(WireError::Invalid("job_chunk has too many logprob entries"));
                    }
                    for entry in entries {
                        entry
                            .validate()
                            .map_err(|_| WireError::Invalid("job_chunk has an invalid logprob"))?;
                    }
                }
                Ok(())
            }
            WireMessage::JobDone { job_id, .. }
            | WireMessage::JobFailed { job_id, .. }
            | WireMessage::JobCancel { job_id } => check_job_id(job_id),
            WireMessage::ServerHello { .. } | WireMessage::RegisterAck { .. } => Ok(()),
        }
    }
}

fn check_rate(rate: f64) -> Result<(), WireError> {
    if rate.is_finite() && rate >= 0.0 {
        Ok(())
    } else {
        Err(WireError::Invalid(
            "a token rate must be a finite number that is not negative",
        ))
    }
}

fn check_job_id(job_id: &str) -> Result<(), WireError> {
    if job_id.is_empty() {
        return Err(WireError::Invalid("job_id must not be empty"));
    }
    if job_id.len() > MAX_JOB_ID_BYTES {
        return Err(WireError::Invalid("job_id must be at most 128 bytes"));
    }
    Ok(())
}

/// A frame that cannot be decoded or encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// The frame is larger than its limit: [`MAX_SEALED_WIRE_FRAME_BYTES`] for a
    /// `job_dispatch` with a `sealed_request`, [`MAX_WIRE_FRAME_BYTES`] for any other frame.
    #[error("the frame is {len} bytes, above the {max}-byte limit")]
    FrameTooLarge {
        /// The frame length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A `register` frame is larger than [`MAX_REGISTER_FRAME_BYTES`].
    #[error("the register frame is {len} bytes, above the {max}-byte limit")]
    RegisterTooLarge {
        /// The frame length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The frame is not a well-formed message.
    #[error("the frame is not a well-formed message: {0}")]
    Malformed(String),
    /// The message breaks a value rule.
    #[error("the message is not valid: {0}")]
    Invalid(&'static str),
}

/// Decodes one frame.
///
/// The largest bound, [`MAX_SEALED_WIRE_FRAME_BYTES`], is checked before any parsing. The bound
/// of the decoded message's kind is then checked, and the value rules last.
pub fn decode_frame(bytes: &[u8]) -> Result<WireMessage, WireError> {
    decode_frame_with_limit(bytes, MAX_SEALED_WIRE_FRAME_BYTES)
}

/// Decode the initial registration with a separate bounded allowance for CRLs.
///
/// Check the transport ceiling before parsing and the actual staple sizes after parsing.
pub fn decode_register_frame(bytes: &[u8]) -> Result<WireMessage, WireError> {
    let limit = if bytes.len() > MAX_REGISTER_FRAME_BYTES
        && bytes.len() <= MAX_STAPLED_REGISTER_BYTES
        && (bytes.windows(10).any(|w| w == b"\"amd_crls\"")
            || bytes.windows(13).any(|w| w == b"\"nvidia_crls\""))
    {
        MAX_STAPLED_REGISTER_BYTES
    } else {
        MAX_REGISTER_FRAME_BYTES
    };
    if bytes.len() > limit {
        return Err(WireError::RegisterTooLarge {
            len: bytes.len(),
            max: MAX_REGISTER_FRAME_BYTES,
        });
    }
    decode_frame_with_limit(bytes, limit)
}

/// Decodes one frame, refusing a frame above `max_bytes` before any parsing.
///
/// The bound of the decoded message's kind is then checked, and the value rules last.
pub fn decode_frame_with_limit(bytes: &[u8], max_bytes: usize) -> Result<WireMessage, WireError> {
    if bytes.len() > max_bytes {
        return Err(WireError::FrameTooLarge {
            len: bytes.len(),
            max: max_bytes,
        });
    }
    let msg: WireMessage =
        serde_json::from_slice(bytes).map_err(|e| WireError::Malformed(e.to_string()))?;
    check_frame_bound(&msg, bytes.len())?;
    msg.validate()?;
    Ok(msg)
}

/// Encodes one frame, refusing any frame the other side would refuse to decode.
pub fn encode_frame(msg: &WireMessage) -> Result<Vec<u8>, WireError> {
    msg.validate()?;
    let bytes = serde_json::to_vec(msg).map_err(|e| WireError::Malformed(e.to_string()))?;
    check_frame_bound(msg, bytes.len())?;
    Ok(bytes)
}

fn check_frame_bound(msg: &WireMessage, len: usize) -> Result<(), WireError> {
    // Only actual DER staples earn extra space. Preserve the v2 metadata budget.
    if let WireMessage::Register {
        attestation: Some(bundle),
        ..
    } = msg
    {
        let extra: usize = bundle
            .amd_crls
            .iter()
            .chain(&bundle.nvidia_crls)
            .map(|v| v.len().div_ceil(3) * 4 + 3)
            .sum();
        if extra > 0
            && len <= MAX_STAPLED_REGISTER_BYTES
            && len <= MAX_REGISTER_FRAME_BYTES + extra + 64
        {
            return Ok(());
        }
    }
    let max = match msg {
        WireMessage::JobDispatch {
            sealed_request: Some(_),
            ..
        } => MAX_SEALED_WIRE_FRAME_BYTES,
        _ => MAX_WIRE_FRAME_BYTES,
    };
    if len > max {
        return Err(WireError::FrameTooLarge { len, max });
    }
    if matches!(msg, WireMessage::Register { .. }) && len > MAX_REGISTER_FRAME_BYTES {
        return Err(WireError::RegisterTooLarge {
            len,
            max: MAX_REGISTER_FRAME_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eip712::tests::sample_receipt;
    use serde_json::json;

    fn profile() -> CapabilityProfile {
        CapabilityProfile {
            max_concurrency: 2,
            vram_mb: 24_576,
            est_prefill_tps: 900.0,
            est_decode_tps: 45.5,
        }
    }

    fn register(models: usize) -> WireMessage {
        WireMessage::Register {
            session_id: [1; 32],
            nonce: [2; 32],
            provider: [3; 20],
            class_claim: PrivacyClass::P0,
            profile: profile(),
            models: (0..models)
                .map(|i| ModelSpec {
                    model_id: ModelId::new(format!("model-{i:0>100}")).unwrap(),
                    context_window: 8192,
                })
                .collect(),
            signature: vec![0xab; 65],
            hpke_pubkey: None,
            xwing_pubkey: None,
            attestation: None,
        }
    }

    fn every_message() -> Vec<WireMessage> {
        vec![
            WireMessage::ServerHello {
                session_id: [1; 32],
                nonce: [2; 32],
                coordinator: [4; 20],
                chain_id: 137,
                verifying_contract: [5; 20],
                issued_at: 1_700_000_000,
            },
            register(2),
            WireMessage::RegisterAck {
                session_id: [1; 32],
                nonce: [2; 32],
                accepted_class: PrivacyClass::P0,
                heartbeat_interval_secs: 10,
                signature: vec![0xcd; 65],
            },
            WireMessage::Heartbeat(Heartbeat {
                queue_depth: 1,
                inflight_jobs: 1,
                memory_pressure_pct: 40,
                thermal_throttled: false,
                observed_decode_tps: Some(41.25),
            }),
            WireMessage::JobDispatch {
                job_id: "job-1".into(),
                epoch: 7,
                consumer_id: "acct-1".into(),
                job_hash: [9; 32],
                model: ModelId::new("m").unwrap(),
                privacy_class: PrivacyClass::P0,
                prompt_json: r#"{"messages":[{"role":"user","content":"hi"}]}"#.into(),
                max_tokens: Some(64),
                stream: true,
                sealed_request: None,
            },
            WireMessage::JobChunk {
                job_id: "job-1".into(),
                seq: 0,
                delta_content: "Hel".into(),
                finish_reason: None,
                last: false,
                logprobs: None,
                sealed_chunk: None,
            },
            WireMessage::JobDone {
                job_id: "job-1".into(),
                receipt: sample_receipt(),
                provider_signature: vec![0xef; 65],
            },
            WireMessage::JobFailed {
                job_id: "job-1".into(),
                reason: JobFailedReason::AtCapacity,
            },
            WireMessage::JobCancel {
                job_id: "job-1".into(),
            },
        ]
    }

    #[test]
    fn every_message_round_trips_and_names_its_type() {
        for msg in every_message() {
            let bytes = encode_frame(&msg).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["type"], msg.kind());
            assert_eq!(decode_frame(&bytes).unwrap(), msg);
        }
    }

    #[test]
    fn fixed_bytes_and_signatures_are_lowercase_hex() {
        let bytes = encode_frame(&register(1)).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["session_id"], format!("0x{}", "01".repeat(32)));
        assert_eq!(value["provider"], format!("0x{}", "03".repeat(20)));
        assert_eq!(value["signature"], format!("0x{}", "ab".repeat(65)));
        assert_eq!(value["class_claim"], "p0");
    }

    #[test]
    fn the_heartbeat_variant_carries_its_fields_inline() {
        let frame = json!({
            "type": "heartbeat",
            "queue_depth": 0,
            "inflight_jobs": 0,
            "memory_pressure_pct": 0,
            "thermal_throttled": false,
            "observed_decode_tps": null
        });
        let msg = decode_frame(frame.to_string().as_bytes()).unwrap();
        assert_eq!(msg, WireMessage::Heartbeat(Heartbeat::default()));
    }

    #[test]
    fn unknown_fields_and_types_are_refused() {
        let mut hello = serde_json::to_value(&every_message()[0]).unwrap();
        hello["extra"] = json!(1);
        assert!(matches!(
            decode_frame(hello.to_string().as_bytes()),
            Err(WireError::Malformed(_))
        ));

        let mut reg = serde_json::to_value(register(1)).unwrap();
        reg["profile"]["gpu"] = json!("x");
        assert!(matches!(
            decode_frame(reg.to_string().as_bytes()),
            Err(WireError::Malformed(_))
        ));

        let mut beat = serde_json::to_value(&every_message()[3]).unwrap();
        beat["battery"] = json!(5);
        assert!(matches!(
            decode_frame(beat.to_string().as_bytes()),
            Err(WireError::Malformed(_))
        ));

        let mut done = serde_json::to_value(&every_message()[6]).unwrap();
        done["receipt"]["bonus"] = json!(0);
        assert!(matches!(
            decode_frame(done.to_string().as_bytes()),
            Err(WireError::Malformed(_))
        ));

        let unknown = json!({"type": "job_teleport", "job_id": "x"});
        assert!(matches!(
            decode_frame(unknown.to_string().as_bytes()),
            Err(WireError::Malformed(_))
        ));
        assert!(matches!(
            decode_frame(b"not json"),
            Err(WireError::Malformed(_))
        ));
        assert!(matches!(decode_frame(b"{}"), Err(WireError::Malformed(_))));
    }

    #[test]
    fn bad_hex_is_refused() {
        let mut hello = serde_json::to_value(&every_message()[0]).unwrap();
        hello["nonce"] = json!(format!("0x{}", "02".repeat(31)));
        assert!(decode_frame(hello.to_string().as_bytes()).is_err());
        hello["nonce"] = json!("02".repeat(32));
        assert!(decode_frame(hello.to_string().as_bytes()).is_err());
    }

    #[test]
    fn the_frame_bound_is_checked_before_parsing() {
        let at_limit = vec![b' '; MAX_SEALED_WIRE_FRAME_BYTES];
        assert!(matches!(
            decode_frame(&at_limit),
            Err(WireError::Malformed(_))
        ));
        let over = vec![b' '; MAX_SEALED_WIRE_FRAME_BYTES + 1];
        assert_eq!(
            decode_frame(&over),
            Err(WireError::FrameTooLarge {
                len: MAX_SEALED_WIRE_FRAME_BYTES + 1,
                max: MAX_SEALED_WIRE_FRAME_BYTES
            })
        );
    }

    #[test]
    fn a_plain_frame_over_four_mib_is_refused_after_parsing() {
        let chunk = WireMessage::JobChunk {
            job_id: "j".into(),
            seq: 0,
            delta_content: "x".repeat(MAX_WIRE_FRAME_BYTES),
            finish_reason: None,
            last: true,
            logprobs: None,
            sealed_chunk: None,
        };
        let raw = serde_json::to_vec(&chunk).unwrap();
        assert!(raw.len() < MAX_SEALED_WIRE_FRAME_BYTES);
        assert_eq!(
            decode_frame(&raw),
            Err(WireError::FrameTooLarge {
                len: raw.len(),
                max: MAX_WIRE_FRAME_BYTES
            })
        );
    }

    #[test]
    fn a_large_chunk_passes_but_a_frame_over_four_mib_does_not() {
        let chunk = |len: usize| WireMessage::JobChunk {
            job_id: "j".into(),
            seq: 0,
            delta_content: "x".repeat(len),
            finish_reason: None,
            last: true,
            logprobs: None,
            sealed_chunk: None,
        };
        let big = encode_frame(&chunk(1024 * 1024)).unwrap();
        assert!(big.len() > MAX_REGISTER_FRAME_BYTES);
        assert!(decode_frame(&big).is_ok());
        assert!(matches!(
            encode_frame(&chunk(MAX_WIRE_FRAME_BYTES)),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn a_register_frame_has_the_tighter_bound() {
        let fits = encode_frame(&register(500)).unwrap();
        assert!(fits.len() <= MAX_REGISTER_FRAME_BYTES);
        assert!(decode_frame(&fits).is_ok());

        let too_many = register(2_000);
        assert!(matches!(
            encode_frame(&too_many),
            Err(WireError::RegisterTooLarge { .. })
        ));
        let raw = serde_json::to_vec(&too_many).unwrap();
        assert!(raw.len() > MAX_REGISTER_FRAME_BYTES && raw.len() < MAX_WIRE_FRAME_BYTES);
        assert_eq!(
            decode_frame(&raw),
            Err(WireError::RegisterTooLarge {
                len: raw.len(),
                max: MAX_REGISTER_FRAME_BYTES
            })
        );
    }

    #[test]
    fn the_register_bound_is_checked_before_parsing() {
        let fits = encode_frame(&register(1)).unwrap();
        assert!(decode_register_frame(&fits).is_ok());

        // Not JSON: a frame at the limit is parsed and fails as malformed, one byte over is
        // refused by size before any parsing.
        let at_limit = vec![b' '; MAX_REGISTER_FRAME_BYTES];
        assert!(matches!(
            decode_register_frame(&at_limit),
            Err(WireError::Malformed(_))
        ));
        let over = vec![b' '; MAX_REGISTER_FRAME_BYTES + 1];
        assert_eq!(
            decode_register_frame(&over),
            Err(WireError::RegisterTooLarge {
                len: MAX_REGISTER_FRAME_BYTES + 1,
                max: MAX_REGISTER_FRAME_BYTES
            })
        );

        // A valid non-register frame above the register bound is refused by size too.
        let chunk = WireMessage::JobChunk {
            job_id: "j".into(),
            seq: 0,
            delta_content: "x".repeat(MAX_REGISTER_FRAME_BYTES),
            finish_reason: None,
            last: true,
            logprobs: None,
            sealed_chunk: None,
        };
        let raw = encode_frame(&chunk).unwrap();
        assert!(decode_frame(&raw).is_ok());
        assert!(matches!(
            decode_register_frame(&raw),
            Err(WireError::RegisterTooLarge { .. })
        ));
    }

    #[test]
    fn a_caller_limit_is_checked_before_parsing() {
        assert_eq!(
            decode_frame_with_limit(b"not json", 7),
            Err(WireError::FrameTooLarge { len: 8, max: 7 })
        );
        assert!(matches!(
            decode_frame_with_limit(b"not json", 8),
            Err(WireError::Malformed(_))
        ));
        // A raised limit does not lift the per-kind bound.
        let too_many = serde_json::to_vec(&register(2_000)).unwrap();
        assert!(matches!(
            decode_frame_with_limit(&too_many, MAX_SEALED_WIRE_FRAME_BYTES),
            Err(WireError::RegisterTooLarge { .. })
        ));
    }

    #[test]
    fn value_rules_are_checked() {
        let mut reg = serde_json::to_value(register(1)).unwrap();
        reg["profile"]["est_decode_tps"] = json!(-1.0);
        assert!(matches!(
            decode_frame(reg.to_string().as_bytes()),
            Err(WireError::Invalid(_))
        ));

        let hot = WireMessage::Heartbeat(Heartbeat {
            memory_pressure_pct: 101,
            ..Heartbeat::default()
        });
        assert!(matches!(encode_frame(&hot), Err(WireError::Invalid(_))));
        let nan = WireMessage::Heartbeat(Heartbeat {
            observed_decode_tps: Some(f64::NAN),
            ..Heartbeat::default()
        });
        assert!(matches!(encode_frame(&nan), Err(WireError::Invalid(_))));
        let mut inf = register(1);
        if let WireMessage::Register { profile, .. } = &mut inf {
            profile.est_prefill_tps = f64::INFINITY;
        }
        assert!(matches!(encode_frame(&inf), Err(WireError::Invalid(_))));

        let empty_id = WireMessage::JobCancel {
            job_id: String::new(),
        };
        assert!(matches!(
            encode_frame(&empty_id),
            Err(WireError::Invalid(_))
        ));
        let long_id = WireMessage::JobCancel {
            job_id: "j".repeat(129),
        };
        assert!(matches!(encode_frame(&long_id), Err(WireError::Invalid(_))));
        let max_id = WireMessage::JobCancel {
            job_id: "j".repeat(128),
        };
        assert!(encode_frame(&max_id).is_ok());
        let raw = json!({"type": "job_cancel", "job_id": ""}).to_string();
        assert!(matches!(
            decode_frame(raw.as_bytes()),
            Err(WireError::Invalid(_))
        ));
    }

    #[test]
    fn exactly_five_reasons_are_retryable() {
        use JobFailedReason::*;
        let retryable = [
            ModelNotLoaded,
            OutOfMemory,
            EngineUnavailable,
            BudgetWindowClosed,
            AtCapacity,
        ];
        let terminal = [
            CouldNotOpen,
            ProviderMismatch,
            PlaintextCarriesModel,
            Malformed,
            ParametersUnsupported,
            Cancelled,
            RunFailed,
        ];
        for reason in retryable {
            assert!(reason.is_retryable(), "{reason:?} is retryable");
        }
        for reason in terminal {
            assert!(!reason.is_retryable(), "{reason:?} is terminal");
        }
        assert_eq!(retryable.len() + terminal.len(), 12);
        assert_eq!(JobFailedReason::ALL.len(), 12);
        let mut all: Vec<_> = retryable.iter().chain(terminal.iter()).copied().collect();
        all.sort_by_key(|r| r.as_str());
        let mut listed = JobFailedReason::ALL.to_vec();
        listed.sort_by_key(|r| r.as_str());
        assert_eq!(all, listed);
        assert_eq!(
            JobFailedReason::ALL
                .iter()
                .filter(|r| r.is_retryable())
                .count(),
            5
        );
    }

    mod sealed {
        use super::*;
        use crate::attestation::test_pki::TestAttestation;
        use crate::attestation::P1Binding;
        use crate::seal::{
            open_request, seal_request, sealed_chunk_aad, sealed_request_aad, Ephemeral, JobSecret,
            MAX_REQUEST_PLAINTEXT_BYTES,
        };

        fn p1_register() -> WireMessage {
            let attested = TestAttestation::new(
                P1Binding {
                    xwing_pubkey_hash: None,
                    provider: [3; 20],
                    hpke_pubkey: [6; 32],
                    session_id: [1; 32],
                    session_nonce: [2; 32],
                },
                1_800_000_000,
            );
            let mut msg = register(2);
            if let WireMessage::Register {
                class_claim,
                hpke_pubkey,
                attestation,
                ..
            } = &mut msg
            {
                *class_claim = PrivacyClass::P1;
                *hpke_pubkey = Some([6; 32]);
                *attestation = Some(Box::new(attested.bundle));
            }
            msg
        }

        #[test]
        fn a_large_signed_staple_fits_only_the_registration_budget() {
            use crate::attestation::test_pki::TestExtension;
            let now = 1_800_000_000;
            let mut t = TestAttestation::new(
                P1Binding {
                    xwing_pubkey_hash: None,
                    provider: [3; 20],
                    hpke_pubkey: [6; 32],
                    session_id: [1; 32],
                    session_nonce: [2; 32],
                },
                now,
            );
            let extension = TestExtension {
                oid: "1.2.3.4".parse().unwrap(),
                critical: false,
                value: vec![0; 160 * 1024],
            };
            t.bundle.amd_crls.push(t.sev_chain.crl_with_extensions(
                0,
                now,
                Some(now + 60),
                None,
                Some(&extension),
                None,
            ));
            t.policy.amd_crl_coverage = crate::CrlCoverage::IntermediatesOnly;
            let mut msg = p1_register();
            if let WireMessage::Register { attestation, .. } = &mut msg {
                *attestation = Some(Box::new(t.bundle))
            }
            let data = encode_frame(&msg).unwrap();
            assert!(data.len() > MAX_REGISTER_FRAME_BYTES);
            let WireMessage::Register {
                attestation: Some(bundle),
                ..
            } = decode_register_frame(&data).unwrap()
            else {
                panic!()
            };
            crate::verify_p1_attestation(&bundle, &t.policy, &t.binding, now).unwrap();
        }

        fn sealed_request(plaintext: &[u8]) -> SealedRequestWire {
            let secret = JobSecret::from_keying_material(&[7; 32]);
            let aad = sealed_request_aad(&[3; 20], &[1; 32], "job-1", &ModelId::new("m").unwrap());
            let (sealed, _) = seal_request(
                Ephemeral::from_keying_material(&[9; 32]),
                &secret.public_key(),
                &aad,
                plaintext,
            )
            .unwrap();
            SealedRequestWire::from_sealed(&sealed)
        }

        fn p1_dispatch(sealed: Option<SealedRequestWire>, prompt_json: &str) -> WireMessage {
            WireMessage::JobDispatch {
                job_id: "job-1".into(),
                epoch: 7,
                consumer_id: "acct-1".into(),
                job_hash: [9; 32],
                model: ModelId::new("m").unwrap(),
                privacy_class: PrivacyClass::P1,
                prompt_json: prompt_json.into(),
                max_tokens: Some(64),
                stream: true,
                sealed_request: sealed,
            }
        }

        fn sealed_chunk(seq: u64, salt: Option<[u8; 32]>) -> WireMessage {
            WireMessage::JobChunk {
                job_id: "job-1".into(),
                seq,
                delta_content: String::new(),
                finish_reason: None,
                last: false,
                logprobs: None,
                sealed_chunk: Some(SealedChunkWire {
                    salt,
                    ciphertext_b64: STANDARD.encode([0u8; CHUNK_BLOCK_BYTES + TAG_BYTES]),
                }),
            }
        }

        #[test]
        fn a_p1_register_round_trips_and_fits_the_register_bound() {
            let msg = p1_register();
            let bytes = encode_frame(&msg).unwrap();
            assert!(
                bytes.len() < MAX_REGISTER_FRAME_BYTES / 4,
                "{}",
                bytes.len()
            );
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["hpke_pubkey"], format!("0x{}", "06".repeat(32)));
            assert!(value["attestation"]["sev_snp_report"].is_string());
            assert_eq!(decode_frame(&bytes).unwrap(), msg);
        }

        #[test]
        fn a_p0_register_without_the_new_fields_still_decodes() {
            let bytes = encode_frame(&register(1)).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(value.get("hpke_pubkey").is_none());
            assert!(value.get("attestation").is_none());
            assert!(decode_frame(&bytes).is_ok());
        }

        #[test]
        fn register_modes_are_separated() {
            let mut no_key = p1_register();
            if let WireMessage::Register { hpke_pubkey, .. } = &mut no_key {
                *hpke_pubkey = None;
            }
            assert!(matches!(encode_frame(&no_key), Err(WireError::Invalid(_))));

            let mut no_attestation = p1_register();
            if let WireMessage::Register { attestation, .. } = &mut no_attestation {
                *attestation = None;
            }
            assert!(matches!(
                encode_frame(&no_attestation),
                Err(WireError::Invalid(_))
            ));

            let mut p0_attested = p1_register();
            if let WireMessage::Register { class_claim, .. } = &mut p0_attested {
                *class_claim = PrivacyClass::P0;
            }
            assert!(matches!(
                encode_frame(&p0_attested),
                Err(WireError::Invalid(_))
            ));
            let raw = serde_json::to_vec(&p0_attested).unwrap();
            assert!(matches!(decode_frame(&raw), Err(WireError::Invalid(_))));

            // A P0 provider may still publish a job key.
            let mut p0_keyed = register(1);
            if let WireMessage::Register { hpke_pubkey, .. } = &mut p0_keyed {
                *hpke_pubkey = Some([6; 32]);
            }
            assert!(encode_frame(&p0_keyed).is_ok());
        }

        #[test]
        fn a_register_attestation_out_of_bounds_is_refused() {
            let mut msg = p1_register();
            if let WireMessage::Register {
                attestation: Some(bundle),
                ..
            } = &mut msg
            {
                bundle.sev_snp_report.pop();
            }
            assert_eq!(
                encode_frame(&msg),
                Err(WireError::Invalid(
                    "the register attestation is out of bounds"
                ))
            );
            let mut msg = p1_register();
            if let WireMessage::Register {
                attestation: Some(bundle),
                ..
            } = &mut msg
            {
                bundle.gpu_cert_chain.truncate(1);
            }
            assert!(matches!(encode_frame(&msg), Err(WireError::Invalid(_))));
            let mut value = serde_json::to_value(p1_register()).unwrap();
            value["attestation"]["extra"] = json!(1);
            assert!(matches!(
                decode_frame(value.to_string().as_bytes()),
                Err(WireError::Malformed(_))
            ));
        }

        #[test]
        fn a_p1_dispatch_round_trips_and_opens() {
            let msg = p1_dispatch(Some(sealed_request(b"{\"messages\":[]}")), "");
            let bytes = encode_frame(&msg).unwrap();
            let decoded = decode_frame(&bytes).unwrap();
            assert_eq!(decoded, msg);
            let WireMessage::JobDispatch {
                sealed_request: Some(wire),
                ..
            } = decoded
            else {
                panic!("a sealed dispatch");
            };
            let aad = sealed_request_aad(&[3; 20], &[1; 32], "job-1", &ModelId::new("m").unwrap());
            let (opened, _) = open_request(
                &JobSecret::from_keying_material(&[7; 32]),
                &wire.to_sealed().unwrap(),
                &aad,
            )
            .unwrap();
            assert_eq!(opened, b"{\"messages\":[]}");
        }

        #[test]
        fn dispatch_modes_are_separated() {
            assert_eq!(
                encode_frame(&p1_dispatch(None, "")),
                Err(WireError::Invalid(
                    "a p1 job_dispatch must carry a sealed_request"
                ))
            );
            assert_eq!(
                encode_frame(&p1_dispatch(Some(sealed_request(b"x")), "{}")),
                Err(WireError::Invalid(
                    "a p1 job_dispatch must not carry prompt_json"
                ))
            );
            let mut p0_sealed = p1_dispatch(Some(sealed_request(b"x")), "{}");
            if let WireMessage::JobDispatch { privacy_class, .. } = &mut p0_sealed {
                *privacy_class = PrivacyClass::P0;
            }
            assert_eq!(
                encode_frame(&p0_sealed),
                Err(WireError::Invalid(
                    "a p0 job_dispatch must not carry a sealed_request"
                ))
            );
            let mut p0_empty = p1_dispatch(None, "");
            if let WireMessage::JobDispatch { privacy_class, .. } = &mut p0_empty {
                *privacy_class = PrivacyClass::P0;
            }
            assert_eq!(
                encode_frame(&p0_empty),
                Err(WireError::Invalid(
                    "a p0 job_dispatch must carry prompt_json"
                ))
            );
            let raw = serde_json::to_vec(&p0_empty).unwrap();
            assert!(matches!(decode_frame(&raw), Err(WireError::Invalid(_))));
        }

        #[test]
        fn sealed_request_ciphertext_shape_is_checked() {
            let cases = [
                (
                    String::from("not base64!"),
                    "sealed_request ciphertext is not base64",
                ),
                (
                    STANDARD.encode([0u8; 100]),
                    "sealed_request ciphertext is not the size of a sealed frame",
                ),
                (
                    STANDARD.encode([0u8; TAG_BYTES]),
                    "sealed_request ciphertext is not the size of a sealed frame",
                ),
                (
                    STANDARD.encode(vec![
                        0u8;
                        MAX_REQUEST_FRAMED_BYTES
                            + crate::seal::REQUEST_BLOCK_BYTES
                            + TAG_BYTES
                    ]),
                    "sealed_request ciphertext is too long",
                ),
            ];
            for (text, want) in cases {
                let wire = SealedRequestWire {
                    encapped_key: vec![1; 32],
                    suite: None,
                    padding_profile: None,
                    ciphertext_b64: text,
                };
                assert_eq!(
                    encode_frame(&p1_dispatch(Some(wire), "")),
                    Err(WireError::Invalid(want))
                );
            }
        }

        #[test]
        fn a_largest_sealed_dispatch_fits_the_sealed_bound_only() {
            let msg = p1_dispatch(
                Some(sealed_request(&vec![0x41; MAX_REQUEST_PLAINTEXT_BYTES])),
                "",
            );
            let bytes = encode_frame(&msg).unwrap();
            assert!(bytes.len() > MAX_WIRE_FRAME_BYTES);
            assert!(bytes.len() <= MAX_SEALED_WIRE_FRAME_BYTES);
            assert_eq!(decode_frame(&bytes).unwrap(), msg);

            // The same size is refused for any frame without a sealed_request.
            let padded = WireMessage::JobDispatch {
                job_id: "job-1".into(),
                epoch: 7,
                consumer_id: "acct-1".into(),
                job_hash: [9; 32],
                model: ModelId::new("m").unwrap(),
                privacy_class: PrivacyClass::P0,
                prompt_json: "x".repeat(bytes.len()),
                max_tokens: None,
                stream: false,
                sealed_request: None,
            };
            assert!(matches!(
                encode_frame(&padded),
                Err(WireError::FrameTooLarge {
                    max: MAX_WIRE_FRAME_BYTES,
                    ..
                })
            ));
        }

        #[test]
        fn sealed_chunk_rules_are_checked() {
            let first = sealed_chunk(0, Some([5; 32]));
            let bytes = encode_frame(&first).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                value["sealed_chunk"]["salt"],
                format!("0x{}", "05".repeat(32))
            );
            assert_eq!(decode_frame(&bytes).unwrap(), first);

            let later = sealed_chunk(1, None);
            let bytes = encode_frame(&later).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(value["sealed_chunk"].get("salt").is_none());
            assert_eq!(decode_frame(&bytes).unwrap(), later);

            let salt_rule =
                WireError::Invalid("a sealed job_chunk carries a salt on seq 0 and only there");
            assert_eq!(encode_frame(&sealed_chunk(0, None)), Err(salt_rule.clone()));
            assert_eq!(
                encode_frame(&sealed_chunk(3, Some([5; 32]))),
                Err(salt_rule)
            );

            let plaintext_rule =
                WireError::Invalid("a sealed job_chunk must not carry delta_content or logprobs");
            let mut with_text = sealed_chunk(1, None);
            if let WireMessage::JobChunk { delta_content, .. } = &mut with_text {
                *delta_content = "leak".into();
            }
            assert_eq!(encode_frame(&with_text), Err(plaintext_rule.clone()));
            let mut with_logprobs = sealed_chunk(1, None);
            if let WireMessage::JobChunk { logprobs, .. } = &mut with_logprobs {
                *logprobs = Some(Vec::new());
            }
            assert_eq!(encode_frame(&with_logprobs), Err(plaintext_rule));

            let finish_rule =
                WireError::Invalid("a sealed job_chunk must not carry a cleartext finish_reason");
            let mut with_finish = sealed_chunk(1, None);
            if let WireMessage::JobChunk { finish_reason, .. } = &mut with_finish {
                *finish_reason = Some("stop".into());
            }
            assert_eq!(encode_frame(&with_finish), Err(finish_rule.clone()));
            let raw = serde_json::to_vec(&with_finish).unwrap();
            assert_eq!(decode_frame(&raw), Err(finish_rule));

            let mut too_big = sealed_chunk(1, None);
            if let WireMessage::JobChunk {
                sealed_chunk: Some(sealed),
                ..
            } = &mut too_big
            {
                sealed.ciphertext_b64 =
                    STANDARD.encode(vec![
                        0u8;
                        MAX_CHUNK_FRAMED_BYTES + CHUNK_BLOCK_BYTES + TAG_BYTES
                    ]);
            }
            assert_eq!(
                encode_frame(&too_big),
                Err(WireError::Invalid("sealed_chunk ciphertext is too long"))
            );

            let mut bad_salt = serde_json::to_value(&first).unwrap();
            bad_salt["sealed_chunk"]["salt"] = json!("0x05");
            assert!(matches!(
                decode_frame(bad_salt.to_string().as_bytes()),
                Err(WireError::Malformed(_))
            ));
        }

        #[test]
        fn a_real_sealed_chunk_round_trips_through_the_wire() {
            let secret = JobSecret::from_keying_material(&[7; 32]);
            let model = ModelId::new("m").unwrap();
            let request_aad = sealed_request_aad(&[3; 20], &[1; 32], "job-1", &model);
            let (sealed, consumer) = seal_request(
                Ephemeral::from_keying_material(&[9; 32]),
                &secret.public_key(),
                &request_aad,
                b"{}",
            )
            .unwrap();
            let (_, provider) = open_request(&secret, &sealed, &request_aad).unwrap();
            let binding = sealed_chunk_aad(&[3; 20], &[1; 32], "job-1", &model);
            let salt = [0x5a; 32];
            let mut writer = provider.response_key(salt);
            let chunk = writer.seal_chunk_bound(b"Hello", true, &binding).unwrap();
            let msg = WireMessage::JobChunk {
                job_id: "job-1".into(),
                seq: chunk.seq,
                delta_content: String::new(),
                finish_reason: None,
                last: chunk.last,
                logprobs: None,
                sealed_chunk: Some(SealedChunkWire::from_sealed(&chunk, Some(salt))),
            };
            let WireMessage::JobChunk {
                seq,
                last,
                sealed_chunk: Some(wire),
                ..
            } = decode_frame(&encode_frame(&msg).unwrap()).unwrap()
            else {
                panic!("a sealed chunk");
            };
            let mut reader = consumer.response_key(wire.salt.unwrap());
            let opened = reader
                .open_chunk_bound(&wire.to_sealed(seq, last).unwrap(), &binding)
                .unwrap();
            assert_eq!(opened, b"Hello");
        }
    }

    #[test]
    fn reasons_use_snake_case_names() {
        let names = [
            "model_not_loaded",
            "out_of_memory",
            "engine_unavailable",
            "budget_window_closed",
            "at_capacity",
            "could_not_open",
            "provider_mismatch",
            "plaintext_carries_model",
            "malformed",
            "parameters_unsupported",
            "cancelled",
            "run_failed",
        ];
        for (reason, name) in JobFailedReason::ALL.iter().zip(names) {
            assert_eq!(serde_json::to_value(reason).unwrap(), json!(name));
            assert_eq!(reason.as_str(), name);
            let back: JobFailedReason = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, *reason);
        }
        assert!(serde_json::from_value::<JobFailedReason>(json!("AtCapacity")).is_err());
    }
}
