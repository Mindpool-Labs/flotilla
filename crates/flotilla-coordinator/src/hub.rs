//! The provider WebSocket hub: session registration, the live session table and the in-flight
//! job table.
//!
//! ## Registration
//!
//! ```text
//! coordinator                                   provider
//!   server_hello {session_id, nonce}  ------>
//!                         <------  register {.., signature over SessionAuth}
//!   register_ack {accepted_class, signature over SessionAck}  ------>
//! ```
//!
//! Each connection gets a fresh random 32-byte session identifier and nonce. A nonce is good
//! for one `register` within the nonce lifetime (30 seconds by default) and is then gone, so a
//! captured `register` cannot open a second session. The coordinator refuses a provider account
//! equal to its own. A refused connection closes and never enters the session table.
//!
//! The accepted class of a session is the lowest of: the provider's claim, the coordinator's
//! ceiling ([`CoordinatorConfig::session_class_ceiling`]), and the accepted class of every
//! other live session of the same provider. When the scheduler reads a session, it uses the
//! lowest accepted class across all live sessions of that provider, so a second session at a
//! lower class lowers the first one too.
//!
//! ## P1 attestation admission
//!
//! | `register` | no attestation policy | attestation policy set |
//! |---|---|---|
//! | `class_claim` P0 | accepted at P0 | accepted at P0 |
//! | `class_claim` P1, attestation verifies | accepted at P0 | accepted at P1 (within the ceiling) |
//! | `class_claim` P1, attestation fails | accepted at P0 | refused, the connection closes |
//!
//! A P1 `register` must carry `hpke_pubkey` and `attestation` (the wire decoder refuses it
//! otherwise). The attestation must bind the provider, the HPKE job key, the session identifier
//! and the one-time nonce of this connection, so a bundle captured from another session never
//! verifies. A session accepted at P1 keeps its verified job key, nonce and attestation, which
//! [`Hub::list_sealed_providers`] publishes so consumers can verify the hardware themselves.
//!
//! The session also keeps the earliest `notAfter` of the AMD and NVIDIA certificate chains.
//! After that time the session is never listed and takes no sealed job, though it stays live.
//!
//! ## Sealed jobs
//!
//! A P1 job reaches one named session through [`Hub::dispatch_sealed_job`], never through the
//! scheduler, because the consumer sealed it to that session's job key. The hub never opens a
//! sealed request or a sealed chunk. A job runs in exactly one mode:
//!
//! | job | allowed chunks | a chunk of the other mode |
//! |---|---|---|
//! | plaintext (P0) | `delta_content` | the job fails and the provider cools down |
//! | sealed (P1) | `sealed_chunk` | the job fails and the provider cools down |
//!
//! A sealed `job_done` settles only after the chunk marked `last`. A `job_done` before it fails
//! the job, and the provider cools down.
//!
//! ## Dispatch admission
//!
//! A scheduler snapshot can be stale by the time a job is sent. Under the hub lock, a dispatch
//! checks again that the session is live, the provider is not cooling down, its class ceiling
//! covers the job, the session lists the model, and the session runs fewer jobs than its
//! `max_concurrency`. A sealed dispatch also needs a session accepted at P1 with a verified
//! attestation. A dispatch that fails a check returns [`DispatchError::NotEligible`] and the
//! caller picks another session.
//!
//! ## Back-pressure
//!
//! | queue | bound | when full |
//! |---|---|---|
//! | outbound frames of a session | 256 frames | the session closes |
//! | one WebSocket write | 10 seconds | the session closes |
//! | chunks of one job | 1024 chunks | the job is cancelled and fails as truncated |
//! | output of one job | `max_response_bytes` | the chunk is not queued; the job is cancelled, fails as too large, and the provider cools down |
//! | one inbound frame | [`MAX_WIRE_FRAME_BYTES`] | the session closes |
//!
//! Only an outbound sealed `job_dispatch` can be larger than [`MAX_WIRE_FRAME_BYTES`], so the
//! inbound WebSocket limit stays at that bound. The first frame must also fit the `register`
//! bound.
//!
//! ## Job rules
//!
//! | rule | enforcement |
//! |---|---|
//! | one terminal per job | a second `job_done` or `job_failed` is refused and the provider cools down |
//! | no output, no `job_done` after a cancel | a `job_done` for a job cancelled before its first chunk fails the job and cools the provider, even if chunks arrive after the cancel |
//! | `cancelled` means no output | a `job_failed` with reason `cancelled` after a chunk cools the provider |
//! | chunks prove liveness | every frame, a chunk included, refreshes the session's last-seen time |
//! | hang timeouts | the job driver cancels a job that is silent too long, and the provider cools down |
//! | ordered chunks | `seq` must count up from 0 with no gap; a break fails the job and cools the provider |
//!
//! A job is named by its session and its job identifier, so two sessions can each run a job
//! called `job-1`. A frame that names a job of another session, or a job the coordinator never
//! dispatched, is a fault of the sending provider.
//!
//! ## Quarantine and background work
//!
//! | call | effect |
//! |---|---|
//! | [`Hub::quarantine_provider`] | the provider takes no job until the period ends (a long cooldown) |
//! | `dispatch_canary_to_provider` | sends a spot-check to one live session of one named provider |
//! | [`Hub::has_batch_headroom`] | whether a session can take a batch job and still keep free slots for interactive jobs |

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use flotilla_protocol::attestation::verify_cert_chain;
use flotilla_protocol::canary::TokenLogprob;
#[cfg(test)]
use flotilla_protocol::decode_frame;
use flotilla_protocol::scheduler::ProviderSnapshot;
use flotilla_protocol::seal::{LENGTH_PREFIX_BYTES, TAG_BYTES};
use flotilla_protocol::wire::MAX_JOB_ID_BYTES;
use flotilla_protocol::{
    decode_frame_with_limit, decode_register_frame, encode_frame, verify_session_auth, Address,
    AttestationBundle, AttestationPolicy, Bytes32, CapabilityProfile, Eip712Domain, Heartbeat,
    JobFailedReason, ModelId, ModelSpec, P1Binding, PrivacyClass, Receipt, SealedChunkWire,
    SealedRequestWire, SessionAck, SessionAuth, SigningKey, WireMessage, MAX_WIRE_FRAME_BYTES,
};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

const MAX_PENDING_HANDSHAKES: usize = 16;

use crate::{unix_now, CoordinatorConfig, CoordinatorState, MAX_PLAINTEXT_CLASS};

/// The most models one session may list.
pub const MAX_MODELS_PER_SESSION: usize = 256;
/// The highest concurrency one session may report.
pub const MAX_SESSION_CONCURRENCY: u32 = 1024;
/// The number of chunks the hub buffers for one job before it cancels the job as too slow to
/// drain.
pub const JOB_CHUNK_BUFFER: usize = 1024;
/// The number of frames the hub queues for one session before it closes the session as stalled.
pub const SESSION_OUTBOUND_BUFFER: usize = 256;
/// How long one WebSocket write may take before the session closes.
pub const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the hub remembers a finished job, to recognise a late second terminal.
const TOMBSTONE_TTL: Duration = Duration::from_secs(600);
/// The WebSocket close code for a policy violation.
const CLOSE_POLICY: u16 = 1008;

/// One streamed piece of a job's output.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Chunk {
    pub delta_content: String,
    pub finish_reason: Option<String>,
    /// The per-token log-probabilities of this piece, when the provider sent them. The wire
    /// decoder has already checked their count and their values.
    pub logprobs: Option<Vec<TokenLogprob>>,
    /// Whether the provider marked this piece as its last.
    pub last: bool,
    /// The sealed output of a P1 job, relayed as it arrived. Set on every chunk of a sealed
    /// job and on no chunk of a plaintext job.
    pub sealed_chunk: Option<SealedChunkWire>,
}

/// How a job ended, as the hub saw it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Terminal {
    /// The provider finished the job and signed a receipt.
    Done {
        receipt: Box<Receipt>,
        provider_signature: Vec<u8>,
        /// The completion bytes the provider streamed for this job, counted by the hub.
        output_bytes: u64,
    },
    /// The provider reported a failure.
    Failed(JobFailedReason),
    /// The session closed before the job ended.
    Disconnected,
    /// The job's chunk queue overflowed, so its output is incomplete. The job was cancelled.
    Truncated,
    /// The job streamed more than the response size limit. The chunk over the limit was not
    /// queued, the job was cancelled and the provider cools down.
    TooLarge,
    /// The provider broke the job protocol.
    Violation(&'static str),
}

/// The driver's end of one dispatched job. Dropping it releases the job; a job released before
/// its terminal is cancelled.
#[derive(Debug)]
pub(crate) struct JobHandle {
    hub: Arc<Hub>,
    pub job_id: String,
    pub provider: Address,
    /// The session that runs the job. With `job_id`, it names the job in the hub.
    pub session_id: Bytes32,
    pub chunks: mpsc::Receiver<Chunk>,
    pub terminal: oneshot::Receiver<Terminal>,
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        self.hub.release(self.session_id, &self.job_id);
    }
}

/// The fields of a `job_dispatch` the hub sends.
#[derive(Debug, Clone)]
pub(crate) struct Dispatch {
    pub job_id: String,
    pub epoch: u64,
    pub consumer_id: String,
    pub job_hash: Bytes32,
    pub model: ModelId,
    pub privacy_class: PrivacyClass,
    pub prompt_json: String,
    pub max_tokens: Option<u32>,
    pub stream: bool,
}

/// The fields of a sealed `job_dispatch`. The request stays sealed: the hub relays it as is.
#[derive(Debug, Clone)]
pub(crate) struct SealedDispatch {
    pub job_id: String,
    pub epoch: u64,
    pub consumer_id: String,
    pub job_hash: Bytes32,
    pub model: ModelId,
    pub max_tokens: Option<u32>,
    pub stream: bool,
    pub sealed_request: SealedRequestWire,
}

/// Why a dispatch did not reach a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DispatchError {
    #[error("the session is gone")]
    SessionGone,
    #[error("the job identifier is in use")]
    DuplicateJobId,
    #[error("the dispatch frame cannot be encoded")]
    Encode,
    #[error("the session cannot take this job now")]
    NotEligible,
}

/// Why a `register` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterRefusal {
    /// The first frame is not a `register`.
    #[error("the first frame must be a register message")]
    NotRegister,
    /// The frame does not decode.
    #[error("the register frame is malformed")]
    Malformed,
    /// The session identifier or nonce is not the one this connection was given.
    #[error("the register names another session or nonce")]
    WrongSession,
    /// The nonce was already used, or its lifetime ended.
    #[error("the nonce is used or expired")]
    NonceSpent,
    /// The provider account is the coordinator's own.
    #[error("the provider account must differ from the coordinator account")]
    SameParty,
    /// The signature does not recover the provider account.
    #[error("the session signature does not verify")]
    BadSignature,
    /// The model list or capability profile is out of bounds.
    #[error("the model list or capability profile is not valid")]
    BadProfile,
    /// A P1 claim carries a hardware attestation that does not verify under the policy.
    #[error("the hardware attestation does not verify")]
    BadAttestation,
    /// No `register` arrived within the nonce lifetime.
    #[error("no register arrived in time")]
    Timeout,
}

/// What a P1 session proved at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestedSession {
    /// The provider's X25519 HPKE job public key, bound into the attestation.
    pub hpke_pubkey: Bytes32,
    /// Verified X-Wing public key for a v3 session.
    pub xwing_pubkey: Option<Vec<u8>>,
    /// The one-time nonce of the session, bound into the attestation.
    pub session_nonce: Bytes32,
    /// The attestation bundle, as the provider sent it.
    pub attestation: Arc<AttestationBundle>,
    /// The earliest `notAfter` of the two verified certificate chains, in seconds since the
    /// Unix epoch. After it, the session takes no sealed job.
    pub expires_at: u64,
}

/// One attested P1 session, as [`Hub::list_sealed_providers`] lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct SealedProvider {
    /// The provider account.
    pub provider: Address,
    /// The session identifier. A sealed request names it.
    pub session_id: Bytes32,
    /// The one-time nonce the attestation binds.
    pub session_nonce: Bytes32,
    /// The HPKE job public key a consumer seals the request to.
    pub hpke_pubkey: Bytes32,
    /// Verified X-Wing public key for a v3 session.
    pub xwing_pubkey: Option<Vec<u8>>,
    /// The verified attestation bundle, for the consumer to verify again.
    pub attestation: Arc<AttestationBundle>,
    /// The models the session serves.
    pub models: Vec<ModelSpec>,
    /// The estimated prompt-processing rate, in tokens per second.
    pub est_prefill_tps: f64,
    /// The estimated generation rate, in tokens per second.
    pub est_decode_tps: f64,
}

struct Session {
    accepted_class: PrivacyClass,
    models: Vec<ModelSpec>,
    profile: CapabilityProfile,
    heartbeat: Heartbeat,
    last_seen: Instant,
    outbound: mpsc::Sender<WireMessage>,
    shutdown: Arc<Notify>,
    /// The job identifiers of the session's jobs. The session identifier completes each key.
    active_jobs: HashSet<String>,
    /// Set only on a session accepted at P1.
    attested: Option<AttestedSession>,
}

impl Session {
    #[cfg(test)]
    fn new(
        accepted_class: PrivacyClass,
        models: Vec<ModelSpec>,
        profile: CapabilityProfile,
    ) -> (Self, mpsc::Receiver<WireMessage>, Arc<Notify>) {
        Self::with_attestation(accepted_class, models, profile, None)
    }

    fn with_attestation(
        accepted_class: PrivacyClass,
        models: Vec<ModelSpec>,
        profile: CapabilityProfile,
        attested: Option<AttestedSession>,
    ) -> (Self, mpsc::Receiver<WireMessage>, Arc<Notify>) {
        // A session below P1 never keeps an attestation.
        let attested = attested.filter(|_| accepted_class == PrivacyClass::P1);
        let (outbound, outbound_rx) = mpsc::channel(SESSION_OUTBOUND_BUFFER);
        let shutdown = Arc::new(Notify::new());
        let session = Self {
            accepted_class,
            models,
            profile,
            heartbeat: Heartbeat::default(),
            last_seen: Instant::now(),
            outbound,
            shutdown: Arc::clone(&shutdown),
            active_jobs: HashSet::new(),
            attested,
        };
        (session, outbound_rx, shutdown)
    }

    /// The jobs the session runs: the provider's count or the hub's, whichever is higher.
    fn inflight(&self) -> u32 {
        let tracked = u32::try_from(self.active_jobs.len()).unwrap_or(u32::MAX);
        self.heartbeat.inflight_jobs.max(tracked)
    }

    /// Queues a frame. A full queue means the peer stopped reading, so the session closes.
    fn send(&self, msg: WireMessage) -> bool {
        match self.outbound.try_send(msg) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shutdown.notify_one();
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

struct ActiveJob {
    provider: Address,
    session_id: Bytes32,
    chunk_tx: mpsc::Sender<Chunk>,
    terminal_tx: Option<oneshot::Sender<Terminal>>,
    next_seq: u64,
    last_chunk_seen: bool,
    cancel_sent: bool,
    /// Whether the job had streamed a chunk when the coordinator cancelled it. `None` until
    /// the cancel. Chunks after the cancel never make a cancelled job billable.
    output_before_cancel: Option<bool>,
    output_bytes: u64,
    /// The most output bytes the job may stream.
    max_response_bytes: u64,
    /// Whether the job is sealed. A sealed job takes sealed chunks only, and a plaintext job
    /// plaintext chunks only.
    sealed: bool,
}

/// A job in the hub: its session identifier and its job identifier. Job identifiers are unique
/// per session only.
type JobKey = (Bytes32, String);

fn job_key(session_id: Bytes32, job_id: &str) -> JobKey {
    (session_id, job_id.to_owned())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tombstone {
    /// The job ended with a terminal. Any later frame for it is a fault.
    Finished,
    /// The coordinator stopped waiting. Late frames are expected and ignored.
    Abandoned,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<(Address, Bytes32), Session>,
    pending_nonces: HashMap<Bytes32, (Bytes32, Instant)>,
    jobs: HashMap<JobKey, ActiveJob>,
    tombstones: HashMap<JobKey, (Address, Tombstone, Instant)>,
    cooldowns: HashMap<Address, Instant>,
    avg_job_ms: HashMap<Address, u64>,
    /// Consecutive canaries each provider refused with a retryable failure.
    canary_refusals: HashMap<Address, u32>,
}

/// A fault that ends a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionFault(&'static str);

/// The provider hub. Shared by the WebSocket handler and the job drivers.
pub struct Hub {
    handshakes: Arc<Semaphore>,
    key: Arc<SigningKey>,
    coordinator: Address,
    domain: Eip712Domain,
    /// The highest class a session may be accepted at.
    class_ceiling: PrivacyClass,
    attestation_policy: Option<Arc<AttestationPolicy>>,
    heartbeat_interval_secs: u64,
    nonce_ttl: Duration,
    session_idle_timeout: Duration,
    fault_cooldown: Duration,
    /// The most output bytes one job may stream.
    max_response_bytes: u64,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("coordinator", &hex::encode(self.coordinator))
            .finish_non_exhaustive()
    }
}

impl Hub {
    pub(crate) fn new(config: &CoordinatorConfig, key: Arc<SigningKey>) -> Self {
        Self {
            handshakes: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            coordinator: key.address(),
            key,
            domain: config.domain(),
            class_ceiling: config.session_class_ceiling(),
            attestation_policy: config.attestation_policy.clone().map(Arc::new),
            heartbeat_interval_secs: config.heartbeat_interval_secs,
            nonce_ttl: config.nonce_ttl,
            session_idle_timeout: config.session_idle_timeout,
            fault_cooldown: config.fault_cooldown,
            max_response_bytes: u64::try_from(config.max_response_bytes).unwrap_or(u64::MAX),
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The number of distinct providers with at least one live session.
    pub fn providers_online(&self) -> usize {
        let inner = self.lock();
        inner
            .sessions
            .keys()
            .map(|(p, _)| *p)
            .collect::<HashSet<_>>()
            .len()
    }

    /// The number of live sessions.
    pub fn session_count(&self) -> usize {
        self.lock().sessions.len()
    }

    /// The models served by at least one live session, sorted.
    pub fn online_models(&self) -> Vec<String> {
        let inner = self.lock();
        let set: BTreeSet<String> = inner
            .sessions
            .values()
            .flat_map(|s| s.models.iter().map(|m| m.model_id.to_string()))
            .collect();
        set.into_iter().collect()
    }

    /// The class ceiling the scheduler uses for a provider: the lowest accepted class across
    /// its live sessions, or `None` if it has none.
    pub fn effective_class(&self, provider: &Address) -> Option<PrivacyClass> {
        provider_ceiling(&self.lock(), provider)
    }

    /// Whether a provider is cooling down after a fault or a hang.
    pub fn is_cooling_down(&self, provider: &Address) -> bool {
        let inner = self.lock();
        cooling(&inner, provider, Instant::now())
    }

    /// The number of jobs the hub is tracking that have not been released.
    pub fn jobs_in_flight(&self) -> usize {
        self.lock().jobs.len()
    }

    /// Puts a provider into cooldown for the configured fault period.
    pub fn cooldown(&self, provider: &Address) {
        let mut inner = self.lock();
        self.cooldown_locked(&mut inner, provider);
    }

    fn cooldown_locked(&self, inner: &mut Inner, provider: &Address) {
        let until = Instant::now() + self.fault_cooldown;
        let entry = inner.cooldowns.entry(*provider).or_insert(until);
        if *entry < until {
            *entry = until;
        }
    }

    /// Keeps a provider from taking any job for `duration` from now. A longer cooldown that is
    /// already in force is kept.
    pub fn quarantine_provider(&self, provider: &Address, duration: Duration) {
        let until = Instant::now() + duration;
        let mut inner = self.lock();
        let entry = inner.cooldowns.entry(*provider).or_insert(until);
        if *entry < until {
            *entry = until;
        }
    }

    /// Counts one more canary that `provider` refused with a retryable failure and returns the
    /// count of such refusals in a row.
    pub(crate) fn record_canary_refusal(&self, provider: &Address) -> u32 {
        let mut inner = self.lock();
        let n = inner.canary_refusals.entry(*provider).or_insert(0);
        *n = n.saturating_add(1);
        *n
    }

    /// Ends a provider's run of refused canaries.
    pub(crate) fn clear_canary_refusals(&self, provider: &Address) {
        self.lock().canary_refusals.remove(provider);
    }

    /// The distinct providers with at least one live session, sorted.
    pub fn online_providers(&self) -> Vec<Address> {
        let inner = self.lock();
        let set: BTreeSet<Address> = inner.sessions.keys().map(|(p, _)| *p).collect();
        set.into_iter().collect()
    }

    /// The models a provider serves on at least one live session, sorted.
    pub fn provider_models(&self, provider: &Address) -> Vec<ModelId> {
        let inner = self.lock();
        let set: BTreeSet<ModelId> = inner
            .sessions
            .iter()
            .filter(|((p, _), _)| p == provider)
            .flat_map(|(_, s)| s.models.iter().map(|m| m.model_id.clone()))
            .collect();
        set.into_iter().collect()
    }

    /// Whether some live session can take a batch job for `model` at `class` and still keep
    /// more than `headroom` free slots for interactive jobs.
    pub fn has_batch_headroom(&self, model: &ModelId, class: PrivacyClass, headroom: u32) -> bool {
        self.snapshots()
            .iter()
            .any(|s| batch_eligible(s, model, class, headroom))
    }

    /// Sends a spot-check job to one live session of `provider` that serves the job's model
    /// and has a free slot. The same admission checks as [`Hub::dispatch`] apply.
    pub(crate) fn dispatch_canary_to_provider(
        self: &Arc<Self>,
        provider: Address,
        d: Dispatch,
    ) -> Result<JobHandle, DispatchError> {
        let mut sessions: Vec<(Bytes32, u32)> = {
            let inner = self.lock();
            inner
                .sessions
                .iter()
                .filter(|((p, _), s)| {
                    *p == provider
                        && s.models.iter().any(|m| m.model_id == d.model)
                        && s.inflight() < s.profile.max_concurrency
                })
                .map(|((_, sid), s)| (*sid, s.profile.max_concurrency - s.inflight()))
                .collect()
        };
        // The session with the most free slots first.
        sessions.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut last = DispatchError::SessionGone;
        for (session_id, _) in sessions {
            match self.dispatch(provider, session_id, d.clone()) {
                Ok(handle) => return Ok(handle),
                Err(e @ (DispatchError::Encode | DispatchError::DuplicateJobId)) => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// What the scheduler needs to know about every live session.
    pub fn snapshots(&self) -> Vec<ProviderSnapshot> {
        let now = Instant::now();
        let inner = self.lock();
        let ceilings = provider_ceilings(&inner);
        inner
            .sessions
            .iter()
            .map(|((provider, session_id), s)| {
                let mut heartbeat = s.heartbeat.clone();
                heartbeat.inflight_jobs = s.inflight();
                ProviderSnapshot {
                    provider: *provider,
                    session_id: *session_id,
                    accepted_class: ceilings.get(provider).copied().unwrap_or(s.accepted_class),
                    models: s.models.clone(),
                    profile: s.profile.clone(),
                    heartbeat,
                    last_heartbeat_age_secs: now.duration_since(s.last_seen).as_secs(),
                    heartbeat_interval_secs: self.heartbeat_interval_secs,
                    cooldown_active: cooling(&inner, provider, now),
                    avg_job_ms: inner.avg_job_ms.get(provider).copied(),
                }
            })
            .collect()
    }

    /// Records how long a finished job took, for the scheduler's queue estimate.
    pub(crate) fn record_job_duration(&self, provider: &Address, ms: u64) {
        let mut inner = self.lock();
        let avg = inner.avg_job_ms.entry(*provider).or_insert(ms);
        // An exponential mean with weight 1/4 on the newest job.
        *avg = (*avg * 3 + ms) / 4;
    }

    /// Sends a job to a session and starts tracking it, after checking again, under the lock,
    /// that the session can take the job now.
    pub(crate) fn dispatch(
        self: &Arc<Self>,
        provider: Address,
        session_id: Bytes32,
        d: Dispatch,
    ) -> Result<JobHandle, DispatchError> {
        self.dispatch_with_headroom(provider, session_id, d, 0)
    }

    /// As [`Hub::dispatch`], and the session must also keep at least `min_free_slots` free
    /// slots after it takes the job. The check is made under the same lock as the dispatch, so
    /// two dispatches cannot both take the last slot outside the headroom.
    pub(crate) fn dispatch_with_headroom(
        self: &Arc<Self>,
        provider: Address,
        session_id: Bytes32,
        d: Dispatch,
        min_free_slots: u32,
    ) -> Result<JobHandle, DispatchError> {
        // The prompt is plaintext, so the job runs at P0 at most.
        if d.privacy_class > MAX_PLAINTEXT_CLASS {
            return Err(DispatchError::NotEligible);
        }
        let msg = WireMessage::JobDispatch {
            job_id: d.job_id.clone(),
            epoch: d.epoch,
            consumer_id: d.consumer_id,
            job_hash: d.job_hash,
            model: d.model.clone(),
            privacy_class: d.privacy_class,
            prompt_json: d.prompt_json,
            max_tokens: d.max_tokens,
            stream: d.stream,
            sealed_request: None,
        };
        self.send_dispatch(
            provider,
            session_id,
            msg,
            DispatchCheck {
                job_id: d.job_id,
                model: d.model,
                class: d.privacy_class,
                min_free_slots,
                sealed: false,
            },
        )
    }

    /// Sends a sealed P1 job to one named session and starts tracking it.
    ///
    /// Under the lock, the session must be live and accepted at P1 with a verified attestation,
    /// every session of its provider must be at P1, the provider must not be cooling down, the
    /// session must list the model and have a free slot. The request is relayed sealed; the hub
    /// never opens it.
    pub(crate) fn dispatch_sealed_job(
        self: &Arc<Self>,
        provider: Address,
        session_id: Bytes32,
        d: SealedDispatch,
    ) -> Result<JobHandle, DispatchError> {
        if d.sealed_request.suite.is_some()
            && !self
                .lock()
                .sessions
                .get(&(provider, session_id))
                .and_then(|s| s.attested.as_ref())
                .is_some_and(|a| a.xwing_pubkey.is_some())
        {
            return Err(DispatchError::NotEligible);
        }
        let msg = WireMessage::JobDispatch {
            job_id: d.job_id.clone(),
            epoch: d.epoch,
            consumer_id: d.consumer_id,
            job_hash: d.job_hash,
            model: d.model.clone(),
            privacy_class: PrivacyClass::P1,
            prompt_json: String::new(),
            max_tokens: d.max_tokens,
            stream: d.stream,
            sealed_request: Some(d.sealed_request),
        };
        self.send_dispatch(
            provider,
            session_id,
            msg,
            DispatchCheck {
                job_id: d.job_id,
                model: d.model,
                class: PrivacyClass::P1,
                min_free_slots: 0,
                sealed: true,
            },
        )
    }

    /// Whether `(provider, session_id)` is a live attested P1 session that serves `model` and
    /// is not cooling down. It does not check for a free slot.
    pub(crate) fn is_sealed_target(
        &self,
        provider: &Address,
        session_id: &Bytes32,
        model: &ModelId,
    ) -> bool {
        let inner = self.lock();
        inner
            .sessions
            .get(&(*provider, *session_id))
            .is_some_and(|s| {
                self.serves_sealed(
                    s,
                    provider_ceiling(&inner, provider),
                    cooling(&inner, provider, Instant::now()),
                    model,
                    unix_now(),
                )
            })
    }

    /// Every live attested P1 session that serves `model`, whose attestation has not expired
    /// and whose provider is not cooling down, sorted by provider and session. A session below
    /// P1 is never listed.
    pub fn list_sealed_providers(&self, model: &ModelId) -> Vec<SealedProvider> {
        let now = Instant::now();
        let now_unix = unix_now();
        let inner = self.lock();
        // One pass for the lowest class of each provider, as in `snapshots`.
        let ceilings = provider_ceilings(&inner);
        let mut out: Vec<SealedProvider> = inner
            .sessions
            .iter()
            .filter(|((p, _), s)| {
                self.serves_sealed(
                    s,
                    ceilings.get(p).copied(),
                    cooling(&inner, p, now),
                    model,
                    now_unix,
                )
            })
            .filter_map(|((provider, session_id), s)| {
                let a = s.attested.as_ref()?;
                Some(SealedProvider {
                    provider: *provider,
                    session_id: *session_id,
                    session_nonce: a.session_nonce,
                    hpke_pubkey: a.hpke_pubkey,
                    xwing_pubkey: a.xwing_pubkey.clone(),
                    attestation: Arc::clone(&a.attestation),
                    models: s.models.clone(),
                    est_prefill_tps: s.profile.est_prefill_tps,
                    est_decode_tps: s.profile.est_decode_tps,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            a.provider
                .cmp(&b.provider)
                .then(a.session_id.cmp(&b.session_id))
        });
        out
    }

    /// Whether a session can take a sealed job for `model`, ignoring its free slots.
    /// `provider_ceiling` is the lowest class across the provider's live sessions, and
    /// `cooling` whether the provider is cooling down.
    fn serves_sealed(
        &self,
        s: &Session,
        provider_ceiling: Option<PrivacyClass>,
        cooling: bool,
        model: &ModelId,
        now_unix: u64,
    ) -> bool {
        self.class_ceiling >= PrivacyClass::P1
            && s.accepted_class == PrivacyClass::P1
            && s.attested
                .as_ref()
                .is_some_and(|a| now_unix <= a.expires_at)
            && provider_ceiling == Some(PrivacyClass::P1)
            && !cooling
            && s.models.iter().any(|m| &m.model_id == model)
    }

    /// Encodes a dispatch, checks it under the lock, queues it and starts tracking the job.
    fn send_dispatch(
        self: &Arc<Self>,
        provider: Address,
        session_id: Bytes32,
        msg: WireMessage,
        check: DispatchCheck,
    ) -> Result<JobHandle, DispatchError> {
        encode_frame(&msg).map_err(|_| DispatchError::Encode)?;
        let DispatchCheck {
            job_id,
            model,
            class,
            min_free_slots,
            sealed,
        } = check;

        let key = job_key(session_id, &job_id);
        let mut inner = self.lock();
        if inner.jobs.contains_key(&key) || tombstone(&mut inner, &key).is_some() {
            return Err(DispatchError::DuplicateJobId);
        }
        let Some(session) = inner.sessions.get(&(provider, session_id)) else {
            return Err(DispatchError::SessionGone);
        };
        let ceiling = provider_ceiling(&inner, &provider);
        let is_cooling = cooling(&inner, &provider, Instant::now());
        let class_ok = class <= self.class_ceiling && ceiling.is_some_and(|c| c >= class);
        let sealed_ok =
            !sealed || self.serves_sealed(session, ceiling, is_cooling, &model, unix_now());
        if !class_ok || !sealed_ok || is_cooling {
            return Err(DispatchError::NotEligible);
        }
        let session = inner
            .sessions
            .get_mut(&(provider, session_id))
            .ok_or(DispatchError::SessionGone)?;
        let inflight_after = session.inflight().saturating_add(1);
        if !session.models.iter().any(|m| m.model_id == model)
            || inflight_after > session.profile.max_concurrency
            || session
                .profile
                .max_concurrency
                .saturating_sub(inflight_after)
                < min_free_slots
        {
            return Err(DispatchError::NotEligible);
        }
        if !session.send(msg) {
            return Err(DispatchError::NotEligible);
        }
        session.active_jobs.insert(job_id.clone());

        let (chunk_tx, chunks) = mpsc::channel(JOB_CHUNK_BUFFER);
        let (terminal_tx, terminal) = oneshot::channel();
        inner.jobs.insert(
            key,
            ActiveJob {
                provider,
                session_id,
                chunk_tx,
                terminal_tx: Some(terminal_tx),
                next_seq: 0,
                last_chunk_seen: false,
                cancel_sent: false,
                output_before_cancel: None,
                output_bytes: 0,
                max_response_bytes: self.max_response_bytes,
                sealed,
            },
        );
        drop(inner);
        Ok(JobHandle {
            hub: Arc::clone(self),
            job_id,
            provider,
            session_id,
            chunks,
            terminal,
        })
    }

    /// Sends `job_cancel` for a job of `session_id`, once, unless the job already ended.
    pub(crate) fn cancel(&self, session_id: Bytes32, job_id: &str) {
        let mut inner = self.lock();
        cancel_locked(&mut inner, &job_key(session_id, job_id));
    }

    /// Gives up on a silent job: cancels it, cools the provider down and stops tracking it.
    pub(crate) fn abandon_hung(&self, session_id: Bytes32, job_id: &str) {
        let key = job_key(session_id, job_id);
        let mut inner = self.lock();
        cancel_locked(&mut inner, &key);
        if let Some(provider) = inner.jobs.get(&key).map(|j| j.provider) {
            self.cooldown_locked(&mut inner, &provider);
        }
        remove_job(&mut inner, &key, Tombstone::Abandoned);
    }

    fn release(&self, session_id: Bytes32, job_id: &str) {
        let key = job_key(session_id, job_id);
        let mut inner = self.lock();
        let Some(job) = inner.jobs.get(&key) else {
            return;
        };
        let state = if job.terminal_tx.is_none() {
            Tombstone::Finished
        } else {
            cancel_locked(&mut inner, &key);
            Tombstone::Abandoned
        };
        remove_job(&mut inner, &key, state);
    }

    fn issue_nonce(&self, nonce: Bytes32, session_id: Bytes32) {
        let now = Instant::now();
        let ttl = self.nonce_ttl;
        let mut inner = self.lock();
        inner
            .pending_nonces
            .retain(|_, (_, at)| now.duration_since(*at) <= ttl);
        inner.pending_nonces.insert(nonce, (session_id, now));
    }

    fn drop_nonce(&self, nonce: &Bytes32) {
        self.lock().pending_nonces.remove(nonce);
    }

    /// Checks a `register` and, if it is good, enters the session and returns the signed
    /// `register_ack` and the session's outbound queue.
    fn admit(
        &self,
        frame: &[u8],
        session_id: Bytes32,
        nonce: Bytes32,
    ) -> Result<Admitted, RegisterRefusal> {
        let msg = decode_register_frame(frame).map_err(|_| RegisterRefusal::Malformed)?;
        let WireMessage::Register {
            xwing_pubkey,
            session_id: claimed_session,
            nonce: claimed_nonce,
            provider,
            class_claim,
            profile,
            models,
            signature,
            hpke_pubkey,
            attestation,
        } = msg
        else {
            return Err(RegisterRefusal::NotRegister);
        };
        if claimed_session != session_id || claimed_nonce != nonce {
            return Err(RegisterRefusal::WrongSession);
        }

        // The nonce is spent by this attempt whatever its outcome.
        let issued = self.lock().pending_nonces.remove(&nonce);
        match issued {
            Some((sid, at)) if sid == session_id && at.elapsed() <= self.nonce_ttl => {}
            _ => return Err(RegisterRefusal::NonceSpent),
        }
        if provider == self.coordinator {
            return Err(RegisterRefusal::SameParty);
        }
        let auth = SessionAuth {
            session_id,
            nonce,
            provider,
            coordinator: self.coordinator,
            class_claim,
        };
        verify_session_auth(&self.domain, &auth, &signature)
            .map_err(|_| RegisterRefusal::BadSignature)?;
        check_profile(&profile, &models)?;
        let attested = self.check_attestation(
            provider,
            session_id,
            nonce,
            class_claim,
            hpke_pubkey,
            xwing_pubkey,
            attestation,
        )?;

        let mut inner = self.lock();
        let mut accepted_class = class_claim.min(self.class_ceiling);
        if attested.is_none() {
            accepted_class = accepted_class.min(PrivacyClass::P0);
        }
        if let Some(ceiling) = provider_ceiling(&inner, &provider) {
            accepted_class = accepted_class.min(ceiling);
        }
        let ack = SessionAck {
            session_id,
            nonce,
            provider,
            coordinator: self.coordinator,
            accepted_class,
        };
        let signature = self
            .key
            .sign_session_ack(&self.domain, &ack)
            .map_err(|_| RegisterRefusal::SameParty)?
            .to_bytes()
            .to_vec();
        let (session, outbound_rx, shutdown) =
            Session::with_attestation(accepted_class, models, profile, attested);
        inner.sessions.insert((provider, session_id), session);
        Ok(Admitted {
            provider,
            ack: WireMessage::RegisterAck {
                session_id,
                nonce,
                accepted_class,
                heartbeat_interval_secs: self.heartbeat_interval_secs,
                signature,
            },
            outbound_rx,
            shutdown,
        })
    }

    /// Verifies the attestation of a P1 claim when a policy is set.
    ///
    /// Returns the attested session for a P1 claim whose attestation verifies, and `None` for
    /// a P0 claim or for a P1 claim when no policy is set (the session is then capped at P0).
    /// A P1 claim whose attestation does not verify under a set policy is refused.
    #[allow(clippy::too_many_arguments)]
    fn check_attestation(
        &self,
        provider: Address,
        session_id: Bytes32,
        nonce: Bytes32,
        class_claim: PrivacyClass,
        hpke_pubkey: Option<Bytes32>,
        xwing_pubkey: Option<Vec<u8>>,
        attestation: Option<Box<AttestationBundle>>,
    ) -> Result<Option<AttestedSession>, RegisterRefusal> {
        if class_claim != PrivacyClass::P1 {
            return Ok(None);
        }
        let Some(policy) = &self.attestation_policy else {
            return Ok(None);
        };
        // The wire decoder refuses a P1 claim without both; refuse it here too.
        let (Some(hpke_pubkey), Some(bundle)) = (hpke_pubkey, attestation) else {
            return Err(RegisterRefusal::BadAttestation);
        };
        let binding = P1Binding {
            xwing_pubkey_hash: xwing_pubkey.as_deref().map(flotilla_protocol::sha256),
            provider,
            hpke_pubkey,
            session_id,
            session_nonce: nonce,
        };
        let now = unix_now();
        if let Err(e) = flotilla_protocol::attestation::verify_with_diagnostics(
            &bundle,
            policy,
            &binding,
            now,
            |vendor, index| tracing::warn!(?vendor, index, "ignored invalid CRL staple"),
        ) {
            tracing::info!(
                provider = %hex::encode(provider),
                error = %e,
                "refused a P1 attestation"
            );
            return Err(RegisterRefusal::BadAttestation);
        }
        let Some(expires_at) = attestation_expiry(&bundle, policy) else {
            tracing::info!(
                provider = %hex::encode(provider),
                "refused a P1 attestation whose validity end cannot be read"
            );
            return Err(RegisterRefusal::BadAttestation);
        };
        Ok(Some(AttestedSession {
            xwing_pubkey,
            hpke_pubkey,
            session_nonce: nonce,
            attestation: Arc::from(bundle),
            expires_at,
        }))
    }

    fn remove_session(&self, provider: Address, session_id: Bytes32) {
        let mut inner = self.lock();
        let Some(session) = inner.sessions.remove(&(provider, session_id)) else {
            return;
        };
        for job_id in session.active_jobs {
            if let Some(job) = inner.jobs.get_mut(&(session_id, job_id)) {
                if let Some(tx) = job.terminal_tx.take() {
                    let _ = tx.send(Terminal::Disconnected);
                }
            }
        }
    }

    fn idle_for(&self, provider: Address, session_id: Bytes32) -> Option<Duration> {
        self.lock()
            .sessions
            .get(&(provider, session_id))
            .map(|s| s.last_seen.elapsed())
    }

    /// Applies one frame from a live session.
    fn on_message(
        &self,
        provider: Address,
        session_id: Bytes32,
        msg: WireMessage,
    ) -> Result<(), SessionFault> {
        let mut inner = self.lock();
        let Some(session) = inner.sessions.get_mut(&(provider, session_id)) else {
            return Err(SessionFault("the session is gone"));
        };
        session.last_seen = Instant::now();
        match msg {
            WireMessage::Heartbeat(beat) => {
                session.heartbeat = beat;
                Ok(())
            }
            WireMessage::JobChunk {
                job_id,
                seq,
                delta_content,
                finish_reason,
                last,
                logprobs,
                sealed_chunk,
            } => {
                self.on_chunk(
                    &mut inner,
                    provider,
                    session_id,
                    &job_id,
                    seq,
                    Chunk {
                        delta_content,
                        finish_reason,
                        logprobs,
                        last,
                        sealed_chunk,
                    },
                    last,
                );
                Ok(())
            }
            WireMessage::JobDone {
                job_id,
                receipt,
                provider_signature,
            } => {
                let output_bytes = inner
                    .jobs
                    .get(&job_key(session_id, &job_id))
                    .map_or(0, |j| j.output_bytes);
                self.on_terminal(
                    &mut inner,
                    provider,
                    session_id,
                    &job_id,
                    Terminal::Done {
                        receipt: Box::new(receipt),
                        provider_signature,
                        output_bytes,
                    },
                );
                Ok(())
            }
            WireMessage::JobFailed { job_id, reason } => {
                self.on_terminal(
                    &mut inner,
                    provider,
                    session_id,
                    &job_id,
                    Terminal::Failed(reason),
                );
                Ok(())
            }
            WireMessage::ServerHello { .. }
            | WireMessage::Register { .. }
            | WireMessage::RegisterAck { .. }
            | WireMessage::JobDispatch { .. }
            | WireMessage::JobCancel { .. } => {
                Err(SessionFault("a provider may not send this message"))
            }
        }
    }

    /// Checks that a frame about `key` comes from the session that runs it. Returns `false`
    /// (after any cooldown) when the frame must be dropped.
    fn owns_job(&self, inner: &mut Inner, provider: Address, key: &JobKey) -> bool {
        // The key carries the sending session, so a job of another session is never found.
        if inner.jobs.get(key).is_some_and(|j| j.provider == provider) {
            return true;
        }
        let abandoned = matches!(
            tombstone(inner, key),
            Some((p, Tombstone::Abandoned)) if p == provider
        );
        if !abandoned {
            // A frame after the terminal (rule 1), or for a job never dispatched here.
            self.cooldown_locked(inner, &provider);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn on_chunk(
        &self,
        inner: &mut Inner,
        provider: Address,
        session_id: Bytes32,
        job_id: &str,
        seq: u64,
        chunk: Chunk,
        last: bool,
    ) {
        let key = job_key(session_id, job_id);
        if !self.owns_job(inner, provider, &key) {
            return;
        }
        let job = inner.jobs.get_mut(&key).expect("owned job exists");
        if job.terminal_tx.is_none() {
            // A chunk after the terminal.
            self.cooldown_locked(inner, &provider);
            return;
        }
        if job.last_chunk_seen || seq != job.next_seq {
            self.fail_job(inner, &key, "chunks out of order");
            return;
        }
        let len = match (&chunk.sealed_chunk, job.sealed) {
            (Some(sealed), true) => match sealed_plaintext_bound(sealed, seq, last) {
                Some(len) => len,
                None => {
                    self.fail_job(inner, &key, "a sealed chunk is malformed");
                    return;
                }
            },
            (None, false) => chunk.delta_content.len() as u64,
            (None, true) => {
                self.fail_job(inner, &key, "a plaintext chunk on a sealed job");
                return;
            }
            (Some(_), false) => {
                self.fail_job(inner, &key, "a sealed chunk on a plaintext job");
                return;
            }
        };
        // The limit is checked before the chunk is queued, so the hub never buffers output
        // above it.
        if job.output_bytes.saturating_add(len) > job.max_response_bytes {
            self.end_job(inner, &key, Terminal::TooLarge);
            return;
        }
        job.next_seq += 1;
        job.last_chunk_seen = last;
        match job.chunk_tx.try_send(chunk) {
            Ok(()) => {
                job.output_bytes = job.output_bytes.saturating_add(len);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // The consumer cannot keep up, so the output would be incomplete. End the job
                // as truncated, without blaming the provider. Its late frames are ignored.
                cancel_locked(inner, &key);
                if let Some(tx) = inner.jobs.get_mut(&key).and_then(|j| j.terminal_tx.take()) {
                    let _ = tx.send(Terminal::Truncated);
                }
                remove_job(inner, &key, Tombstone::Abandoned);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                cancel_locked(inner, &key);
            }
        }
    }

    fn on_terminal(
        &self,
        inner: &mut Inner,
        provider: Address,
        session_id: Bytes32,
        job_id: &str,
        terminal: Terminal,
    ) {
        let key = job_key(session_id, job_id);
        if !self.owns_job(inner, provider, &key) {
            return;
        }
        let job = inner.jobs.get_mut(&key).expect("owned job exists");
        if job.terminal_tx.is_none() {
            // Rule 1: a second terminal for one job.
            self.cooldown_locked(inner, &provider);
            return;
        }
        if matches!(terminal, Terminal::Done { .. }) {
            // Only output streamed before the cancel can make a cancelled job billable.
            if job.cancel_sent && job.output_before_cancel != Some(true) {
                self.fail_job(
                    inner,
                    &key,
                    "a job cancelled before any output reported done",
                );
                return;
            }
            if job.sealed && !job.last_chunk_seen {
                self.fail_job(
                    inner,
                    &key,
                    "a sealed job reported done before its last chunk",
                );
                return;
            }
        }
        let false_cancel =
            matches!(terminal, Terminal::Failed(JobFailedReason::Cancelled)) && job.next_seq > 0;
        if let Some(tx) = job.terminal_tx.take() {
            let _ = tx.send(terminal);
        }
        if let Some(s) = inner.sessions.get_mut(&(provider, session_id)) {
            s.active_jobs.remove(job_id);
        }
        if false_cancel {
            // `cancelled` means the job produced no output, but this one streamed chunks.
            self.cooldown_locked(inner, &provider);
        }
    }

    /// Ends a job because its provider broke the job protocol.
    fn fail_job(&self, inner: &mut Inner, key: &JobKey, why: &'static str) {
        self.end_job(inner, key, Terminal::Violation(why));
    }

    /// Cancels a job, ends it with `terminal` and cools its provider down. Later frames for
    /// the job are faults.
    fn end_job(&self, inner: &mut Inner, key: &JobKey, terminal: Terminal) {
        cancel_locked(inner, key);
        let Some(job) = inner.jobs.get_mut(key) else {
            return;
        };
        let provider = job.provider;
        let session_id = job.session_id;
        if let Some(tx) = job.terminal_tx.take() {
            let _ = tx.send(terminal);
        }
        if let Some(s) = inner.sessions.get_mut(&(provider, session_id)) {
            s.active_jobs.remove(&key.1);
        }
        self.cooldown_locked(inner, &provider);
    }
}

#[cfg(test)]
impl Hub {
    /// Enters a session without a WebSocket, for in-process tests.
    pub(crate) fn attach_test_session(
        &self,
        provider: Address,
        accepted_class: PrivacyClass,
        profile: CapabilityProfile,
        models: Vec<ModelSpec>,
    ) -> (Bytes32, mpsc::Receiver<WireMessage>) {
        let session_id = random_bytes32();
        // The same class cap as a real registration without an attestation.
        let accepted_class = accepted_class.min(self.class_ceiling).min(PrivacyClass::P0);
        let (session, rx, _) = Session::new(accepted_class, models, profile);
        self.lock().sessions.insert((provider, session_id), session);
        (session_id, rx)
    }

    /// Runs one `register` through the real admission path, without a WebSocket. `build` gets
    /// the session identifier and nonce a `server_hello` would carry and returns the frame.
    pub(crate) fn register_test_session(
        &self,
        build: impl FnOnce(Bytes32, Bytes32) -> Vec<u8>,
    ) -> Result<(Bytes32, PrivacyClass, mpsc::Receiver<WireMessage>), RegisterRefusal> {
        let session_id = random_bytes32();
        let nonce = random_bytes32();
        self.issue_nonce(nonce, session_id);
        let frame = build(session_id, nonce);
        let admitted = self.admit(&frame, session_id, nonce)?;
        let WireMessage::RegisterAck { accepted_class, .. } = admitted.ack else {
            unreachable!("admit returns a register_ack");
        };
        Ok((session_id, accepted_class, admitted.outbound_rx))
    }

    /// Applies a frame as if it came over the session's WebSocket, encoding and decoding it
    /// first. Returns `false` if the frame would end the session.
    pub(crate) fn feed_test_frame(
        &self,
        provider: Address,
        session_id: Bytes32,
        msg: &WireMessage,
    ) -> bool {
        let bytes = encode_frame(msg).expect("a test frame encodes");
        let msg = decode_frame(&bytes).expect("a test frame decodes");
        self.on_message(provider, session_id, msg).is_ok()
    }

    /// Ends a session as if its WebSocket closed.
    pub(crate) fn detach_test_session(&self, provider: Address, session_id: Bytes32) {
        self.remove_session(provider, session_id);
    }
}

struct Admitted {
    provider: Address,
    ack: WireMessage,
    outbound_rx: mpsc::Receiver<WireMessage>,
    shutdown: Arc<Notify>,
}

/// The free slots of a session beyond those any job is using.
pub(crate) fn free_slots(s: &ProviderSnapshot) -> u32 {
    s.profile
        .max_concurrency
        .saturating_sub(s.heartbeat.inflight_jobs)
}

/// Whether a session can take a batch job for `model` at `class` and keep more than
/// `headroom` free slots.
pub(crate) fn batch_eligible(
    s: &ProviderSnapshot,
    model: &ModelId,
    class: PrivacyClass,
    headroom: u32,
) -> bool {
    !s.cooldown_active
        && s.accepted_class >= class
        && s.models.iter().any(|m| &m.model_id == model)
        && free_slots(s) > headroom
}

fn cooling(inner: &Inner, provider: &Address, now: Instant) -> bool {
    inner
        .cooldowns
        .get(provider)
        .is_some_and(|until| *until > now)
}

fn provider_ceiling(inner: &Inner, provider: &Address) -> Option<PrivacyClass> {
    inner
        .sessions
        .iter()
        .filter(|((p, _), _)| p == provider)
        .map(|(_, s)| s.accepted_class)
        .min()
}

/// The lowest accepted class of every provider with a live session, in one pass.
fn provider_ceilings(inner: &Inner) -> HashMap<Address, PrivacyClass> {
    let mut ceilings: HashMap<Address, PrivacyClass> = HashMap::new();
    for ((provider, _), s) in &inner.sessions {
        ceilings
            .entry(*provider)
            .and_modify(|c| *c = (*c).min(s.accepted_class))
            .or_insert(s.accepted_class);
    }
    ceilings
}

/// The tombstone of a finished job, if it is still within [`TOMBSTONE_TTL`]. An expired
/// tombstone is removed here.
fn tombstone(inner: &mut Inner, key: &JobKey) -> Option<(Address, Tombstone)> {
    let (provider, state, at) = *inner.tombstones.get(key)?;
    if at.elapsed() > TOMBSTONE_TTL {
        inner.tombstones.remove(key);
        return None;
    }
    Some((provider, state))
}

fn cancel_locked(inner: &mut Inner, key: &JobKey) {
    let Some(job) = inner.jobs.get_mut(key) else {
        return;
    };
    if job.cancel_sent || job.terminal_tx.is_none() {
        return;
    }
    job.cancel_sent = true;
    job.output_before_cancel = Some(job.next_seq > 0);
    if let Some(s) = inner.sessions.get(&(job.provider, job.session_id)) {
        // A full queue closes the session, which ends the job as well.
        s.send(WireMessage::JobCancel {
            job_id: key.1.clone(),
        });
    }
}

fn remove_job(inner: &mut Inner, key: &JobKey, state: Tombstone) {
    let Some(job) = inner.jobs.remove(key) else {
        return;
    };
    if let Some(s) = inner.sessions.get_mut(&(job.provider, job.session_id)) {
        s.active_jobs.remove(&key.1);
    }
    let now = Instant::now();
    inner
        .tombstones
        .retain(|_, (_, _, at)| now.duration_since(*at) <= TOMBSTONE_TTL);
    inner
        .tombstones
        .insert(key.clone(), (job.provider, state, now));
}

/// The earliest `notAfter` across the AMD and NVIDIA chains of a verified bundle, in seconds
/// since the Unix epoch.
///
/// The value is read from the certificates, then checked against the chain verifier: at one
/// second later, at least one chain must fail. So the value is never later than the time the
/// verifier stops accepting the bundle. `None` if a certificate cannot be read or the check
/// fails.
fn attestation_expiry(bundle: &AttestationBundle, policy: &AttestationPolicy) -> Option<u64> {
    let expires_at = bundle
        .sev_cert_chain
        .iter()
        .chain(&bundle.gpu_cert_chain)
        .map(|der| cert_not_after(der))
        .try_fold(u64::MAX, |min, t| t.map(|t| min.min(t)))?;
    let after = expires_at.checked_add(1)?;
    let sev_ends = verify_cert_chain(&bundle.sev_cert_chain, &policy.amd_ark_roots_der, after);
    let ends = sev_ends.is_err()
        || verify_cert_chain(&bundle.gpu_cert_chain, &policy.nvidia_roots_der, after).is_err();
    ends.then_some(expires_at)
}

/// The `notAfter` of one DER X.509 v3 certificate, in seconds since the Unix epoch.
fn cert_not_after(der: &[u8]) -> Option<u64> {
    use der::asn1::{AnyRef, GeneralizedTime, UtcTime};
    use der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    fn sequence(any: AnyRef<'_>) -> Option<AnyRef<'_>> {
        (any.tag() == Tag::Sequence).then_some(any)
    }
    let cert = sequence(AnyRef::from_der(der).ok()?)?;
    let mut c = SliceReader::new(cert.value()).ok()?;
    let tbs = sequence(c.decode::<AnyRef<'_>>().ok()?)?;
    let mut t = SliceReader::new(tbs.value()).ok()?;
    // The version, the serialNumber, the signature algorithm and the issuer come first.
    for _ in 0..4 {
        t.decode::<AnyRef<'_>>().ok()?;
    }
    let validity = sequence(t.decode::<AnyRef<'_>>().ok()?)?;
    let mut v = SliceReader::new(validity.value()).ok()?;
    v.decode::<AnyRef<'_>>().ok()?;
    let not_after = v.decode::<AnyRef<'_>>().ok()?;
    let since_epoch = match not_after.tag() {
        Tag::UtcTime => not_after.decode_as::<UtcTime>().ok()?.to_unix_duration(),
        Tag::GeneralizedTime => not_after
            .decode_as::<GeneralizedTime>()
            .ok()?
            .to_unix_duration(),
        _ => return None,
    };
    Some(since_epoch.as_secs())
}

fn check_profile(profile: &CapabilityProfile, models: &[ModelSpec]) -> Result<(), RegisterRefusal> {
    if profile.max_concurrency == 0 || profile.max_concurrency > MAX_SESSION_CONCURRENCY {
        return Err(RegisterRefusal::BadProfile);
    }
    if models.is_empty() || models.len() > MAX_MODELS_PER_SESSION {
        return Err(RegisterRefusal::BadProfile);
    }
    let distinct: HashSet<&ModelId> = models.iter().map(|m| &m.model_id).collect();
    if distinct.len() != models.len() {
        return Err(RegisterRefusal::BadProfile);
    }
    Ok(())
}

/// What a dispatch must pass under the hub lock.
struct DispatchCheck {
    job_id: String,
    model: ModelId,
    class: PrivacyClass,
    min_free_slots: u32,
    sealed: bool,
}

/// The most plaintext bytes a sealed chunk can carry: its decoded size less the tag and the
/// length field. `None` if the chunk does not decode.
pub(crate) fn sealed_plaintext_bound(chunk: &SealedChunkWire, seq: u64, last: bool) -> Option<u64> {
    let sealed = chunk.to_sealed(seq, last).ok()?;
    let len = sealed
        .ciphertext
        .len()
        .checked_sub(TAG_BYTES + LENGTH_PREFIX_BYTES)?;
    u64::try_from(len).ok()
}

/// A fresh random 32-byte value from the thread's cryptographic generator.
fn random_bytes32() -> Bytes32 {
    rand::random()
}

/// A fresh job identifier.
pub(crate) fn new_job_id() -> String {
    let id = uuid::Uuid::new_v4().to_string();
    debug_assert!(id.len() <= MAX_JOB_ID_BYTES);
    id
}

/// Writes one message, or fails if the peer does not take it within [`WS_WRITE_TIMEOUT`].
async fn write(socket: &mut WebSocket, msg: Message) -> Result<(), ()> {
    match tokio::time::timeout(WS_WRITE_TIMEOUT, socket.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn send_frame(socket: &mut WebSocket, msg: &WireMessage) -> Result<(), ()> {
    let bytes = encode_frame(msg).map_err(|_| ())?;
    let text = String::from_utf8(bytes).map_err(|_| ())?;
    write(socket, Message::Text(text)).await
}

async fn close(socket: &mut WebSocket, reason: &str) {
    let _ = write(
        socket,
        Message::Close(Some(CloseFrame {
            code: CLOSE_POLICY,
            reason: reason.to_owned().into(),
        })),
    )
    .await;
}

/// Reads the next data frame, skipping control frames. `None` when the connection ends.
async fn next_data(socket: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match socket.recv().await? {
            Ok(Message::Text(t)) => return Some(t.into_bytes()),
            Ok(Message::Binary(b)) => return Some(b),
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            Ok(Message::Close(_)) | Err(_) => return None,
        }
    }
}

/// Registration has a tighter decoder limit than subsequent provider messages.
pub(crate) async fn ws_provider(
    ws: WebSocketUpgrade,
    State(state): State<CoordinatorState>,
) -> Response {
    let hub = Arc::clone(state.hub());
    ws.max_message_size(MAX_WIRE_FRAME_BYTES)
        .max_frame_size(MAX_WIRE_FRAME_BYTES)
        .on_upgrade(move |socket| serve_session(hub, socket))
}

// A blocking admission can finish after its waiting socket task has been cancelled.
struct LiveSession(Arc<Hub>, Address, Bytes32);

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.0.remove_session(self.1, self.2);
    }
}

/// Runs one provider connection from `server_hello` to close.
pub(crate) async fn serve_session(hub: Arc<Hub>, mut socket: WebSocket) {
    // Never queue unauthenticated frames while waiting for capacity.
    let Ok(permit) = hub.handshakes.clone().try_acquire_owned() else {
        return;
    };
    let session_id = random_bytes32();
    let nonce = random_bytes32();
    hub.issue_nonce(nonce, session_id);
    let hello = WireMessage::ServerHello {
        session_id,
        nonce,
        coordinator: hub.coordinator,
        chain_id: hub.domain.chain_id,
        verifying_contract: hub.domain.verifying_contract,
        issued_at: unix_now(),
    };
    if send_frame(&mut socket, &hello).await.is_err() {
        hub.drop_nonce(&nonce);
        return;
    }

    let admitted = match tokio::time::timeout(hub.nonce_ttl, next_data(&mut socket)).await {
        Err(_) => Err(RegisterRefusal::Timeout),
        Ok(None) => {
            hub.drop_nonce(&nonce);
            return;
        }
        Ok(Some(frame)) => {
            let worker = Arc::clone(&hub);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let admitted = worker.admit(&frame, session_id, nonce)?;
                Ok((LiveSession(worker, admitted.provider, session_id), admitted))
            })
            .await
            .unwrap_or(Err(RegisterRefusal::Malformed))
        }
    };
    let (session, admitted) = match admitted {
        Ok(a) => a,
        Err(refusal) => {
            hub.drop_nonce(&nonce);
            tracing::info!(%refusal, "refused a provider registration");
            close(&mut socket, &refusal.to_string()).await;
            return;
        }
    };
    let provider = admitted.provider;
    tracing::info!(provider = %hex::encode(provider), "provider session registered");

    if send_frame(&mut socket, &admitted.ack).await.is_ok() {
        run_session(
            &hub,
            &mut socket,
            provider,
            session_id,
            admitted.outbound_rx,
            &admitted.shutdown,
        )
        .await;
    }
    drop(session);
    tracing::info!(provider = %hex::encode(provider), "provider session closed");
}

async fn run_session(
    hub: &Hub,
    socket: &mut WebSocket,
    provider: Address,
    session_id: Bytes32,
    mut outbound_rx: mpsc::Receiver<WireMessage>,
    shutdown: &Notify,
) {
    let check_every = (hub.session_idle_timeout / 4).max(Duration::from_millis(50));
    let mut idle_check = tokio::time::interval(check_every);
    idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            frame = socket.recv() => {
                let bytes = match frame {
                    Some(Ok(Message::Text(t))) => t.into_bytes(),
                    Some(Ok(Message::Binary(b))) => b,
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                };
                let fault = match decode_frame_with_limit(&bytes, MAX_WIRE_FRAME_BYTES) {
                    Ok(msg) => hub.on_message(provider, session_id, msg).err(),
                    Err(_) => Some(SessionFault("a frame is malformed")),
                };
                if let Some(SessionFault(why)) = fault {
                    tracing::warn!(provider = %hex::encode(provider), why, "closing a provider session");
                    hub.cooldown(&provider);
                    close(socket, why).await;
                    return;
                }
            }
            out = outbound_rx.recv() => {
                let Some(msg) = out else { return };
                if send_frame(socket, &msg).await.is_err() {
                    return;
                }
            }
            _ = shutdown.notified() => {
                tracing::warn!(provider = %hex::encode(provider), "closing a provider session that stopped reading");
                return;
            }
            _ = idle_check.tick() => {
                match hub.idle_for(provider, session_id) {
                    Some(idle) if idle <= hub.session_idle_timeout => {}
                    _ => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        let mut b = [0u8; 32];
        b[31] = n;
        SigningKey::from_bytes(&b).unwrap()
    }

    fn hub(max: PrivacyClass) -> Arc<Hub> {
        let config = CoordinatorConfig {
            max_accepted_class: max,
            ..CoordinatorConfig::default()
        };
        Arc::new(Hub::new(&config, Arc::new(key(1))))
    }

    fn register_frame(
        hub: &Hub,
        provider: &SigningKey,
        session_id: Bytes32,
        nonce: Bytes32,
        class: PrivacyClass,
    ) -> Vec<u8> {
        let auth = SessionAuth {
            session_id,
            nonce,
            provider: provider.address(),
            coordinator: hub.coordinator,
            class_claim: class,
        };
        let signature = provider
            .sign_session_auth(&hub.domain, &auth)
            .unwrap()
            .to_bytes()
            .to_vec();
        // A P1 claim must carry a job key and an attestation to be a valid frame.
        let p1 = (class == PrivacyClass::P1).then(|| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            flotilla_protocol::attestation::test_pki::TestAttestation::new(
                flotilla_protocol::P1Binding {
                    xwing_pubkey_hash: None,
                    provider: provider.address(),
                    hpke_pubkey: [0x6b; 32],
                    session_id,
                    session_nonce: nonce,
                },
                now,
            )
        });
        encode_frame(&WireMessage::Register {
            xwing_pubkey: None,
            session_id,
            nonce,
            provider: provider.address(),
            class_claim: class,
            profile: CapabilityProfile {
                max_concurrency: 2,
                vram_mb: 8192,
                est_prefill_tps: 500.0,
                est_decode_tps: 50.0,
            },
            models: vec![ModelSpec {
                model_id: ModelId::new("m-1").unwrap(),
                context_window: 4096,
            }],
            signature,
            hpke_pubkey: p1.as_ref().map(|t| t.binding.hpke_pubkey),
            attestation: p1.map(|t| Box::new(t.bundle)),
        })
        .unwrap()
    }

    fn admit(hub: &Arc<Hub>, provider: &SigningKey, class: PrivacyClass) -> (Bytes32, Admitted) {
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        let frame = register_frame(hub, provider, sid, nonce, class);
        (sid, hub.admit(&frame, sid, nonce).unwrap())
    }

    fn accepted(a: &Admitted) -> PrivacyClass {
        match &a.ack {
            WireMessage::RegisterAck { accepted_class, .. } => *accepted_class,
            other => panic!("not an ack: {other:?}"),
        }
    }

    #[test]
    fn the_ack_is_signed_by_the_coordinator() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, a) = admit(&hub, &p, PrivacyClass::P0);
        let WireMessage::RegisterAck {
            nonce,
            accepted_class,
            signature,
            ..
        } = &a.ack
        else {
            panic!()
        };
        let ack = SessionAck {
            session_id: sid,
            nonce: *nonce,
            provider: p.address(),
            coordinator: hub.coordinator,
            accepted_class: *accepted_class,
        };
        flotilla_protocol::verify_session_ack(&hub.domain, &ack, signature).unwrap();
    }

    #[test]
    fn a_nonce_admits_once() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        let frame = register_frame(&hub, &p, sid, nonce, PrivacyClass::P0);
        assert!(hub.admit(&frame, sid, nonce).is_ok());
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::NonceSpent)
        );
    }

    #[test]
    fn an_expired_nonce_is_refused() {
        let config = CoordinatorConfig {
            nonce_ttl: Duration::from_millis(1),
            ..CoordinatorConfig::default()
        };
        let hub = Arc::new(Hub::new(&config, Arc::new(key(1))));
        let p = key(5);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        std::thread::sleep(Duration::from_millis(10));
        let frame = register_frame(&hub, &p, sid, nonce, PrivacyClass::P0);
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::NonceSpent)
        );
        assert_eq!(hub.session_count(), 0);
    }

    #[test]
    fn refuses_a_signature_by_another_key() {
        let hub = hub(PrivacyClass::P0);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        let mut msg =
            decode_frame(&register_frame(&hub, &key(5), sid, nonce, PrivacyClass::P0)).unwrap();
        if let WireMessage::Register { provider, .. } = &mut msg {
            *provider = key(6).address();
        }
        let frame = encode_frame(&msg).unwrap();
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::BadSignature)
        );
        assert_eq!(hub.session_count(), 0);
    }

    #[test]
    fn refuses_the_coordinator_as_provider() {
        let hub = hub(PrivacyClass::P0);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        // The coordinator key cannot sign such a record, so forge the frame by hand.
        let mut msg =
            decode_frame(&register_frame(&hub, &key(5), sid, nonce, PrivacyClass::P0)).unwrap();
        if let WireMessage::Register { provider, .. } = &mut msg {
            *provider = hub.coordinator;
        }
        let frame = encode_frame(&msg).unwrap();
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::SameParty)
        );
    }

    #[test]
    fn refuses_another_sessions_nonce() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid_a, nonce_a) = (random_bytes32(), random_bytes32());
        let (sid_b, nonce_b) = (random_bytes32(), random_bytes32());
        hub.issue_nonce(nonce_a, sid_a);
        hub.issue_nonce(nonce_b, sid_b);
        let frame = register_frame(&hub, &p, sid_a, nonce_a, PrivacyClass::P0);
        assert_eq!(
            hub.admit(&frame, sid_b, nonce_b).err(),
            Some(RegisterRefusal::WrongSession)
        );
    }

    #[test]
    fn the_class_is_capped_by_the_coordinator_ceiling() {
        let hub = hub(PrivacyClass::P0);
        let (_, a) = admit(&hub, &key(5), PrivacyClass::P1);
        assert_eq!(accepted(&a), PrivacyClass::P0);
    }

    #[test]
    fn a_p1_claim_is_accepted_at_p0_even_under_a_p1_ceiling() {
        // `CoordinatorConfig::validate` refuses this ceiling; the hub caps it on its own too.
        let hub = hub(PrivacyClass::P1);
        let p = key(5);
        let (_, a) = admit(&hub, &p, PrivacyClass::P1);
        assert_eq!(accepted(&a), PrivacyClass::P0);
        assert_eq!(hub.effective_class(&p.address()), Some(PrivacyClass::P0));
        assert!(hub
            .snapshots()
            .iter()
            .all(|s| s.accepted_class == PrivacyClass::P0));
    }

    fn insert_raw_session(hub: &Hub, provider: Address, class: PrivacyClass) -> Bytes32 {
        let sid = random_bytes32();
        let (session, _rx, _) = Session::new(
            class,
            vec![ModelSpec {
                model_id: ModelId::new("m-1").unwrap(),
                context_window: 1,
            }],
            CapabilityProfile {
                max_concurrency: 1,
                vram_mb: 0,
                est_prefill_tps: 1.0,
                est_decode_tps: 1.0,
            },
        );
        hub.lock().sessions.insert((provider, sid), session);
        sid
    }

    #[test]
    fn snapshots_use_the_lowest_class_of_each_provider() {
        // Raw sessions bypass the class cap, to exercise the per-provider minimum.
        let hub = hub(PrivacyClass::P0);
        let (p, q) = (key(5).address(), key(6).address());
        insert_raw_session(&hub, p, PrivacyClass::P1);
        insert_raw_session(&hub, p, PrivacyClass::P0);
        insert_raw_session(&hub, q, PrivacyClass::P1);
        insert_raw_session(&hub, q, PrivacyClass::P1);
        let snaps = hub.snapshots();
        assert_eq!(snaps.len(), 4);
        for s in snaps {
            let want = if s.provider == p {
                PrivacyClass::P0
            } else {
                PrivacyClass::P1
            };
            assert_eq!(s.accepted_class, want);
        }
    }

    #[test]
    fn refuses_bad_profiles() {
        let m = |id: &str| ModelSpec {
            model_id: ModelId::new(id).unwrap(),
            context_window: 1,
        };
        let profile = |c| CapabilityProfile {
            max_concurrency: c,
            vram_mb: 0,
            est_prefill_tps: 1.0,
            est_decode_tps: 1.0,
        };
        assert!(check_profile(&profile(1), &[m("a")]).is_ok());
        assert!(check_profile(&profile(0), &[m("a")]).is_err());
        assert!(check_profile(&profile(1), &[]).is_err());
        assert!(check_profile(&profile(1), &[m("a"), m("a")]).is_err());
    }

    fn job(model: &str, class: PrivacyClass) -> Dispatch {
        Dispatch {
            job_id: new_job_id(),
            epoch: 1,
            consumer_id: "c".into(),
            job_hash: [7; 32],
            model: ModelId::new(model).unwrap(),
            privacy_class: class,
            prompt_json: "{}".into(),
            max_tokens: None,
            stream: true,
        }
    }

    fn dispatch(hub: &Arc<Hub>, provider: Address, sid: Bytes32) -> JobHandle {
        hub.dispatch(provider, sid, job("m-1", PrivacyClass::P0))
            .unwrap()
    }

    fn try_dispatch(
        hub: &Arc<Hub>,
        provider: Address,
        sid: Bytes32,
        d: Dispatch,
    ) -> Result<(), DispatchError> {
        hub.dispatch(provider, sid, d).map(drop)
    }

    #[test]
    fn dispatch_checks_eligibility_under_the_lock() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let addr = p.address();
        assert_eq!(
            try_dispatch(&hub, addr, sid, job("m-2", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
        // A plaintext dispatch never runs above P0.
        assert_eq!(
            try_dispatch(&hub, addr, sid, job("m-1", PrivacyClass::P1)),
            Err(DispatchError::NotEligible)
        );
        // A sealed dispatch needs an attested P1 session; this one is P0.
        assert_eq!(
            hub.dispatch_sealed_job(addr, sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        assert_eq!(
            try_dispatch(&hub, addr, random_bytes32(), job("m-1", PrivacyClass::P0)),
            Err(DispatchError::SessionGone)
        );

        // The session allows two jobs at once.
        let one = dispatch(&hub, addr, sid);
        let two = dispatch(&hub, addr, sid);
        assert_eq!(
            try_dispatch(&hub, addr, sid, job("m-1", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
        assert_eq!(hub.jobs_in_flight(), 2);
        drop(one);
        assert!(try_dispatch(&hub, addr, sid, job("m-1", PrivacyClass::P0)).is_ok());

        hub.cooldown(&addr);
        drop(two);
        assert_eq!(
            try_dispatch(&hub, addr, sid, job("m-1", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
    }

    #[test]
    fn dispatch_counts_the_providers_reported_jobs() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let beat = Heartbeat {
            inflight_jobs: 2,
            ..Heartbeat::default()
        };
        hub.on_message(p.address(), sid, WireMessage::Heartbeat(beat))
            .unwrap();
        assert_eq!(
            try_dispatch(&hub, p.address(), sid, job("m-1", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
    }

    #[test]
    fn a_full_outbound_queue_refuses_the_dispatch_and_closes_the_session() {
        use futures_util::FutureExt as _;
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, a) = admit(&hub, &p, PrivacyClass::P0);
        {
            let inner = hub.lock();
            let session = &inner.sessions[&(p.address(), sid)];
            for _ in 0..SESSION_OUTBOUND_BUFFER {
                session
                    .outbound
                    .try_send(WireMessage::Heartbeat(Heartbeat::default()))
                    .unwrap();
            }
        }
        assert_eq!(
            try_dispatch(&hub, p.address(), sid, job("m-1", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
        assert_eq!(hub.jobs_in_flight(), 0);
        assert!(a.shutdown.notified().now_or_never().is_some());
    }

    fn chunk(job_id: &str, seq: u64, text: &str, last: bool) -> WireMessage {
        WireMessage::JobChunk {
            job_id: job_id.into(),
            seq,
            delta_content: text.into(),
            finish_reason: None,
            last,
            logprobs: None,
            sealed_chunk: None,
        }
    }

    #[test]
    fn a_second_terminal_cools_the_provider_down() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobDispatch { .. })
        ));
        let failed = |r| WireMessage::JobFailed {
            job_id: job.job_id.clone(),
            reason: r,
        };
        hub.on_message(p.address(), sid, failed(JobFailedReason::RunFailed))
            .unwrap();
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Failed(JobFailedReason::RunFailed)
        );
        assert!(!hub.is_cooling_down(&p.address()));

        hub.on_message(p.address(), sid, failed(JobFailedReason::Cancelled))
            .unwrap();
        assert!(hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn a_terminal_after_release_still_counts_as_second() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let job = dispatch(&hub, p.address(), sid);
        let id = job.job_id.clone();
        let failed = WireMessage::JobFailed {
            job_id: id.clone(),
            reason: JobFailedReason::RunFailed,
        };
        hub.on_message(p.address(), sid, failed.clone()).unwrap();
        drop(job);
        assert_eq!(hub.jobs_in_flight(), 0);
        hub.on_message(p.address(), sid, failed).unwrap();
        assert!(hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn chunks_must_count_up_from_zero() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        let _ = a.outbound_rx.try_recv();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "ab", false))
            .unwrap();
        assert_eq!(job.chunks.try_recv().unwrap().delta_content, "ab");
        hub.on_message(p.address(), sid, chunk(&job.job_id, 2, "cd", false))
            .unwrap();
        assert!(matches!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation(_)
        ));
        assert!(hub.is_cooling_down(&p.address()));
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
    }

    #[test]
    fn the_hub_counts_streamed_bytes() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "hello", false))
            .unwrap();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 1, " world", true))
            .unwrap();
        let other = key(8);
        let receipt = Receipt {
            epoch: 1,
            job_hash: [7; 32],
            model_id: ModelId::new("m-1").unwrap(),
            privacy_class: PrivacyClass::P0,
            input_tokens: 1,
            output_tokens: 2,
            provider: p.address(),
            consumer_id: "c".into(),
            coordinator: other.address(),
            started_at: 1,
            completed_at: 2,
        };
        hub.on_message(
            p.address(),
            sid,
            WireMessage::JobDone {
                job_id: job.job_id.clone(),
                receipt,
                provider_signature: vec![0; 65],
            },
        )
        .unwrap();
        match job.terminal.try_recv().unwrap() {
            Terminal::Done { output_bytes, .. } => assert_eq!(output_bytes, 11),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn frames_for_other_sessions_jobs_are_dropped_and_blamed() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let q = key(6);
        let (sid_p, _a) = admit(&hub, &p, PrivacyClass::P0);
        let (sid_q, _b) = admit(&hub, &q, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid_p);
        hub.on_message(q.address(), sid_q, chunk(&job.job_id, 0, "x", false))
            .unwrap();
        assert!(job.chunks.try_recv().is_err());
        assert!(hub.is_cooling_down(&q.address()));
        assert!(!hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn a_closed_session_disconnects_its_jobs() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.remove_session(p.address(), sid);
        assert_eq!(job.terminal.try_recv().unwrap(), Terminal::Disconnected);
        assert_eq!(hub.providers_online(), 0);
    }

    #[test]
    fn releasing_an_unfinished_job_cancels_it() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let job = dispatch(&hub, p.address(), sid);
        let _ = a.outbound_rx.try_recv();
        drop(job);
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
        assert!(!hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn a_hung_job_cools_the_provider_and_ignores_late_frames() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let job = dispatch(&hub, p.address(), sid);
        let _ = a.outbound_rx.try_recv();
        hub.abandon_hung(job.session_id, &job.job_id);
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
        assert!(hub.is_cooling_down(&p.address()));
        assert_eq!(hub.jobs_in_flight(), 0);
    }

    #[test]
    fn a_chunk_overflow_truncates_the_job_without_blame() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        let _ = a.outbound_rx.try_recv();
        for seq in 0..=JOB_CHUNK_BUFFER as u64 {
            hub.on_message(p.address(), sid, chunk(&job.job_id, seq, "x", false))
                .unwrap();
        }
        assert_eq!(job.terminal.try_recv().unwrap(), Terminal::Truncated);
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
        assert_eq!(hub.jobs_in_flight(), 0);
        // Late frames of the truncated job are expected and ignored.
        hub.on_message(
            p.address(),
            sid,
            chunk(&job.job_id, JOB_CHUNK_BUFFER as u64 + 1, "x", true),
        )
        .unwrap();
        assert!(!hub.is_cooling_down(&p.address()));
        // The buffered chunks still drain, then the queue ends.
        let mut drained = 0;
        while job.chunks.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, JOB_CHUNK_BUFFER);
    }

    fn signed_done(hub: &Hub, p: &SigningKey, job_id: &str) -> WireMessage {
        let receipt = Receipt {
            epoch: 1,
            job_hash: [7; 32],
            model_id: ModelId::new("m-1").unwrap(),
            privacy_class: PrivacyClass::P0,
            input_tokens: 1,
            output_tokens: 0,
            provider: p.address(),
            consumer_id: "c".into(),
            coordinator: hub.coordinator,
            started_at: 1,
            completed_at: 2,
        };
        WireMessage::JobDone {
            job_id: job_id.into(),
            receipt,
            provider_signature: vec![0; 65],
        }
    }

    #[test]
    fn a_done_after_a_cancel_with_no_output_is_a_violation() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.cancel(job.session_id, &job.job_id);
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        assert!(matches!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation(_)
        ));
        assert!(hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn a_done_after_a_cancel_with_output_stands() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "x", false))
            .unwrap();
        hub.cancel(job.session_id, &job.job_id);
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        assert!(matches!(
            job.terminal.try_recv().unwrap(),
            Terminal::Done { .. }
        ));
        assert!(!hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn cancelled_after_output_cools_the_provider() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let q = key(6);
        let (sid_p, _a) = admit(&hub, &p, PrivacyClass::P0);
        let (sid_q, _b) = admit(&hub, &q, PrivacyClass::P0);
        let cancelled = |job_id: &str| WireMessage::JobFailed {
            job_id: job_id.into(),
            reason: JobFailedReason::Cancelled,
        };

        let mut with_output = dispatch(&hub, p.address(), sid_p);
        hub.on_message(p.address(), sid_p, chunk(&with_output.job_id, 0, "", false))
            .unwrap();
        hub.on_message(p.address(), sid_p, cancelled(&with_output.job_id))
            .unwrap();
        assert_eq!(
            with_output.terminal.try_recv().unwrap(),
            Terminal::Failed(JobFailedReason::Cancelled)
        );
        assert!(hub.is_cooling_down(&p.address()));

        let mut without = dispatch(&hub, q.address(), sid_q);
        hub.on_message(q.address(), sid_q, cancelled(&without.job_id))
            .unwrap();
        assert_eq!(
            without.terminal.try_recv().unwrap(),
            Terminal::Failed(JobFailedReason::Cancelled)
        );
        assert!(!hub.is_cooling_down(&q.address()));
    }

    #[test]
    fn snapshots_count_tracked_jobs_as_in_flight() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let _job = dispatch(&hub, p.address(), sid);
        let snaps = hub.snapshots();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].heartbeat.inflight_jobs, 1);
    }

    #[test]
    fn providers_may_not_send_coordinator_messages() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        assert!(hub
            .on_message(
                p.address(),
                sid,
                WireMessage::JobCancel { job_id: "x".into() }
            )
            .is_err());
    }

    #[test]
    fn chunks_carry_their_logprobs_to_the_driver() {
        use flotilla_protocol::canary::TopLogprob;
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        let lp = vec![TokenLogprob {
            token: "4".into(),
            logprob: -0.25,
            top_logprobs: vec![TopLogprob {
                token: "4".into(),
                logprob: -0.25,
            }],
        }];
        let msg = WireMessage::JobChunk {
            job_id: job.job_id.clone(),
            seq: 0,
            delta_content: "4".into(),
            finish_reason: None,
            last: false,
            logprobs: Some(lp.clone()),
            sealed_chunk: None,
        };
        hub.on_message(p.address(), sid, msg).unwrap();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 1, "", true))
            .unwrap();
        let first = job.chunks.try_recv().unwrap();
        assert_eq!(first.delta_content, "4");
        assert_eq!(first.logprobs, Some(lp));
        assert_eq!(job.chunks.try_recv().unwrap().logprobs, None);
    }

    #[test]
    fn a_quarantine_blocks_dispatch_and_keeps_the_longer_period() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        hub.quarantine_provider(&p.address(), Duration::from_secs(3600));
        assert!(hub.is_cooling_down(&p.address()));
        assert_eq!(
            try_dispatch(&hub, p.address(), sid, job("m-1", PrivacyClass::P0)),
            Err(DispatchError::NotEligible)
        );
        // A short fault cooldown does not shorten the quarantine.
        hub.cooldown(&p.address());
        hub.quarantine_provider(&p.address(), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(hub.is_cooling_down(&p.address()));
        assert!(hub.snapshots().iter().all(|s| s.cooldown_active));
    }

    #[test]
    fn a_short_quarantine_ends() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        hub.quarantine_provider(&p.address(), Duration::from_millis(5));
        std::thread::sleep(Duration::from_millis(20));
        assert!(!hub.is_cooling_down(&p.address()));
        assert!(try_dispatch(&hub, p.address(), sid, job("m-1", PrivacyClass::P0)).is_ok());
    }

    #[test]
    fn canary_dispatch_targets_the_named_provider_only() {
        let hub = hub(PrivacyClass::P0);
        let (p, q) = (key(5), key(6));
        let (sid_p, mut a_p) = admit(&hub, &p, PrivacyClass::P0);
        let (_sid_q, mut a_q) = admit(&hub, &q, PrivacyClass::P0);
        let handle = hub
            .dispatch_canary_to_provider(p.address(), job("m-1", PrivacyClass::P0))
            .unwrap();
        assert_eq!(handle.provider, p.address());
        assert!(matches!(
            a_p.outbound_rx.try_recv(),
            Ok(WireMessage::JobDispatch { .. })
        ));
        assert!(a_q.outbound_rx.try_recv().is_err());
        assert_eq!(
            hub.dispatch_canary_to_provider(p.address(), job("m-2", PrivacyClass::P0))
                .err(),
            Some(DispatchError::SessionGone)
        );
        assert_eq!(
            hub.dispatch_canary_to_provider(key(7).address(), job("m-1", PrivacyClass::P0))
                .err(),
            Some(DispatchError::SessionGone)
        );
        // The session allows two jobs; the canary takes the second slot.
        let _other = dispatch(&hub, p.address(), sid_p);
        assert!(hub
            .dispatch_canary_to_provider(p.address(), job("m-1", PrivacyClass::P0))
            .is_err());
        drop(handle);
        hub.cooldown(&p.address());
        assert_eq!(
            hub.dispatch_canary_to_provider(p.address(), job("m-1", PrivacyClass::P0))
                .err(),
            Some(DispatchError::NotEligible)
        );
    }

    #[test]
    fn batch_headroom_keeps_slots_for_interactive_jobs() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let m = ModelId::new("m-1").unwrap();
        // max_concurrency is 2.
        assert!(hub.has_batch_headroom(&m, PrivacyClass::P0, 1));
        assert!(!hub.has_batch_headroom(&m, PrivacyClass::P0, 2));
        assert!(!hub.has_batch_headroom(&m, PrivacyClass::P1, 0));
        assert!(!hub.has_batch_headroom(&ModelId::new("m-2").unwrap(), PrivacyClass::P0, 0));
        let one = dispatch(&hub, p.address(), sid);
        assert!(!hub.has_batch_headroom(&m, PrivacyClass::P0, 1));
        assert!(hub.has_batch_headroom(&m, PrivacyClass::P0, 0));
        drop(one);
        hub.quarantine_provider(&p.address(), Duration::from_secs(60));
        assert!(!hub.has_batch_headroom(&m, PrivacyClass::P0, 0));
    }

    #[test]
    fn a_batch_dispatch_is_refused_under_the_lock_when_only_headroom_remains() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let addr = p.address();
        // max_concurrency is 2 and one interactive job runs: the last slot is the headroom.
        let interactive = dispatch(&hub, addr, sid);
        assert_eq!(
            hub.dispatch_with_headroom(addr, sid, job("m-1", PrivacyClass::P0), 1)
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        assert_eq!(hub.jobs_in_flight(), 1);
        // An interactive job may still take the reserved slot.
        let second = hub
            .dispatch_with_headroom(addr, sid, job("m-1", PrivacyClass::P0), 0)
            .unwrap();
        drop((interactive, second));
        // With both slots free, a batch job may take one and keep one.
        let batch = hub
            .dispatch_with_headroom(addr, sid, job("m-1", PrivacyClass::P0), 1)
            .unwrap();
        assert_eq!(
            hub.dispatch_with_headroom(addr, sid, job("m-1", PrivacyClass::P0), 1)
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        drop(batch);
    }

    #[test]
    fn canary_refusals_count_in_a_row_until_cleared() {
        let hub = hub(PrivacyClass::P0);
        let a = key(5).address();
        let b = key(6).address();
        assert_eq!(hub.record_canary_refusal(&a), 1);
        assert_eq!(hub.record_canary_refusal(&a), 2);
        assert_eq!(hub.record_canary_refusal(&b), 1);
        hub.clear_canary_refusals(&a);
        assert_eq!(hub.record_canary_refusal(&a), 1);
    }

    #[test]
    fn lists_online_providers_and_their_models() {
        let hub = hub(PrivacyClass::P0);
        let (p, q) = (key(5), key(6));
        admit(&hub, &p, PrivacyClass::P0);
        admit(&hub, &p, PrivacyClass::P0);
        admit(&hub, &q, PrivacyClass::P0);
        let mut want = vec![p.address(), q.address()];
        want.sort();
        assert_eq!(hub.online_providers(), want);
        assert_eq!(
            hub.provider_models(&p.address()),
            vec![ModelId::new("m-1").unwrap()]
        );
        assert!(hub.provider_models(&key(7).address()).is_empty());
    }

    // -----------------------------------------------------------------------------------------
    // P1 attestation admission and sealed jobs
    // -----------------------------------------------------------------------------------------

    use flotilla_protocol::attestation::test_pki::{self, TestAttestation};
    use flotilla_protocol::attestation::SEV_POLICY_DEBUG;
    use flotilla_protocol::seal::{seal_request, Ephemeral, JobSecret, ResponseKey};
    use flotilla_protocol::verify_p1_attestation;
    use flotilla_protocol::AttestationError;

    const HPKE: Bytes32 = [0x6b; 32];

    fn template_at(now: u64) -> TestAttestation {
        TestAttestation::new(
            P1Binding {
                xwing_pubkey_hash: None,
                provider: [0; 20],
                hpke_pubkey: [0; 32],
                session_id: [0; 32],
                session_nonce: [0; 32],
            },
            now,
        )
    }

    fn template() -> TestAttestation {
        template_at(unix_now())
    }

    fn p1_hub_with(policy: &AttestationPolicy, max: PrivacyClass) -> Arc<Hub> {
        let config = CoordinatorConfig {
            max_accepted_class: max,
            attestation_policy: Some(policy.clone()),
            ..CoordinatorConfig::default()
        };
        config.validate().unwrap();
        Arc::new(Hub::new(&config, Arc::new(key(1))))
    }

    fn p1_hub(att: &TestAttestation) -> Arc<Hub> {
        p1_hub_with(&att.policy, PrivacyClass::P1)
    }

    /// Binds the attestation to a session, then re-signs the GPU evidence and the report.
    fn bind(
        att: &mut TestAttestation,
        provider: Address,
        hpke: Bytes32,
        sid: Bytes32,
        nonce: Bytes32,
    ) {
        att.binding = P1Binding {
            xwing_pubkey_hash: None,
            provider,
            hpke_pubkey: hpke,
            session_id: sid,
            session_nonce: nonce,
        };
        att.bundle.gpu_evidence = test_pki::sample_gpu_evidence(nonce);
        att.reseal();
    }

    fn p1_register_frame(
        hub: &Hub,
        provider: &SigningKey,
        sid: Bytes32,
        nonce: Bytes32,
        hpke: Bytes32,
        bundle: AttestationBundle,
    ) -> Vec<u8> {
        let auth = SessionAuth {
            session_id: sid,
            nonce,
            provider: provider.address(),
            coordinator: hub.coordinator,
            class_claim: PrivacyClass::P1,
        };
        let signature = provider
            .sign_session_auth(&hub.domain, &auth)
            .unwrap()
            .to_bytes()
            .to_vec();
        encode_frame(&WireMessage::Register {
            xwing_pubkey: None,
            session_id: sid,
            nonce,
            provider: provider.address(),
            class_claim: PrivacyClass::P1,
            profile: CapabilityProfile {
                max_concurrency: 2,
                vram_mb: 81_920,
                est_prefill_tps: 900.0,
                est_decode_tps: 90.0,
            },
            models: vec![ModelSpec {
                model_id: ModelId::new("m-1").unwrap(),
                context_window: 4096,
            }],
            signature,
            hpke_pubkey: Some(hpke),
            attestation: Some(Box::new(bundle)),
        })
        .unwrap()
    }

    /// Registers a P1 session. `tamper` may change the attestation after it is bound to the
    /// session.
    fn admit_p1(
        hub: &Arc<Hub>,
        provider: &SigningKey,
        att: &mut TestAttestation,
        tamper: impl FnOnce(&mut TestAttestation, Bytes32, Bytes32),
    ) -> (Bytes32, Result<Admitted, RegisterRefusal>) {
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        bind(att, provider.address(), HPKE, sid, nonce);
        tamper(att, sid, nonce);
        let frame = p1_register_frame(hub, provider, sid, nonce, HPKE, att.bundle.clone());
        (sid, hub.admit(&frame, sid, nonce))
    }

    fn sealed_request() -> (SealedRequestWire, flotilla_protocol::seal::ResponseContext) {
        let secret = JobSecret::from_keying_material(&[7; 32]);
        let (sealed, context) = seal_request(
            Ephemeral::from_keying_material(&rand::random()),
            &secret.public_key(),
            b"",
            br#"{"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .unwrap();
        (SealedRequestWire::from_sealed(&sealed), context)
    }

    fn sealed_job(model: &str) -> SealedDispatch {
        SealedDispatch {
            job_id: new_job_id(),
            epoch: 1,
            consumer_id: "c".into(),
            job_hash: [7; 32],
            model: ModelId::new(model).unwrap(),
            max_tokens: Some(16),
            stream: true,
            sealed_request: sealed_request().0,
        }
    }

    fn sealed_chunk_msg(
        job_id: &str,
        key: &mut ResponseKey,
        text: &[u8],
        last: bool,
    ) -> WireMessage {
        let seq = key.next_sequence();
        let chunk = key.seal_chunk(text, last).unwrap();
        WireMessage::JobChunk {
            job_id: job_id.into(),
            seq,
            delta_content: String::new(),
            finish_reason: None,
            last,
            logprobs: None,
            sealed_chunk: Some(SealedChunkWire::from_sealed(
                &chunk,
                (seq == 0).then(|| *key.salt()),
            )),
        }
    }

    #[test]
    fn a_verified_p1_attestation_is_accepted_at_p1_and_listed() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, admitted) = admit_p1(&hub, &p, &mut att, |_, _, _| {});
        let a = admitted.unwrap();
        assert_eq!(accepted(&a), PrivacyClass::P1);
        assert_eq!(hub.effective_class(&p.address()), Some(PrivacyClass::P1));

        let listed = hub.list_sealed_providers(&ModelId::new("m-1").unwrap());
        assert_eq!(listed.len(), 1);
        let l = &listed[0];
        assert_eq!(l.provider, p.address());
        assert_eq!(l.session_id, sid);
        assert_eq!(l.session_nonce, att.binding.session_nonce);
        assert_eq!(l.hpke_pubkey, HPKE);
        assert_eq!(*l.attestation, att.bundle);
        assert_eq!(l.est_prefill_tps, 900.0);
        assert_eq!(l.est_decode_tps, 90.0);
        // The listed bundle verifies again under the same policy and binding.
        verify_p1_attestation(
            &l.attestation,
            &att.policy,
            &P1Binding {
                xwing_pubkey_hash: None,
                provider: l.provider,
                hpke_pubkey: l.hpke_pubkey,
                session_id: l.session_id,
                session_nonce: l.session_nonce,
            },
            unix_now(),
        )
        .unwrap();
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-2").unwrap())
            .is_empty());
    }

    #[test]
    fn a_p1_claim_without_a_policy_is_capped_at_p0_and_never_listed() {
        let hub = hub(PrivacyClass::P1);
        let p = key(5);
        let (sid, a) = admit(&hub, &p, PrivacyClass::P1);
        assert_eq!(accepted(&a), PrivacyClass::P0);
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-1").unwrap())
            .is_empty());
        assert!(!hub.is_sealed_target(&p.address(), &sid, &ModelId::new("m-1").unwrap()));
        assert_eq!(
            hub.dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
    }

    #[test]
    fn a_policy_under_a_p0_ceiling_still_verifies_but_accepts_p0() {
        let mut att = template();
        let hub = p1_hub_with(&att.policy, PrivacyClass::P0);
        let (_, good) = admit_p1(&hub, &key(5), &mut att, |_, _, _| {});
        assert_eq!(accepted(&good.unwrap()), PrivacyClass::P0);
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-1").unwrap())
            .is_empty());
        let (_, bad) = admit_p1(&hub, &key(6), &mut att, |att, _, _| {
            att.bundle.sev_snp_report[0x90] ^= 1;
        });
        assert_eq!(bad.err(), Some(RegisterRefusal::BadAttestation));
    }

    #[test]
    fn a_p0_claim_under_a_policy_is_accepted_at_p0() {
        let att = template();
        let hub = p1_hub(&att);
        let (_, a) = admit(&hub, &key(5), PrivacyClass::P0);
        assert_eq!(accepted(&a), PrivacyClass::P0);
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-1").unwrap())
            .is_empty());
    }

    /// Registers a tampered P1 session, checks the hub refuses it, and checks why with the
    /// verifier itself.
    fn assert_refused(
        hub: &Arc<Hub>,
        policy: &AttestationPolicy,
        att: &mut TestAttestation,
        tamper: impl FnOnce(&mut TestAttestation, Bytes32, Bytes32),
        why: impl Fn(&flotilla_protocol::AttestationError) -> bool,
    ) {
        let p = key(9);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        bind(att, p.address(), HPKE, sid, nonce);
        tamper(att, sid, nonce);
        let frame = p1_register_frame(hub, &p, sid, nonce, HPKE, att.bundle.clone());
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::BadAttestation)
        );
        assert_eq!(hub.session_count(), 0);
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-1").unwrap())
            .is_empty());
        let binding = P1Binding {
            xwing_pubkey_hash: None,
            provider: p.address(),
            hpke_pubkey: HPKE,
            session_id: sid,
            session_nonce: nonce,
        };
        let error = verify_p1_attestation(&att.bundle, policy, &binding, unix_now()).unwrap_err();
        assert!(why(&error), "refused for another reason: {error}");
    }

    #[test]
    fn refuses_a_report_with_the_debug_bit_set() {
        let mut att = template();
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, _, _| {
                att.bundle.sev_snp_report = test_pki::unsigned_sev_report(
                    &[0; 64],
                    &test_pki::TEST_SEV_MEASUREMENT,
                    test_pki::TEST_SEV_TCB,
                    test_pki::TEST_SEV_GUEST_POLICY | SEV_POLICY_DEBUG,
                );
                // A correct signature and binding over a debug guest.
                att.reseal();
            },
            |e| *e == AttestationError::DebugAllowed,
        );
    }

    #[test]
    fn refuses_an_attestation_bound_to_another_nonce() {
        let mut att = template();
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, sid, _| {
                let provider = att.binding.provider;
                bind(att, provider, HPKE, sid, random_bytes32());
            },
            |e| *e == AttestationError::GpuNonceMismatch,
        );
    }

    #[test]
    fn refuses_an_attestation_replayed_from_another_session() {
        let mut att = template();
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, _, nonce| {
                let provider = att.binding.provider;
                bind(att, provider, HPKE, random_bytes32(), nonce);
            },
            |e| *e == AttestationError::ReportDataMismatch,
        );
    }

    #[test]
    fn refuses_an_attestation_bound_to_another_job_key() {
        let mut att = template();
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, sid, nonce| {
                let provider = att.binding.provider;
                bind(att, provider, [0x11; 32], sid, nonce);
            },
            |e| *e == AttestationError::ReportDataMismatch,
        );
    }

    #[test]
    fn refuses_a_forged_report() {
        let mut att = template();
        let hub = p1_hub(&att);
        // A measurement byte changed after the report was signed.
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, _, _| att.bundle.sev_snp_report[0x90] ^= 1,
            |e| *e == AttestationError::ReportSignature,
        );
    }

    #[test]
    fn refuses_forged_gpu_evidence() {
        let mut att = template();
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |att, _, _| att.bundle.gpu_evidence.signature_raw[0] ^= 1,
            |e| *e == AttestationError::GpuSignature,
        );
    }

    #[test]
    fn refuses_an_expired_certificate_chain() {
        // Chains valid around 400 days ago ended 220 days ago.
        let mut att = template_at(unix_now() - 400 * 86_400);
        let hub = p1_hub(&att);
        let policy = att.policy.clone();
        assert_refused(
            &hub,
            &policy,
            &mut att,
            |_, _, _| {},
            |e| {
                matches!(
                    e,
                    AttestationError::Chain {
                        error: flotilla_protocol::ChainError::Certificate { .. },
                        ..
                    }
                )
            },
        );
    }

    #[test]
    fn refuses_a_chain_under_an_untrusted_root() {
        let pinned = template();
        let hub = p1_hub(&pinned);
        // Fresh chains whose roots the policy does not pin.
        let mut other = template();
        assert_refused(
            &hub,
            &pinned.policy,
            &mut other,
            |_, _, _| {},
            |e| {
                matches!(
                    e,
                    AttestationError::Chain {
                        error: flotilla_protocol::ChainError::RootNotPinned,
                        ..
                    }
                )
            },
        );
    }

    #[test]
    fn a_refused_attestation_spends_the_nonce() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let sid = random_bytes32();
        let nonce = random_bytes32();
        hub.issue_nonce(nonce, sid);
        bind(&mut att, p.address(), HPKE, sid, nonce);
        let mut bad = att.bundle.clone();
        bad.sev_snp_report[0x90] ^= 1;
        let frame = p1_register_frame(&hub, &p, sid, nonce, HPKE, bad);
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::BadAttestation)
        );
        let frame = p1_register_frame(&hub, &p, sid, nonce, HPKE, att.bundle.clone());
        assert_eq!(
            hub.admit(&frame, sid, nonce).err(),
            Some(RegisterRefusal::NonceSpent)
        );
    }

    #[test]
    fn a_sealed_dispatch_reaches_only_an_attested_p1_session() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, admitted) = admit_p1(&hub, &p, &mut att, |_, _, _| {});
        let mut a = admitted.unwrap();
        let addr = p.address();

        let job = sealed_job("m-1");
        let wire = job.sealed_request.clone();
        let handle = hub.dispatch_sealed_job(addr, sid, job).unwrap();
        match a.outbound_rx.try_recv().unwrap() {
            WireMessage::JobDispatch {
                privacy_class,
                prompt_json,
                sealed_request,
                ..
            } => {
                assert_eq!(privacy_class, PrivacyClass::P1);
                assert!(prompt_json.is_empty());
                assert_eq!(sealed_request, Some(wire));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            hub.dispatch_sealed_job(addr, sid, sealed_job("m-2"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        assert_eq!(
            hub.dispatch_sealed_job(addr, random_bytes32(), sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::SessionGone)
        );
        // The session allows two jobs at once.
        let second = hub
            .dispatch_sealed_job(addr, sid, sealed_job("m-1"))
            .unwrap();
        assert_eq!(
            hub.dispatch_sealed_job(addr, sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        drop((handle, second));
        hub.cooldown(&addr);
        assert_eq!(
            hub.dispatch_sealed_job(addr, sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        assert!(hub
            .list_sealed_providers(&ModelId::new("m-1").unwrap())
            .is_empty());
    }

    #[test]
    fn a_lower_class_session_of_the_same_provider_withdraws_its_p1_session() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, admitted) = admit_p1(&hub, &p, &mut att, |_, _, _| {});
        admitted.unwrap();
        let m = ModelId::new("m-1").unwrap();
        assert!(hub.is_sealed_target(&p.address(), &sid, &m));
        let (_, low) = admit(&hub, &p, PrivacyClass::P0);
        assert_eq!(accepted(&low), PrivacyClass::P0);
        assert!(!hub.is_sealed_target(&p.address(), &sid, &m));
        assert!(hub.list_sealed_providers(&m).is_empty());
        assert_eq!(
            hub.dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
    }

    #[test]
    fn sealed_chunks_are_relayed_and_counted() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, admitted) = admit_p1(&hub, &p, &mut att, |_, _, _| {});
        let _a = admitted.unwrap();
        let mut job = hub
            .dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
            .unwrap();
        let mut key = sealed_request().1.response_key([0x33; 32]);
        let first = sealed_chunk_msg(&job.job_id, &mut key, b"hello", false);
        let second = sealed_chunk_msg(&job.job_id, &mut key, b" world", true);
        assert!(hub.feed_test_frame(p.address(), sid, &first));
        assert!(hub.feed_test_frame(p.address(), sid, &second));
        let got = job.chunks.try_recv().unwrap();
        assert!(got.delta_content.is_empty());
        let WireMessage::JobChunk { sealed_chunk, .. } = first else {
            unreachable!()
        };
        assert_eq!(got.sealed_chunk, sealed_chunk);
        assert!(job.chunks.try_recv().unwrap().last);
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        match job.terminal.try_recv().unwrap() {
            // Each chunk is one 256-byte block: 252 bytes of plaintext at most.
            Terminal::Done { output_bytes, .. } => assert_eq!(output_bytes, 2 * 252),
            other => panic!("{other:?}"),
        }
        assert!(!hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn a_plaintext_chunk_on_a_sealed_job_is_a_fault() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, admitted) = admit_p1(&hub, &p, &mut att, |_, _, _| {});
        let mut a = admitted.unwrap();
        let mut job = hub
            .dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
            .unwrap();
        let _ = a.outbound_rx.try_recv();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "leak", false))
            .unwrap();
        assert!(job.chunks.try_recv().is_err());
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation("a plaintext chunk on a sealed job")
        );
        assert!(hub.is_cooling_down(&p.address()));
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
    }

    #[test]
    fn a_sealed_chunk_on_a_plaintext_job_is_a_fault() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        let mut key = sealed_request().1.response_key([0x33; 32]);
        hub.on_message(
            p.address(),
            sid,
            sealed_chunk_msg(&job.job_id, &mut key, b"x", false),
        )
        .unwrap();
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation("a sealed chunk on a plaintext job")
        );
        assert!(hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn register_test_session_runs_the_real_admission() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (_, class, _rx) = hub
            .register_test_session(|sid, nonce| {
                bind(&mut att, p.address(), HPKE, sid, nonce);
                p1_register_frame(&hub, &p, sid, nonce, HPKE, att.bundle.clone())
            })
            .unwrap();
        assert_eq!(class, PrivacyClass::P1);
    }

    // -----------------------------------------------------------------------------------------
    // Response size, cancel, sealed completion, job scope and attestation expiry
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_chunk_over_the_response_limit_is_never_queued() {
        let config = CoordinatorConfig {
            max_response_bytes: 8,
            ..CoordinatorConfig::default()
        };
        let hub = Arc::new(Hub::new(&config, Arc::new(key(1))));
        let p = key(5);
        let (sid, mut a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        let _ = a.outbound_rx.try_recv();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "12345", false))
            .unwrap();
        hub.on_message(p.address(), sid, chunk(&job.job_id, 1, "6789", false))
            .unwrap();
        assert_eq!(job.chunks.try_recv().unwrap().delta_content, "12345");
        assert!(job.chunks.try_recv().is_err());
        assert_eq!(job.terminal.try_recv().unwrap(), Terminal::TooLarge);
        assert!(hub.is_cooling_down(&p.address()));
        assert!(matches!(
            a.outbound_rx.try_recv(),
            Ok(WireMessage::JobCancel { .. })
        ));
        // A chunk that fits exactly is queued.
        let hub = Arc::new(Hub::new(&config, Arc::new(key(1))));
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "12345678", true))
            .unwrap();
        assert!(job.chunks.try_recv().unwrap().last);
        assert!(job.terminal.try_recv().is_err());
        assert!(!hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn chunks_after_a_cancel_never_make_an_unstarted_job_billable() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let mut job = dispatch(&hub, p.address(), sid);
        hub.cancel(job.session_id, &job.job_id);
        hub.on_message(p.address(), sid, chunk(&job.job_id, 0, "late", true))
            .unwrap();
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation("a job cancelled before any output reported done")
        );
        assert!(hub.is_cooling_down(&p.address()));
    }

    /// Registers a P1 session. Keep the `Admitted`: its queue must stay open for dispatches.
    fn sealed_session(
        hub: &Arc<Hub>,
        p: &SigningKey,
        att: &mut TestAttestation,
    ) -> (Bytes32, Admitted) {
        let (sid, admitted) = admit_p1(hub, p, att, |_, _, _| {});
        (sid, admitted.unwrap())
    }

    #[test]
    fn a_sealed_done_before_the_last_chunk_is_a_violation() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, _sid_a) = sealed_session(&hub, &p, &mut att);

        // No chunk at all.
        let mut job = hub
            .dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
            .unwrap();
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation("a sealed job reported done before its last chunk")
        );
        assert!(hub.is_cooling_down(&p.address()));

        // A chunk that is not the last.
        let mut att = template();
        let hub = p1_hub(&att);
        let (sid, _sid_a) = sealed_session(&hub, &p, &mut att);
        let mut job = hub
            .dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
            .unwrap();
        let mut key = sealed_request().1.response_key([0x33; 32]);
        let first = sealed_chunk_msg(&job.job_id, &mut key, b"hello", false);
        assert!(hub.feed_test_frame(p.address(), sid, &first));
        hub.on_message(p.address(), sid, signed_done(&hub, &p, &job.job_id))
            .unwrap();
        assert!(job.chunks.try_recv().is_ok());
        assert_eq!(
            job.terminal.try_recv().unwrap(),
            Terminal::Violation("a sealed job reported done before its last chunk")
        );
        assert!(hub.is_cooling_down(&p.address()));
    }

    #[test]
    fn two_p1_sessions_can_run_the_same_job_id() {
        let mut att = template();
        let hub = p1_hub(&att);
        let (p, q) = (key(5), key(6));
        let (sid_p, _sid_p_a) = sealed_session(&hub, &p, &mut att);
        let (sid_q, _sid_q_a) = sealed_session(&hub, &q, &mut att);
        let named = || SealedDispatch {
            job_id: "job-1".into(),
            ..sealed_job("m-1")
        };
        let mut on_p = hub
            .dispatch_sealed_job(p.address(), sid_p, named())
            .unwrap();
        let mut on_q = hub
            .dispatch_sealed_job(q.address(), sid_q, named())
            .unwrap();
        assert_eq!(hub.jobs_in_flight(), 2);
        // The same name is still taken within one session.
        assert_eq!(
            hub.dispatch_sealed_job(p.address(), sid_p, named())
                .map(drop),
            Err(DispatchError::DuplicateJobId)
        );

        let mut key_q = sealed_request().1.response_key([0x44; 32]);
        let from_q = sealed_chunk_msg("job-1", &mut key_q, b"q", true);
        assert!(hub.feed_test_frame(q.address(), sid_q, &from_q));
        assert!(on_q.chunks.try_recv().unwrap().last);
        assert!(on_p.chunks.try_recv().is_err());
        hub.on_message(q.address(), sid_q, signed_done(&hub, &q, "job-1"))
            .unwrap();
        assert!(matches!(
            on_q.terminal.try_recv().unwrap(),
            Terminal::Done { .. }
        ));
        // The job on the other session is untouched, and no provider is blamed.
        assert!(on_p.terminal.try_recv().is_err());
        assert!(!hub.is_cooling_down(&p.address()));
        assert!(!hub.is_cooling_down(&q.address()));

        let mut key_p = sealed_request().1.response_key([0x55; 32]);
        let from_p = sealed_chunk_msg("job-1", &mut key_p, b"p", true);
        assert!(hub.feed_test_frame(p.address(), sid_p, &from_p));
        assert!(on_p.chunks.try_recv().unwrap().last);
        hub.on_message(p.address(), sid_p, signed_done(&hub, &p, "job-1"))
            .unwrap();
        assert!(matches!(
            on_p.terminal.try_recv().unwrap(),
            Terminal::Done { .. }
        ));
    }

    #[test]
    fn an_expired_tombstone_is_pruned_when_it_is_looked_up() {
        let hub = hub(PrivacyClass::P0);
        let p = key(5);
        let (sid, _a) = admit(&hub, &p, PrivacyClass::P0);
        let d = job("m-1", PrivacyClass::P0);
        let id = d.job_id.clone();
        drop(hub.dispatch(p.address(), sid, d.clone()).unwrap());
        assert_eq!(
            try_dispatch(&hub, p.address(), sid, d.clone()),
            Err(DispatchError::DuplicateJobId)
        );
        let Some(old) = Instant::now().checked_sub(TOMBSTONE_TTL + Duration::from_secs(1)) else {
            // The clock is too young to hold an expired tombstone.
            return;
        };
        hub.lock().tombstones.get_mut(&job_key(sid, &id)).unwrap().2 = old;
        assert!(try_dispatch(&hub, p.address(), sid, d).is_ok());
        // The job was released at once, so its new tombstone is fresh.
        let inner = hub.lock();
        assert!(inner.tombstones[&job_key(sid, &id)].2 > old);
    }

    #[test]
    fn the_session_keeps_the_earliest_not_after_of_both_chains() {
        let now = unix_now();
        let mut gpu = test_pki::standard_profiles("NVIDIA GPU", now);
        gpu[2].not_after = now + 100;
        let curves = [test_pki::TestCurve::P384; 3];
        let mut att = TestAttestation::with_chains(
            template().binding,
            now,
            test_pki::TestChain::amd_sev(now),
            test_pki::TestChain::build(&gpu, &curves),
        );
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, _sid_a) = sealed_session(&hub, &p, &mut att);
        let expires_at = hub.lock().sessions[&(p.address(), sid)]
            .attested
            .as_ref()
            .unwrap()
            .expires_at;
        assert_eq!(expires_at, now + 100);
        assert_eq!(
            attestation_expiry(&att.bundle, &att.policy),
            Some(now + 100)
        );
    }

    #[test]
    fn an_expired_attestation_is_never_listed_or_dispatched() {
        let mut att = template();
        let hub = p1_hub(&att);
        let p = key(5);
        let (sid, _sid_a) = sealed_session(&hub, &p, &mut att);
        let m = ModelId::new("m-1").unwrap();
        assert_eq!(hub.list_sealed_providers(&m).len(), 1);

        hub.lock()
            .sessions
            .get_mut(&(p.address(), sid))
            .unwrap()
            .attested
            .as_mut()
            .unwrap()
            .expires_at = unix_now() - 1;
        assert!(hub.list_sealed_providers(&m).is_empty());
        assert!(!hub.is_sealed_target(&p.address(), &sid, &m));
        assert_eq!(
            hub.dispatch_sealed_job(p.address(), sid, sealed_job("m-1"))
                .map(drop),
            Err(DispatchError::NotEligible)
        );
        // The session itself stays live.
        assert_eq!(hub.session_count(), 1);
    }

    #[test]
    fn reads_the_not_after_of_a_certificate() {
        let now = unix_now();
        let mut profiles = test_pki::standard_profiles("T", now);
        // A time after 2049 is a GeneralizedTime; one before is a UTCTime.
        profiles[0].not_after = 4_102_444_800;
        profiles[2].not_after = now + 7;
        let chain = test_pki::TestChain::build(&profiles, &[test_pki::TestCurve::P384; 3]);
        assert_eq!(cert_not_after(&chain.certs_der[0]), Some(4_102_444_800));
        assert_eq!(cert_not_after(&chain.certs_der[2]), Some(now + 7));
        assert_eq!(cert_not_after(&chain.certs_der[2][..40]), None);
        assert_eq!(cert_not_after(b""), None);
    }
}
