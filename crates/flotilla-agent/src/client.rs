//! The agent's session with a coordinator.
//!
//! The agent opens one outbound WebSocket. No port is opened on the provider's machine.
//!
//! ```text
//! coordinator                               agent
//!     | server_hello  -------------------->   |
//!     |     <--------------------  register   |   signed with the provider key
//!     | register_ack  -------------------->   |   signature and class are checked
//!     |     <-------------------  heartbeat   |   repeated
//!     | job_dispatch  -------------------->   |   owner limits are checked
//!     |     <-------------------  job_chunk   |   seq 0, 1, 2, ...
//!     |     <-----------  job_done | job_failed   one terminal message per job
//! ```
//!
//! The rules the agent keeps for every job:
//!
//! 1. A job gets exactly one terminal message: `job_done` or `job_failed`.
//! 2. Chunks of a job carry `seq` 0, 1, 2, ... with no gap, and the final chunk has
//!    `last: true`. A chunk carries the log-probabilities of its tokens when the job asked
//!    for them and the engine reported them.
//! 3. `job_done` carries a receipt signed with the provider key. The receipt names the epoch,
//!    consumer, job hash, model and privacy class of the job message, and the coordinator and
//!    signing domain of the session.
//! 4. A job that fails before its first chunk reports the engine's reason. A job that fails
//!    after a chunk reports `run_failed`, because it must not run again.
//! 5. A job cancelled after one or more of its chunks are written to the connection gets a
//!    final chunk and a signed receipt for what was generated. A job cancelled before any of
//!    its chunks is written gets `job_failed` with `cancelled` and no receipt. Chunks it had
//!    queued are not written.
//! 6. When the connection ends, every running job stops, and [`run_agent`] connects again
//!    after a bounded, growing delay.
//! 7. A job that ended with a receipt in this session does not run again. A second job
//!    message with its identifier is ignored, and a job message with its job hash under
//!    another identifier is refused with `could_not_open`. A job message with the job hash of
//!    a running job under another identifier is refused the same way.
//!
//! The rules the agent keeps for the connection:
//!
//! 1. The URL is `wss://`. A `ws://` URL is accepted only for a loopback host (`127.0.0.1`,
//!    `localhost` or `[::1]`), or when the owner sets [`AgentConfig::allow_insecure_ws`].
//! 2. `server_hello` is not signed, so the agent signs a registration for the account and
//!    chain it names only when they match [`AgentConfig::expected_coordinator`] and
//!    [`AgentConfig::expected_chain_id`], when the owner sets them.
//! 3. Each write to the socket has a time limit. A coordinator that stops reading ends the
//!    session; it cannot hold up a cancel, a heartbeat or a stop.
//! 4. The agent claims class `P0` unless the owner sets class `P1` and an
//!    [`AttestationSource`]. A `P1` claim carries a fresh in-memory HPKE job key and an
//!    attestation bundle bound to that key and to the session in `server_hello`.
//! 5. The WebSocket accepts frames up to [`MAX_SEALED_WIRE_FRAME_BYTES`], so a sealed request
//!    of the largest size fits.
//!
//! The rules the agent keeps for a sealed (`P1`) job:
//!
//! 1. The job runs only on a session the coordinator accepted at `P1`, with the session's job
//!    key. Otherwise it is refused with `could_not_open` or `provider_mismatch`.
//! 2. The sealed request opens only under [`sealed_request_aad`] for this provider, session,
//!    job and model, or the job is refused with `could_not_open`. The opened text must not
//!    name a model (`plaintext_carries_model`).
//! 3. Every chunk is sealed under a response key exported with a fresh random 32-byte salt and
//!    bound with [`sealed_chunk_aad`]. The text, the finish reason and the log-probabilities
//!    travel inside the ciphertext ([`SealedChunkPlaintext`]); the frame carries an empty
//!    `delta_content`, no `finish_reason` and no `logprobs`. Chunk 0 carries the salt.
//! 4. The receipt names class `P1` and the job hash of the job message.

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use flotilla_protocol::seal::{ResponseContext, ResponseKey, MAX_CHUNK_PLAINTEXT_BYTES};
use flotilla_protocol::{
    decode_frame, encode_frame, sealed_chunk_aad, sealed_request_aad, verify_session_ack, Address,
    Bytes32, CapabilityProfile, Eip712Domain, Heartbeat, JobFailedReason, ModelId, ModelSpec,
    P1Binding, PrivacyClass, Receipt, SealedChunkWire, SealedRequestWire, SessionAck, SessionAuth,
    SignError, SigningKey, TokenLogprob, VerifyError, WireError, WireMessage, MAX_CHUNK_LOGPROBS,
    MAX_SEALED_WIRE_FRAME_BYTES,
};
use futures_util::{FutureExt as _, Sink, SinkExt as _, Stream, StreamExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

use crate::attestation::{check_bundle_binding, AttestationSource, AttestationSourceError};
use crate::backend::{
    estimate_tokens, BackendError, BackendEvent, BackendRequest, BackendUsage, InferenceBackend,
    DEFAULT_CONTEXT_WINDOW,
};
use crate::guardrails::{
    parse_job_request, parse_sealed_job_request, JobPermit, OwnerPolicy, MAX_PLAINTEXT_CLASS,
    MAX_SUPPORTED_CLASS,
};
use crate::sealed::{JobKey, SealedChunkPlaintext};

/// The delay between connection attempts.
///
/// The delay starts at `initial` and doubles after each failed attempt, up to `max`. Each
/// delay is then shortened by a random amount of up to half, so many agents do not connect
/// again at the same instant. A session that registered resets the delay to `initial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The delay after the first failure.
    pub initial: Duration,
    /// The longest delay.
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

impl Backoff {
    /// The delay before attempt number `attempt` (from 0), for a `jitter` from 0.0 to 1.0.
    ///
    /// The result is between half of the capped delay (`jitter` 0.0) and the full capped
    /// delay (`jitter` 1.0).
    pub fn delay(&self, attempt: u32, jitter: f64) -> Duration {
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        let capped = self.initial.saturating_mul(factor).min(self.max);
        let jitter = if jitter.is_finite() {
            jitter.clamp(0.0, 1.0)
        } else {
            1.0
        };
        capped.mul_f64(0.5 + 0.5 * jitter)
    }
}

/// What the agent needs to serve one coordinator.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// The coordinator's provider endpoint, a `ws://` or `wss://` URL.
    pub coordinator_url: String,
    /// The owner's limits. The agent claims the policy's privacy class and reports its
    /// concurrency limit. Class `P1` needs [`Self::attestation`].
    pub policy: OwnerPolicy,
    /// The hardware evidence for a `P1` claim. With `None`, the agent cannot claim `P1`.
    pub attestation: Option<Arc<dyn AttestationSource>>,
    /// How long the attestation source may take to answer one session's challenge.
    pub attestation_timeout: Duration,
    /// The models to offer. With `None`, the agent offers every model the engine lists.
    pub models: Option<Vec<ModelId>>,
    /// The accelerator memory to report, in MiB.
    pub vram_mb: u64,
    /// The prompt-processing rate to report, in tokens per second.
    pub est_prefill_tps: f64,
    /// The generation rate to report, in tokens per second.
    pub est_decode_tps: f64,
    /// The delay between connection attempts.
    pub backoff: Backoff,
    /// How long the agent waits for the connection and for each handshake message.
    pub handshake_timeout: Duration,
    /// How long a cancelled job may take to stop before the agent abandons the engine call.
    pub cancel_grace: Duration,
    /// How long one write to the socket may take. A write that takes longer ends the session,
    /// so a coordinator that stops reading cannot hold up a cancel, a heartbeat or a stop.
    pub write_timeout: Duration,
    /// The coordinator account the owner expects. With `Some`, the agent signs a registration
    /// only when `server_hello` names this account. With `None`, the agent accepts the
    /// account the endpoint names.
    pub expected_coordinator: Option<Address>,
    /// The chain the owner expects. With `Some`, the agent signs a registration only when
    /// `server_hello` names this chain.
    pub expected_chain_id: Option<u64>,
    /// Whether a `ws://` URL is accepted for a host that is not a loopback host. Such a
    /// connection is not encrypted and the endpoint is not authenticated. The default is
    /// `false`.
    pub allow_insecure_ws: bool,
}

impl AgentConfig {
    /// A configuration with default rates, delays and timeouts.
    pub fn new(coordinator_url: impl Into<String>, policy: OwnerPolicy) -> Self {
        Self {
            coordinator_url: coordinator_url.into(),
            policy,
            attestation: None,
            attestation_timeout: Duration::from_secs(60),
            models: None,
            vram_mb: 0,
            est_prefill_tps: 500.0,
            est_decode_tps: 30.0,
            backoff: Backoff::default(),
            handshake_timeout: Duration::from_secs(10),
            cancel_grace: Duration::from_secs(5),
            write_timeout: Duration::from_secs(10),
            expected_coordinator: None,
            expected_chain_id: None,
            allow_insecure_ws: false,
        }
    }
}

/// Why a session ended.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The coordinator URL is not a `ws://` or `wss://` URL.
    #[error("the coordinator URL must start with ws:// or wss://")]
    Url,
    /// The coordinator URL is a `ws://` URL for a host that is not a loopback host.
    #[error("a ws:// coordinator URL is accepted only for 127.0.0.1, localhost or [::1]; use wss://, or allow an unencrypted connection")]
    InsecureUrl,
    /// The engine did not list its models.
    #[error("the engine did not list its models: {0}")]
    Backend(#[from] BackendError),
    /// There is no model to offer.
    #[error("there is no model to offer")]
    NoModels,
    /// The connection could not be opened.
    #[error("the connection to the coordinator could not be opened: {0}")]
    Connect(String),
    /// The connection broke.
    #[error("the connection to the coordinator broke: {0}")]
    Transport(String),
    /// The coordinator did not answer in time.
    #[error("the coordinator did not send {0} in time")]
    Timeout(&'static str),
    /// A frame could not be decoded or encoded.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// The coordinator sent a message that has no place at this point of the session.
    #[error("the coordinator sent {got} where {expected} was expected")]
    Unexpected {
        /// The message the agent waited for.
        expected: &'static str,
        /// The message that arrived.
        got: &'static str,
    },
    /// The coordinator did not take a message in time.
    #[error("the coordinator did not take a message within the write time limit")]
    WriteTimeout,
    /// `server_hello` names another coordinator account than the owner expects.
    #[error("server_hello names the coordinator {}, but the owner expects {}", hex_address(.got), hex_address(.expected))]
    CoordinatorMismatch {
        /// The account the owner expects.
        expected: Address,
        /// The account in `server_hello`.
        got: Address,
    },
    /// `server_hello` names another chain than the owner expects.
    #[error("server_hello names the chain {got}, but the owner expects {expected}")]
    ChainMismatch {
        /// The chain the owner expects.
        expected: u64,
        /// The chain in `server_hello`.
        got: u64,
    },
    /// The coordinator's account is the provider's account.
    #[error("the coordinator and the provider must be different accounts")]
    SameAccount,
    /// The registration could not be signed.
    #[error("the registration could not be signed: {0}")]
    Sign(#[from] SignError),
    /// The acknowledgement names another session or nonce.
    #[error("the acknowledgement does not name this session and nonce")]
    SessionMismatch,
    /// The coordinator accepted a higher class than the agent claimed.
    #[error("the coordinator accepted class {accepted}, above the claimed class {claimed}")]
    ClassAboveClaim {
        /// The class in the acknowledgement.
        accepted: PrivacyClass,
        /// The class the agent claimed.
        claimed: PrivacyClass,
    },
    /// The acknowledgement is not signed by the coordinator the session named.
    #[error("the acknowledgement signature is not valid: {0}")]
    AckSignature(VerifyError),
    /// The coordinator closed the connection.
    #[error("the coordinator closed the connection")]
    Closed,
    /// The owner set class `P1` without an attestation source.
    #[error("class p1 needs an attestation source")]
    AttestationNotConfigured,
    /// The attestation source gave no bundle for this session.
    #[error("no attestation for this session: {0}")]
    Attestation(#[from] AttestationSourceError),
}

impl SessionError {
    /// Whether a new attempt would fail the same way. [`run_agent`] returns such an error
    /// and does not connect again.
    ///
    /// Only an error of the agent's own configuration is fatal. An error that comes from
    /// `server_hello` is not, because that message is not authenticated: whoever answers one
    /// connection must not be able to stop the agent for good.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            SessionError::Url | SessionError::InsecureUrl | SessionError::AttestationNotConfigured
        )
    }
}

/// Runs the agent until `shutdown` fires.
///
/// Each session runs as [`run_session`] does. When a session ends for any reason other than
/// `shutdown`, the agent waits as [`Backoff`] says and connects again. The result is `Ok`
/// after `shutdown`, and `Err` only for an error that a new attempt cannot repair.
pub async fn run_agent(
    config: AgentConfig,
    key: Arc<SigningKey>,
    backend: Arc<dyn InferenceBackend>,
    shutdown: CancellationToken,
) -> Result<(), SessionError> {
    agent_loop(&config, &key, &backend, &shutdown, &WebSocketConnector).await
}

async fn agent_loop<C: Connector>(
    config: &AgentConfig,
    key: &Arc<SigningKey>,
    backend: &Arc<dyn InferenceBackend>,
    shutdown: &CancellationToken,
    connector: &C,
) -> Result<(), SessionError> {
    let mut attempt: u32 = 0;
    loop {
        let registered = AtomicBool::new(false);
        match session(config, key, backend, shutdown, &registered, connector).await {
            Ok(()) => return Ok(()),
            Err(error) if error.is_fatal() => return Err(error),
            Err(error) => tracing::warn!(%error, "the session ended"),
        }
        if registered.load(Ordering::SeqCst) {
            attempt = 0;
        }
        let delay = config.backoff.delay(attempt, rand::random::<f64>());
        attempt = attempt.saturating_add(1);
        tracing::info!(
            delay_ms = delay.as_millis() as u64,
            "connecting again after a delay"
        );
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// Runs one session: connect, register, then serve jobs until the connection ends.
///
/// The result is `Ok` when `shutdown` fires, and `Err` with the cause when the session ends
/// any other way. Every job that is running when the session ends is stopped.
pub async fn run_session(
    config: &AgentConfig,
    key: Arc<SigningKey>,
    backend: Arc<dyn InferenceBackend>,
    shutdown: CancellationToken,
) -> Result<(), SessionError> {
    let registered = AtomicBool::new(false);
    session(
        config,
        &key,
        &backend,
        &shutdown,
        &registered,
        &WebSocketConnector,
    )
    .await
}

/// How the agent opens the message channel to a coordinator.
#[async_trait]
trait Connector: Send + Sync {
    /// The open channel.
    type Socket: Stream<Item = Result<Message, WsError>>
        + Sink<Message, Error = WsError>
        + Unpin
        + Send;

    /// Opens a channel to the coordinator of `config`.
    async fn connect(&self, config: &AgentConfig) -> Result<Self::Socket, SessionError>;
}

/// Opens an outbound WebSocket that accepts no frame above the protocol's sealed frame limit.
struct WebSocketConnector;

#[async_trait]
impl Connector for WebSocketConnector {
    type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

    async fn connect(&self, config: &AgentConfig) -> Result<Self::Socket, SessionError> {
        let url = config.coordinator_url.trim();
        let connect =
            tokio_tungstenite::connect_async_with_config(url, Some(websocket_config()), true);
        let (ws, _response) = tokio::time::timeout(config.handshake_timeout, connect)
            .await
            .map_err(|_| SessionError::Timeout("a connection"))?
            .map_err(|e| SessionError::Connect(e.to_string()))?;
        Ok(ws)
    }
}

fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_SEALED_WIRE_FRAME_BYTES))
        .max_frame_size(Some(MAX_SEALED_WIRE_FRAME_BYTES))
}

async fn session<C: Connector>(
    config: &AgentConfig,
    key: &Arc<SigningKey>,
    backend: &Arc<dyn InferenceBackend>,
    shutdown: &CancellationToken,
    registered: &AtomicBool,
    connector: &C,
) -> Result<(), SessionError> {
    check_coordinator_url(config.coordinator_url.trim(), config.allow_insecure_ws)?;
    if config.policy.allowed_class() > MAX_PLAINTEXT_CLASS && config.attestation.is_none() {
        return Err(SessionError::AttestationNotConfigured);
    }

    let endpoint = backend.private_endpoint();
    if config.policy.allowed_class() == PrivacyClass::P1 && endpoint.is_none() {
        return Err(SessionError::Attestation(AttestationSourceError::Binding(
            "P1 requires a local engine",
        )));
    }
    let opening = async {
        // The model list is read before the connection opens, so the registration is sent as
        // soon as the coordinator issues its nonce.
        let models = resolve_models(config, backend.as_ref()).await?;
        let mut ws = connector.connect(config).await?;
        let mut established = register(config, key, &models, &mut ws).await?;
        established.endpoint = endpoint;
        Ok::<_, SessionError>((ws, established, models))
    };
    let (mut ws, established, models) = tokio::select! {
        _ = shutdown.cancelled() => return Ok(()),
        opened = opening => opened?,
    };
    registered.store(true, Ordering::SeqCst);
    tracing::info!(
        provider = %hex_address(&key.address()),
        coordinator = %hex_address(&established.coordinator),
        accepted_class = %established.accepted_class,
        models = models.len(),
        "registered with the coordinator"
    );
    if established.job_key.is_some() && established.accepted_class < PrivacyClass::P1 {
        tracing::warn!("the coordinator did not accept the p1 claim; sealed jobs are refused");
    }

    let served = serve(
        config,
        key,
        backend,
        shutdown,
        &mut ws,
        established,
        &models,
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(1), ws.close()).await;
    served
}

/// Checks the scheme of the coordinator URL. `wss://` is accepted. `ws://` is accepted for a
/// loopback host, and for any host when the owner allows an unencrypted connection.
fn check_coordinator_url(url: &str, allow_insecure_ws: bool) -> Result<(), SessionError> {
    if url.starts_with("wss://") {
        return Ok(());
    }
    let Some(rest) = url.strip_prefix("ws://") else {
        return Err(SessionError::Url);
    };
    if allow_insecure_ws || is_loopback_authority(rest) {
        Ok(())
    } else {
        Err(SessionError::InsecureUrl)
    }
}

/// Whether the text after `ws://` starts with a loopback host: `127.0.0.1`, `localhost` or
/// `[::1]`, alone or with a port.
///
/// The host must be written in exactly one of these forms. Text with user information (`@`),
/// or any other spelling, is not a loopback host for this check.
fn is_loopback_authority(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let is_port = |port: &str| port.bytes().all(|b| b.is_ascii_digit());
    if let Some(bracketed) = authority.strip_prefix('[') {
        return match bracketed.split_once(']') {
            Some((host, "")) => host == "::1",
            Some((host, after)) => host == "::1" && after.strip_prefix(':').is_some_and(is_port),
            None => false,
        };
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if is_port(port) => host,
        Some(_) => return false,
        None => authority,
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

fn hex_address(address: &Address) -> String {
    flotilla_protocol::format_hex(address)
}

/// The models to offer: the configured list, or every model the engine lists.
async fn resolve_models(
    config: &AgentConfig,
    backend: &dyn InferenceBackend,
) -> Result<Vec<ModelSpec>, SessionError> {
    let models = match &config.models {
        None => backend.list_models().await?,
        Some(ids) => {
            // A configured model keeps the context window the engine states for it, when the
            // engine answers and lists it.
            let listed = backend.list_models().await.unwrap_or_default();
            let mut specs: Vec<ModelSpec> = Vec::with_capacity(ids.len());
            for id in ids {
                if specs.iter().any(|s| &s.model_id == id) {
                    continue;
                }
                let context_window = listed
                    .iter()
                    .find(|m| &m.model_id == id)
                    .map(|m| m.context_window)
                    .unwrap_or(DEFAULT_CONTEXT_WINDOW);
                specs.push(ModelSpec {
                    model_id: id.clone(),
                    context_window,
                });
            }
            specs
        }
    };
    if models.is_empty() {
        return Err(SessionError::NoModels);
    }
    Ok(models)
}

#[derive(Debug, Clone)]
struct GpuMonitor {
    binding: P1Binding,
    device: Vec<u8>,
    digest: flotilla_protocol::attestation::Measurement,
}
impl GpuMonitor {
    fn new(
        binding: P1Binding,
        bundle: &flotilla_protocol::AttestationBundle,
    ) -> Result<Self, AttestationSourceError> {
        use flotilla_protocol::attestation::{gpu_record_digest, verify_cert_chain};
        let chain = &bundle.gpu_cert_chain;
        let root = chain
            .first()
            .ok_or(AttestationSourceError::Binding("missing GPU root"))?;
        let device = verify_cert_chain(chain, std::slice::from_ref(root), unix_now())
            .map_err(|_| AttestationSourceError::Binding("invalid GPU chain"))?
            .bytes;
        let digest = gpu_record_digest(&bundle.gpu_evidence)?;
        let monitor = Self {
            binding,
            device,
            digest,
        };
        monitor.check(&bundle.gpu_evidence, &binding.session_nonce)?;
        Ok(monitor)
    }
    fn check(
        &self,
        evidence: &flotilla_protocol::NvidiaCcEvidence,
        nonce: &Bytes32,
    ) -> Result<(), AttestationSourceError> {
        flotilla_protocol::attestation::verify_nvidia_evidence(
            evidence,
            &self.device,
            nonce,
            &[self.digest],
        )?;
        Ok(())
    }
    async fn refresh(&self, source: &dyn AttestationSource) -> Result<(), AttestationSourceError> {
        let binding = P1Binding {
            session_nonce: rand::random(),
            ..self.binding
        };
        let evidence = source.gpu_status(&binding).await?;
        self.check(&evidence, &binding.session_nonce)
    }
}

/// What a completed handshake fixes for the rest of the session.
#[derive(Debug, Clone)]
struct Established {
    endpoint: Option<String>,
    monitor: Option<GpuMonitor>,
    session_id: Bytes32,
    coordinator: Address,
    domain: Eip712Domain,
    accepted_class: PrivacyClass,
    heartbeat_interval: Duration,
    /// The session's HPKE job key, for a `P1` claim.
    job_key: Option<Arc<JobKey>>,
}

async fn register<S>(
    config: &AgentConfig,
    key: &SigningKey,
    models: &[ModelSpec],
    ws: &mut S,
) -> Result<Established, SessionError>
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message, Error = WsError> + Unpin,
{
    let hello = tokio::time::timeout(config.handshake_timeout, recv_frame(ws))
        .await
        .map_err(|_| SessionError::Timeout("server_hello"))??;
    let WireMessage::ServerHello {
        session_id,
        nonce,
        coordinator,
        chain_id,
        verifying_contract,
        issued_at: _,
    } = hello
    else {
        return Err(SessionError::Unexpected {
            expected: "server_hello",
            got: hello.kind(),
        });
    };

    // `server_hello` is not signed. Nothing is signed for an account or a chain the owner
    // does not expect.
    if let Some(expected) = config.expected_coordinator {
        if coordinator != expected {
            return Err(SessionError::CoordinatorMismatch {
                expected,
                got: coordinator,
            });
        }
    }
    if let Some(expected) = config.expected_chain_id {
        if chain_id != expected {
            return Err(SessionError::ChainMismatch {
                expected,
                got: chain_id,
            });
        }
    }
    let provider = key.address();
    if coordinator == provider {
        return Err(SessionError::SameAccount);
    }
    let domain = Eip712Domain {
        chain_id,
        verifying_contract,
    };
    let class_claim = config.policy.allowed_class().min(MAX_SUPPORTED_CLASS);
    // A claim above plaintext carries a fresh job key and evidence bound to it and to this
    // session.
    let mut monitor = None;
    let (hpke_pubkey, attestation, job_key) = if class_claim > MAX_PLAINTEXT_CLASS {
        let source = config
            .attestation
            .as_ref()
            .ok_or(SessionError::AttestationNotConfigured)?;
        let job_key = JobKey::generate();
        let binding = P1Binding {
            xwing_pubkey_hash: Some(flotilla_protocol::sha256(&job_key.xwing_public_key())),
            provider,
            hpke_pubkey: job_key.public_key(),
            session_id,
            session_nonce: nonce,
        };
        let bundle = tokio::time::timeout(config.attestation_timeout, source.attest(&binding))
            .await
            .map_err(|_| SessionError::Timeout("the attestation evidence"))??;
        check_bundle_binding(&bundle, &binding)?;
        monitor = Some(GpuMonitor::new(binding, &bundle)?);
        (
            Some(binding.hpke_pubkey),
            Some(Box::new(bundle)),
            Some(Arc::new(job_key)),
        )
    } else {
        (None, None, None)
    };
    let auth = SessionAuth {
        session_id,
        nonce,
        provider,
        coordinator,
        class_claim,
    };
    let signature = key.sign_session_auth(&domain, &auth)?;
    let register = WireMessage::Register {
        xwing_pubkey: job_key.as_ref().map(|k| k.xwing_public_key()),
        session_id,
        nonce,
        provider,
        class_claim,
        profile: CapabilityProfile {
            max_concurrency: config.policy.max_concurrency(),
            vram_mb: config.vram_mb,
            est_prefill_tps: config.est_prefill_tps,
            est_decode_tps: config.est_decode_tps,
        },
        models: models.to_vec(),
        signature: signature.to_bytes().to_vec(),
        hpke_pubkey,
        attestation,
    };
    send_frame(ws, &register, config.write_timeout).await?;

    let ack = tokio::time::timeout(config.handshake_timeout, recv_frame(ws))
        .await
        .map_err(|_| SessionError::Timeout("register_ack"))??;
    let WireMessage::RegisterAck {
        session_id: ack_session,
        nonce: ack_nonce,
        accepted_class,
        heartbeat_interval_secs,
        signature: ack_signature,
    } = ack
    else {
        return Err(SessionError::Unexpected {
            expected: "register_ack",
            got: ack.kind(),
        });
    };
    check_ack(
        &domain,
        (session_id, nonce),
        (ack_session, ack_nonce),
        provider,
        coordinator,
        class_claim,
        accepted_class,
        &ack_signature,
    )?;

    Ok(Established {
        endpoint: None,
        monitor,
        session_id,
        coordinator,
        domain,
        accepted_class,
        heartbeat_interval: Duration::from_secs(heartbeat_interval_secs.clamp(1, 3600)),
        job_key,
    })
}

/// Checks a `register_ack`: it names this session and nonce, it does not raise the class
/// above the claim, and the coordinator named in `server_hello` signed it.
#[allow(clippy::too_many_arguments)]
fn check_ack(
    domain: &Eip712Domain,
    sent: (Bytes32, Bytes32),
    acked: (Bytes32, Bytes32),
    provider: Address,
    coordinator: Address,
    class_claim: PrivacyClass,
    accepted_class: PrivacyClass,
    signature: &[u8],
) -> Result<(), SessionError> {
    if sent != acked {
        return Err(SessionError::SessionMismatch);
    }
    if accepted_class > class_claim {
        return Err(SessionError::ClassAboveClaim {
            accepted: accepted_class,
            claimed: class_claim,
        });
    }
    let ack = SessionAck {
        session_id: sent.0,
        nonce: sent.1,
        provider,
        coordinator,
        accepted_class,
    };
    verify_session_ack(domain, &ack, signature).map_err(SessionError::AckSignature)
}

async fn recv_frame<S>(ws: &mut S) -> Result<WireMessage, SessionError>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        match ws.next().await {
            None => return Err(SessionError::Closed),
            Some(Err(error)) => return Err(SessionError::Transport(error.to_string())),
            Some(Ok(Message::Text(text))) => return Ok(decode_frame(text.as_bytes())?),
            Some(Ok(Message::Binary(bytes))) => return Ok(decode_frame(bytes.as_ref())?),
            Some(Ok(Message::Close(_))) => return Err(SessionError::Closed),
            // The WebSocket layer answers a ping itself.
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
        }
    }
}

/// Writes one message to the socket. A write that takes longer than `write_timeout` is an
/// error, and the session must end after it: part of the message may be on the wire.
async fn send_frame<S>(
    ws: &mut S,
    message: &WireMessage,
    write_timeout: Duration,
) -> Result<(), SessionError>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    let bytes = encode_frame(message)?;
    let text =
        String::from_utf8(bytes).map_err(|e| WireError::Malformed(e.utf8_error().to_string()))?;
    tokio::time::timeout(write_timeout, ws.send(Message::text(text)))
        .await
        .map_err(|_| SessionError::WriteTimeout)?
        .map_err(|e| SessionError::Transport(e.to_string()))
}

/// The number of completed jobs a session remembers.
const COMPLETED_JOBS_KEPT: usize = 4096;

/// The jobs that ended with a receipt in this session, up to a fixed number. When the record
/// is full, the oldest job is forgotten.
#[derive(Debug)]
struct CompletedJobs {
    capacity: usize,
    order: VecDeque<(String, Bytes32)>,
    ids: HashSet<String>,
    hashes: HashSet<Bytes32>,
}

impl CompletedJobs {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            ids: HashSet::new(),
            hashes: HashSet::new(),
        }
    }

    fn record(&mut self, job_id: &str, job_hash: Bytes32) {
        if self.capacity == 0 || self.ids.contains(job_id) || self.hashes.contains(&job_hash) {
            return;
        }
        while self.order.len() >= self.capacity {
            if let Some((old_id, old_hash)) = self.order.pop_front() {
                self.ids.remove(&old_id);
                self.hashes.remove(&old_hash);
            }
        }
        self.ids.insert(job_id.to_string());
        self.hashes.insert(job_hash);
        self.order.push_back((job_id.to_string(), job_hash));
    }

    fn has_id(&self, job_id: &str) -> bool {
        self.ids.contains(job_id)
    }

    fn has_hash(&self, job_hash: &Bytes32) -> bool {
        self.hashes.contains(job_hash)
    }
}

/// A job that is admitted and has no terminal message yet.
#[derive(Debug)]
struct RunningJob {
    cancel: CancellationToken,
    job_hash: Bytes32,
    delivery: Arc<JobDelivery>,
}

/// The cancel and the delivery state a job task shares with the session loop.
struct JobControl {
    cancel: CancellationToken,
    delivery: Arc<JobDelivery>,
}

/// Whether the chunks of one job reach the connection.
///
/// The session loop is the only writer of chunks, and it marks the first chunk it writes. A
/// cancel that comes before that withholds the job: its queued chunks are not written, and it
/// ends with `job_failed` `cancelled` and no receipt. The job fixes its outcome with
/// [`JobDelivery::settle`], so a job that is withheld never signs a receipt.
#[derive(Debug, Default)]
struct JobDelivery(AtomicU8);

impl JobDelivery {
    /// No chunk is written, and the outcome is open.
    const OPEN: u8 = 0;
    /// A chunk is written.
    const DELIVERED: u8 = 1;
    /// The job was cancelled before a chunk was written. No chunk of it is written.
    const WITHHELD: u8 = 2;
    /// The job ran to its end before a chunk was written. Its chunks are written.
    const COMMITTED: u8 = 3;

    fn advance(&self, to: u8) -> u8 {
        match self
            .0
            .compare_exchange(Self::OPEN, to, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => to,
            Err(state) => state,
        }
    }

    /// Called by the session loop before it writes a chunk. `false` means the chunk is
    /// dropped.
    fn deliver(&self) -> bool {
        self.advance(Self::DELIVERED) != Self::WITHHELD
    }

    /// Called by the session loop on a cancel: withholds a job of which no chunk is written.
    fn withhold(&self) {
        self.advance(Self::WITHHELD);
    }

    /// Called by the job when it decides its outcome. `true` means the job ends with
    /// `job_failed` `cancelled` and no receipt.
    fn settle(&self, cancelled: bool) -> bool {
        let to = if cancelled {
            Self::WITHHELD
        } else {
            Self::COMMITTED
        };
        self.advance(to) == Self::WITHHELD
    }
}

/// The parts of a job message the receipt names.
#[derive(Debug, Clone)]
struct JobSpec {
    job_id: String,
    epoch: u64,
    consumer_id: String,
    job_hash: Bytes32,
    model: ModelId,
    privacy_class: PrivacyClass,
}

/// What every job of one session shares.
struct JobContext {
    key: Arc<SigningKey>,
    backend: Arc<dyn InferenceBackend>,
    domain: Eip712Domain,
    coordinator: Address,
    cancel_grace: Duration,
}

/// The last two messages of a job that ran: the final chunk, then the signed `job_done`.
struct FinalMessages {
    last_chunk: WireMessage,
    done: WireMessage,
}

/// How a job ended.
enum JobEnd {
    /// The final chunk and the signed `job_done`.
    Done(Box<FinalMessages>),
    /// The reason for `job_failed`.
    Failed(JobFailedReason),
    /// The session ended first. Nothing more is sent.
    SessionGone,
}

/// What a job task reports when it ends.
struct JobReport {
    /// The generation rate of a job that ran to its end, in tokens per second.
    decode_tps: Option<f64>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
async fn serve<S>(
    config: &AgentConfig,
    key: &Arc<SigningKey>,
    backend: &Arc<dyn InferenceBackend>,
    shutdown: &CancellationToken,
    ws: &mut S,
    established: Established,
    models: &[ModelSpec],
) -> Result<(), SessionError>
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message, Error = WsError> + Unpin,
{
    let context = Arc::new(JobContext {
        key: Arc::clone(key),
        backend: Arc::clone(backend),
        domain: established.domain,
        coordinator: established.coordinator,
        cancel_grace: config.cancel_grace,
    });
    let served: HashSet<&ModelId> = models.iter().map(|m| &m.model_id).collect();
    let sealed_session = SealedSession {
        accepted_class: established.accepted_class,
        job_key: established.job_key.as_deref(),
        provider: key.address(),
        session_id: established.session_id,
    };

    // A job is in `jobs` from its admission until its terminal message is written to the
    // socket. Chunks and terminal messages of a job that is not in `jobs` are dropped, so a
    // job cannot get a second terminal message.
    let mut jobs: HashMap<String, RunningJob> = HashMap::new();
    let mut seen_sealed = HashSet::new();
    let mut completed = CompletedJobs::new(COMPLETED_JOBS_KEPT);
    let write_timeout = config.write_timeout;
    let mut tasks: JoinSet<JobReport> = JoinSet::new();
    let (out_tx, mut out_rx) = mpsc::channel::<WireMessage>(256);
    let mut observed_decode_tps: Option<f64> = None;

    let mut heartbeat = tokio::time::interval(established.heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let endpoint = established.endpoint.clone();
    let monitor = established
        .monitor
        .as_ref()
        .filter(|_| established.accepted_class == PrivacyClass::P1);
    let guard = async {
        let Some(monitor) = monitor else {
            return std::future::pending::<SessionError>().await;
        };
        let Some(source) = config.attestation.as_ref() else {
            return SessionError::AttestationNotConfigured;
        };
        loop {
            if endpoint.is_none() || backend.private_endpoint() != endpoint {
                return SessionError::Attestation(AttestationSourceError::Binding(
                    "local engine endpoint changed",
                ));
            }
            match tokio::time::timeout(Duration::from_secs(2), monitor.refresh(source.as_ref()))
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return SessionError::Attestation(e),
                Err(_) => return SessionError::Timeout("GPU status"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::pin!(guard);
    let result = loop {
        tokio::select! {
            biased;
            error = &mut guard => break Err(error),
            _ = shutdown.cancelled() => break Ok(()),

            _ = heartbeat.tick() => {
                let beat = WireMessage::Heartbeat(Heartbeat {
                    queue_depth: 0,
                    inflight_jobs: u32::try_from(jobs.len()).unwrap_or(u32::MAX),
                    memory_pressure_pct: 0,
                    thermal_throttled: false,
                    observed_decode_tps,
                });
                if let Err(error) = send_frame(ws, &beat, write_timeout).await {
                    break Err(error);
                }
            }

            Some(message) = out_rx.recv() => {
                let forwarded =
                    forward_job_message(ws, &mut jobs, &mut completed, message, write_timeout)
                        .await;
                if let Err(error) = forwarded {
                    break Err(error);
                }
            }

            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(JobReport { decode_tps: Some(rate) }) = joined {
                    observed_decode_tps = Some(match observed_decode_tps {
                        Some(previous) => 0.8 * previous + 0.2 * rate,
                        None => rate,
                    });
                }
            }

            frame = recv_frame(ws) => {
                let message = match frame {
                    Ok(message) => message,
                    Err(error) => break Err(error),
                };
                match message {
                    WireMessage::JobDispatch {
                        job_id,
                        epoch,
                        consumer_id,
                        job_hash,
                        model,
                        privacy_class,
                        prompt_json,
                        max_tokens,
                        stream: _,
                        sealed_request,
                    } => {
                        if privacy_class == PrivacyClass::P1 {
                            if monitor.is_some() && (endpoint.is_none() || backend.private_endpoint() != endpoint) {
                                break Err(SessionError::Attestation(AttestationSourceError::Binding("local engine endpoint changed")));
                            }
                            // Rotate the session instead of evicting replay protection.
                            if seen_sealed.len() >= 65536 {
                                break Err(SessionError::Closed);
                            }
                            if !seen_sealed.insert(job_id.clone()) {
                                tracing::warn!("replayed sealed job");
                                continue;
                            }
                        }
                        if jobs.contains_key(&job_id) {
                            tracing::warn!(%job_id, "a job with this identifier is running; the second job message is ignored");
                            continue;
                        }
                        if completed.has_id(&job_id) {
                            // The job has its one terminal message, so no second one is sent.
                            tracing::warn!(%job_id, "a job with this identifier is complete; the second job message is ignored");
                            continue;
                        }
                        // A job hash gets at most one receipt in a session, so a job hash that
                        // is running under another identifier is refused too.
                        if completed.has_hash(&job_hash)
                            || jobs.values().any(|running| running.job_hash == job_hash)
                        {
                            tracing::warn!(%job_id, "a job with this job hash is running or complete; the job is refused");
                            let failed = WireMessage::JobFailed {
                                job_id,
                                reason: JobFailedReason::CouldNotOpen,
                            };
                            if let Err(error) = send_frame(ws, &failed, write_timeout).await {
                                break Err(error);
                            }
                            continue;
                        }
                        // A job above plaintext class, or any job with a sealed request, takes
                        // the sealed path. A plaintext job never reaches it, and a sealed job
                        // never reaches the plaintext path.
                        let admitted = if privacy_class > MAX_PLAINTEXT_CLASS
                            || sealed_request.is_some()
                        {
                            admit_sealed(
                                &config.policy,
                                &sealed_session,
                                &served,
                                SealedDispatch {
                                    job_id: &job_id,
                                    model: &model,
                                    privacy_class,
                                    prompt_json: &prompt_json,
                                    sealed_request: sealed_request.as_ref(),
                                    max_tokens,
                                },
                            )
                            .map(|(permit, request, sealed)| (permit, request, Some(sealed)))
                        } else {
                            admit(
                                &config.policy,
                                established.accepted_class,
                                &served,
                                &model,
                                privacy_class,
                                &prompt_json,
                                max_tokens,
                            )
                            .map(|(permit, request)| (permit, request, None))
                        };
                        match admitted {
                            Err(reason) => {
                                tracing::info!(%job_id, reason = reason.as_str(), "the job is refused");
                                let failed = WireMessage::JobFailed { job_id, reason };
                                if let Err(error) = send_frame(ws, &failed, write_timeout).await {
                                    break Err(error);
                                }
                            }
                            Ok((permit, request, sealed)) => {
                                let cancel = CancellationToken::new();
                                let delivery = Arc::new(JobDelivery::default());
                                jobs.insert(
                                    job_id.clone(),
                                    RunningJob {
                                        cancel: cancel.clone(),
                                        job_hash,
                                        delivery: Arc::clone(&delivery),
                                    },
                                );
                                let spec = JobSpec {
                                    job_id,
                                    epoch,
                                    consumer_id,
                                    job_hash,
                                    model,
                                    privacy_class,
                                };
                                tasks.spawn(job_task(
                                    Arc::clone(&context),
                                    spec,
                                    request,
                                    sealed,
                                    permit,
                                    JobControl { cancel, delivery },
                                    out_tx.clone(),
                                ));
                            }
                        }
                    }
                    WireMessage::JobCancel { job_id } => {
                        if let Some(running) = jobs.get(&job_id) {
                            tracing::info!(%job_id, "the coordinator cancelled the job");
                            running.delivery.withhold();
                            running.cancel.cancel();
                        }
                    }
                    other => {
                        break Err(SessionError::Unexpected {
                            expected: "job_dispatch or job_cancel",
                            got: other.kind(),
                        });
                    }
                }
            }
        }
    };

    // Every running job stops with the session.
    for running in jobs.values() {
        running.cancel.cancel();
    }
    if result.is_ok() {
        // On a requested stop the socket is still open, so each job may still send its
        // terminal message. The grace time limits the whole step, the writes included.
        let drain = async {
            while !jobs.is_empty() {
                let Some(message) = out_rx.recv().await else {
                    break;
                };
                let forwarded =
                    forward_job_message(ws, &mut jobs, &mut completed, message, write_timeout)
                        .await;
                if forwarded.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(config.cancel_grace, drain).await;
    }
    tasks.shutdown().await;
    result
}

/// Writes one message of a job to the socket, when the job has no terminal message yet. A
/// terminal message removes the job, and a `job_done` adds it to the completed jobs. A chunk
/// of a withheld job is dropped.
async fn forward_job_message<S>(
    ws: &mut S,
    jobs: &mut HashMap<String, RunningJob>,
    completed: &mut CompletedJobs,
    message: WireMessage,
    write_timeout: Duration,
) -> Result<(), SessionError>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    let (job_id, terminal) = match &message {
        WireMessage::JobChunk { job_id, .. } => (job_id, false),
        WireMessage::JobDone { job_id, .. } | WireMessage::JobFailed { job_id, .. } => {
            (job_id, true)
        }
        _ => return Ok(()),
    };
    let Some(running) = jobs.get(job_id) else {
        return Ok(());
    };
    if !terminal && !running.delivery.deliver() {
        return Ok(());
    }
    if terminal {
        jobs.remove(job_id);
    }
    if let WireMessage::JobDone {
        job_id, receipt, ..
    } = &message
    {
        completed.record(job_id, receipt.job_hash);
    }
    send_frame(ws, &message, write_timeout).await
}

/// Decides whether a plaintext job may start.
///
/// The checks that end the job for every provider come first (the class, then the request
/// text), so a job that no provider can run is not sent to another one. The checks that only
/// this provider fails come after: the model, the availability window and the concurrency
/// limit.
fn admit(
    policy: &OwnerPolicy,
    accepted_class: PrivacyClass,
    served: &HashSet<&ModelId>,
    model: &ModelId,
    privacy_class: PrivacyClass,
    prompt_json: &str,
    max_tokens: Option<u32>,
) -> Result<(JobPermit, BackendRequest), JobFailedReason> {
    // A plaintext job above plaintext class is refused whatever class the coordinator
    // accepted: such a job must arrive sealed.
    if privacy_class > accepted_class || privacy_class > MAX_PLAINTEXT_CLASS {
        return Err(JobFailedReason::CouldNotOpen);
    }
    let request = parse_job_request(model, prompt_json, max_tokens)?;
    if !served.contains(model) {
        return Err(JobFailedReason::ModelNotLoaded);
    }
    let permit = policy.admit(privacy_class)?;
    Ok((permit, request))
}

/// What the sealed path needs to know about the session.
struct SealedSession<'a> {
    accepted_class: PrivacyClass,
    job_key: Option<&'a JobKey>,
    provider: Address,
    session_id: Bytes32,
}

/// The fields of a job message the sealed path reads.
struct SealedDispatch<'a> {
    job_id: &'a str,
    model: &'a ModelId,
    privacy_class: PrivacyClass,
    prompt_json: &'a str,
    sealed_request: Option<&'a SealedRequestWire>,
    max_tokens: Option<u32>,
}

/// An opened sealed job: the context its response key comes from, and the binding of its
/// chunks.
struct SealedJob {
    response: ResponseContext,
    chunk_binding: [Vec<u8>; 2],
}

/// Decides whether a sealed job may start, and opens it.
///
/// The order is: the class against the session (`could_not_open`), the session's job key
/// (`provider_mismatch`), the sealed request and its opening under the job binding
/// (`could_not_open`), the opened text (`plaintext_carries_model`, `malformed`,
/// `parameters_unsupported`), then the model, the availability window and the concurrency
/// limit. The opened text is zeroized once the engine request is built.
fn admit_sealed(
    policy: &OwnerPolicy,
    session: &SealedSession<'_>,
    served: &HashSet<&ModelId>,
    job: SealedDispatch<'_>,
) -> Result<(JobPermit, BackendRequest, SealedJob), JobFailedReason> {
    if job.privacy_class != PrivacyClass::P1 || session.accepted_class < PrivacyClass::P1 {
        return Err(JobFailedReason::CouldNotOpen);
    }
    let job_key = session.job_key.ok_or(JobFailedReason::ProviderMismatch)?;
    let sealed = match job.sealed_request {
        Some(sealed) if job.prompt_json.is_empty() => sealed,
        _ => return Err(JobFailedReason::CouldNotOpen),
    };
    let (plaintext, response, chunk_binding) =
        if let (Some(suite), Some(padding)) = (sealed.suite, sealed.padding_profile) {
            let aad = flotilla_protocol::sealed_request_aad_v3(
                suite,
                padding,
                &session.provider,
                &session.session_id,
                job.job_id,
                job.model,
            );
            let req = sealed
                .decode_request()
                .map_err(|_| JobFailedReason::CouldNotOpen)?;
            let (plain, ctx) = job_key
                .open_v3(suite, padding, &req, &aad)
                .map_err(|_| JobFailedReason::CouldNotOpen)?;
            (
                plain,
                ctx,
                [false, true].map(|last| {
                    flotilla_protocol::sealed_chunk_aad_v3(
                        suite,
                        padding,
                        &session.provider,
                        &session.session_id,
                        job.job_id,
                        job.model,
                        last,
                    )
                }),
            )
        } else {
            let req = sealed
                .to_sealed()
                .map_err(|_| JobFailedReason::CouldNotOpen)?;
            let aad = sealed_request_aad(
                &session.provider,
                &session.session_id,
                job.job_id,
                job.model,
            );
            let (plain, ctx) = job_key
                .open(&req, &aad)
                .map_err(|_| JobFailedReason::CouldNotOpen)?;
            let binding = sealed_chunk_aad(
                &session.provider,
                &session.session_id,
                job.job_id,
                job.model,
            );
            (plain, ctx, [binding.clone(), binding])
        };
    let request = parse_sealed_job_request(job.model, &plaintext, job.max_tokens)?;
    drop(plaintext);
    if !served.contains(job.model) {
        return Err(JobFailedReason::ModelNotLoaded);
    }
    let permit = policy.admit(job.privacy_class)?;
    Ok((
        permit,
        request,
        SealedJob {
            response,
            chunk_binding,
        },
    ))
}

/// Runs one job and sends its one terminal message. The owner's slot is held until the task
/// ends.
async fn job_task(
    context: Arc<JobContext>,
    spec: JobSpec,
    request: BackendRequest,
    sealed: Option<SealedJob>,
    permit: JobPermit,
    control: JobControl,
    out: mpsc::Sender<WireMessage>,
) -> JobReport {
    let _permit = permit;
    let JobControl { cancel, delivery } = control;
    let job_id = spec.job_id.clone();
    let run = AssertUnwindSafe(run_job(
        &context, spec, request, sealed, &cancel, &delivery, &out,
    ))
    .catch_unwind();
    let (end, decode_tps) = match run.await {
        Ok(ended) => ended,
        Err(_) => {
            tracing::error!(%job_id, "the engine driver stopped unexpectedly");
            (JobEnd::Failed(JobFailedReason::RunFailed), None)
        }
    };
    match end {
        JobEnd::Done(messages) => {
            let FinalMessages { last_chunk, done } = *messages;
            if out.send(last_chunk).await.is_ok() {
                let _ = out.send(done).await;
            }
        }
        JobEnd::Failed(reason) => {
            tracing::info!(%job_id, reason = reason.as_str(), "the job failed");
            let _ = out.send(WireMessage::JobFailed { job_id, reason }).await;
        }
        JobEnd::SessionGone => {}
    }
    JobReport { decode_tps }
}

/// Streams the chunks of one job and decides its terminal message.
async fn run_job(
    context: &JobContext,
    spec: JobSpec,
    request: BackendRequest,
    sealed: Option<SealedJob>,
    cancel: &CancellationToken,
    delivery: &JobDelivery,
    out: &mpsc::Sender<WireMessage>,
) -> (JobEnd, Option<f64>) {
    // No receipt is signed for a class the agent cannot run, whatever admitted the job. A job
    // above plaintext class runs only with a sealed response stream, and a plaintext job
    // never has one.
    if spec.privacy_class > MAX_SUPPORTED_CLASS
        || (spec.privacy_class > MAX_PLAINTEXT_CLASS) != sealed.is_some()
    {
        return (JobEnd::Failed(JobFailedReason::CouldNotOpen), None);
    }
    let sealed = sealed.map(SealedStream::start);
    let started_at = unix_now();
    let started = Instant::now();
    let input_estimate = request.estimate_input_tokens();

    let (tx, mut rx) = mpsc::channel::<BackendEvent>(64);
    let run = context.backend.run_chat(request, tx, cancel.clone());
    tokio::pin!(run);
    let grace = async {
        cancel.cancelled().await;
        tokio::time::sleep(context.cancel_grace).await;
    };
    tokio::pin!(grace);

    let mut stream = ChunkStream {
        job_id: &spec.job_id,
        out,
        cancel,
        next_seq: 0,
        output_bytes: 0,
        finish_reason: None,
        sealed,
    };
    let mut events_open = true;

    // `None` means the engine call did not stop within the grace time after a cancel.
    let result: Option<Result<BackendUsage, BackendError>> = loop {
        tokio::select! {
            biased;
            event = rx.recv(), if events_open => match event {
                Some(event) => {
                    if let Err(error) = stream.relay(event).await {
                        return (error.end(&spec.job_id), None);
                    }
                }
                None => events_open = false,
            },
            result = &mut run => break Some(result),
            _ = &mut grace => break None,
        }
    };
    while let Ok(event) = rx.try_recv() {
        if let Err(error) = stream.relay(event).await {
            return (error.end(&spec.job_id), None);
        }
    }

    let cancelled = cancel.is_cancelled();
    let chunks = stream.next_seq;
    // A job cancelled before any of its chunks is written ends with no receipt, also when it
    // has chunks in the outbound queue. The session loop then drops those chunks.
    if delivery.settle(cancelled) {
        return (JobEnd::Failed(JobFailedReason::Cancelled), None);
    }
    let usage = match result {
        Some(Ok(usage)) => usage,
        Some(Err(error)) if !cancelled => {
            tracing::warn!(job_id = %spec.job_id, %error, "the engine failed");
            // A job that already produced output must not run again on another provider.
            let reason = if chunks == 0 {
                error.reason
            } else {
                JobFailedReason::RunFailed
            };
            return (JobEnd::Failed(reason), None);
        }
        // Cancelled after output, and the engine call gave no counts: the receipt covers the
        // text that was sent. Counts the engine call returns are kept as they are.
        Some(Err(_)) | None => BackendUsage {
            input_tokens: input_estimate,
            output_tokens: estimate_tokens(stream.output_bytes),
        },
    };

    let finish_reason = if cancelled {
        None
    } else {
        Some(
            stream
                .finish_reason
                .take()
                .unwrap_or_else(|| "stop".to_string()),
        )
    };
    let last_chunk = match stream.sealed.as_mut() {
        Some(sealed) => {
            let plaintext = SealedChunkPlaintext {
                delta: String::new(),
                finish_reason,
                logprobs: None,
            };
            match sealed.seal(&spec.job_id, &plaintext, true) {
                Ok(chunk) => chunk,
                Err(()) => {
                    tracing::error!(job_id = %spec.job_id, "the final chunk could not be sealed");
                    return (JobEnd::Failed(JobFailedReason::RunFailed), None);
                }
            }
        }
        None => WireMessage::JobChunk {
            job_id: spec.job_id.clone(),
            seq: chunks,
            delta_content: String::new(),
            finish_reason,
            last: true,
            logprobs: None,
            sealed_chunk: None,
        },
    };

    let receipt = Receipt {
        epoch: spec.epoch,
        job_hash: spec.job_hash,
        model_id: spec.model.clone(),
        privacy_class: spec.privacy_class,
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        provider: context.key.address(),
        consumer_id: spec.consumer_id.clone(),
        coordinator: context.coordinator,
        started_at,
        completed_at: unix_now().max(started_at),
    };
    // The receipt is signed before the final chunk is sent, so a job never ends its stream
    // and then fails.
    let signature = match context.key.sign_receipt(&context.domain, &receipt) {
        Ok(signature) => signature,
        Err(error) => {
            tracing::error!(job_id = %spec.job_id, %error, "the receipt could not be signed");
            return (JobEnd::Failed(JobFailedReason::RunFailed), None);
        }
    };

    let done = WireMessage::JobDone {
        job_id: spec.job_id.clone(),
        receipt,
        provider_signature: signature.to_bytes().to_vec(),
    };

    let elapsed = started.elapsed().as_secs_f64();
    let decode_tps = (!cancelled && usage.output_tokens > 0 && elapsed > 0.0)
        .then(|| usage.output_tokens as f64 / elapsed)
        .filter(|rate| rate.is_finite());
    (
        JobEnd::Done(Box::new(FinalMessages { last_chunk, done })),
        decode_tps,
    )
}

/// The most text bytes one sealed chunk carries. Escaped as JSON, this many bytes stay well
/// inside [`MAX_CHUNK_PLAINTEXT_BYTES`], so a longer delta is split across chunks.
const SEALED_DELTA_PIECE_BYTES: usize = 8 * 1024;

/// The response stream of a sealed job: its key and the binding of its chunks.
struct SealedStream {
    key: ResponseKey,
    binding: [Vec<u8>; 2],
}

impl SealedStream {
    /// Exports the stream's key under a fresh random salt.
    fn start(job: SealedJob) -> Self {
        let mut salt = [0u8; 32];
        rand::fill(&mut salt);
        Self {
            key: job.response.response_key(salt),
            binding: job.chunk_binding,
        }
    }

    /// Seals the next chunk. Chunk 0 carries the salt. The frame carries no plaintext.
    fn seal(
        &mut self,
        job_id: &str,
        plaintext: &SealedChunkPlaintext,
        last: bool,
    ) -> Result<WireMessage, ()> {
        let seq = self.key.next_sequence();
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(plaintext).map_err(|_| ())?);
        let chunk = self
            .key
            .seal_chunk_bound(&bytes, last, &self.binding[usize::from(last)])
            .map_err(|_| ())?;
        let salt = (seq == 0).then(|| *self.key.salt());
        Ok(WireMessage::JobChunk {
            job_id: job_id.to_string(),
            seq,
            delta_content: String::new(),
            finish_reason: None,
            last,
            logprobs: None,
            sealed_chunk: Some(SealedChunkWire::from_sealed(&chunk, salt)),
        })
    }
}

/// Why a chunk was not relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayError {
    /// The session ended.
    SessionGone,
    /// A sealed chunk could not be sealed.
    Seal,
}

impl RelayError {
    /// How the job ends after this error.
    fn end(self, job_id: &str) -> JobEnd {
        match self {
            RelayError::SessionGone => JobEnd::SessionGone,
            RelayError::Seal => {
                tracing::error!(%job_id, "a chunk could not be sealed");
                JobEnd::Failed(JobFailedReason::RunFailed)
            }
        }
    }
}

/// The chunk sequence of one job.
struct ChunkStream<'a> {
    job_id: &'a str,
    out: &'a mpsc::Sender<WireMessage>,
    cancel: &'a CancellationToken,
    next_seq: u64,
    output_bytes: usize,
    finish_reason: Option<String>,
    /// The response stream of a sealed job. With `Some`, every chunk is sealed.
    sealed: Option<SealedStream>,
}

impl ChunkStream<'_> {
    /// Sends a piece of text as the next chunk, or keeps the finish reason for the final
    /// chunk.
    ///
    /// A cancelled job sends no more text. A cancel also ends the wait for room in the
    /// outbound queue, so a full queue cannot hold up a cancel. The text that was not sent is
    /// not counted. Room is reserved before a chunk is sealed, so a sealed chunk is always
    /// sent and the sealed sequence never skips a number.
    async fn relay(&mut self, event: BackendEvent) -> Result<(), RelayError> {
        match event {
            BackendEvent::Delta { text, logprobs } => {
                if text.is_empty() {
                    return Ok(());
                }
                let logprobs = wire_logprobs(logprobs);
                if self.sealed.is_none() {
                    let length = text.len();
                    let chunk = WireMessage::JobChunk {
                        job_id: self.job_id.to_string(),
                        seq: self.next_seq,
                        delta_content: text,
                        finish_reason: None,
                        last: false,
                        logprobs,
                        sealed_chunk: None,
                    };
                    return self.send(chunk, length).await;
                }
                let pieces = split_text(&text, SEALED_DELTA_PIECE_BYTES);
                let count = pieces.len();
                let mut logprobs = logprobs;
                for (index, piece) in pieces.into_iter().enumerate() {
                    // The log-probabilities go with the last piece of the delta.
                    let piece_logprobs = if index + 1 == count {
                        logprobs.take()
                    } else {
                        None
                    };
                    if !self.send_sealed(piece, piece_logprobs).await? {
                        return Ok(());
                    }
                }
                Ok(())
            }
            BackendEvent::Finish(reason) => {
                self.finish_reason = Some(reason);
                Ok(())
            }
        }
    }

    /// Sends a plaintext chunk of `length` text bytes, unless the job is cancelled first.
    async fn send(&mut self, chunk: WireMessage, length: usize) -> Result<(), RelayError> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Ok(()),
            sent = self.out.send(chunk) => sent.map_err(|_| RelayError::SessionGone)?,
        }
        self.output_bytes += length;
        self.next_seq += 1;
        Ok(())
    }

    /// Seals and sends one piece of text. The result is `false` when the job is cancelled
    /// before the chunk is sealed.
    async fn send_sealed(
        &mut self,
        text: &str,
        logprobs: Option<Vec<TokenLogprob>>,
    ) -> Result<bool, RelayError> {
        let permit = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Ok(false),
            permit = self.out.reserve() => permit.map_err(|_| RelayError::SessionGone)?,
        };
        let Some(sealed) = self.sealed.as_mut() else {
            return Err(RelayError::Seal);
        };
        let mut plaintext = SealedChunkPlaintext {
            delta: text.to_string(),
            finish_reason: None,
            logprobs,
        };
        // Log-probabilities that would not fit in one chunk are left out; the text still goes.
        if plaintext.logprobs.is_some()
            && serde_json::to_vec(&plaintext).map_or(true, |b| b.len() > MAX_CHUNK_PLAINTEXT_BYTES)
        {
            plaintext.logprobs = None;
        }
        let chunk = sealed
            .seal(self.job_id, &plaintext, false)
            .map_err(|()| RelayError::Seal)?;
        permit.send(chunk);
        self.output_bytes += text.len();
        self.next_seq += 1;
        Ok(true)
    }
}

/// Splits `text` into pieces of at most `max` bytes, each ending on a character boundary.
fn split_text(text: &str, max: usize) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut cut = max;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            cut = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        let (piece, tail) = rest.split_at(cut);
        pieces.push(piece);
        rest = tail;
    }
    if !rest.is_empty() {
        pieces.push(rest);
    }
    pieces
}

/// The log-probabilities a chunk may carry on the wire.
///
/// A frame with an entry outside the protocol's limits cannot be encoded, and a frame that
/// cannot be encoded ends the session. So a list with such an entry, a list above the chunk
/// limit, and an empty list are all left out. The text of the chunk is still sent.
fn wire_logprobs(logprobs: Option<Vec<TokenLogprob>>) -> Option<Vec<TokenLogprob>> {
    logprobs.filter(|entries| {
        !entries.is_empty()
            && entries.len() <= MAX_CHUNK_LOGPROBS
            && entries.iter().all(|entry| entry.validate().is_ok())
    })
}

#[cfg(test)]
mod tests;
