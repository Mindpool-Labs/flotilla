//! Session tests against a loopback coordinator and a scripted engine.

use super::*;
use std::sync::atomic::AtomicUsize;

use async_trait::async_trait;
use flotilla_protocol::{verify_provider_signature, verify_session_auth};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::guardrails::ScheduleWindow;

const CHAIN_ID: u64 = 137;
const CONTRACT: Address = [0x55; 20];
const WAIT: Duration = Duration::from_secs(5);

fn domain() -> Eip712Domain {
    Eip712Domain {
        chain_id: CHAIN_ID,
        verifying_contract: CONTRACT,
    }
}

fn coordinator_key() -> SigningKey {
    SigningKey::from_bytes(&[0x0c; 32]).unwrap()
}

fn provider_key() -> Arc<SigningKey> {
    Arc::new(SigningKey::from_bytes(&[0x0a; 32]).unwrap())
}

fn model() -> ModelId {
    ModelId::new("test-model").unwrap()
}

// ---- a scripted engine ----

/// The engine reads the first message of a job as its script.
struct ScriptedBackend {
    /// `hold` scripts wait here until the test adds a permit.
    gate: Semaphore,
    started: AtomicUsize,
    endpoint_changed: AtomicBool,
}

impl ScriptedBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            gate: Semaphore::new(0),
            started: AtomicUsize::new(0),
            endpoint_changed: AtomicBool::new(false),
        })
    }
}

const USAGE: BackendUsage = BackendUsage {
    input_tokens: 21,
    output_tokens: 3,
};

/// The counts the `hold-reported` script returns when it is cancelled. They differ from any
/// estimate.
const REPORTED_AT_CANCEL: BackendUsage = BackendUsage {
    input_tokens: 77,
    output_tokens: 55,
};

#[async_trait]
impl InferenceBackend for ScriptedBackend {
    fn private_endpoint(&self) -> Option<String> {
        (!self.endpoint_changed.load(Ordering::SeqCst)).then(|| "in-process".into())
    }
    async fn list_models(&self) -> Result<Vec<ModelSpec>, BackendError> {
        Ok(vec![ModelSpec {
            model_id: model(),
            context_window: 8192,
        }])
    }

    async fn run_chat(
        &self,
        req: BackendRequest,
        tx: mpsc::Sender<BackendEvent>,
        cancel: CancellationToken,
    ) -> Result<BackendUsage, BackendError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        let partial = |bytes: usize| BackendUsage {
            input_tokens: 21,
            output_tokens: estimate_tokens(bytes),
        };
        let delta = |text: &str| BackendEvent::delta(text);
        match req.messages[0].content.as_str() {
            "reply" => {
                for text in ["Hel", "", "lo", "!"] {
                    tx.send(delta(text)).await.unwrap();
                }
                tx.send(BackendEvent::Finish("length".into()))
                    .await
                    .unwrap();
                Ok(USAGE)
            }
            "reply-logprobs" => {
                let entry = |token: &str, logprob: f64| TokenLogprob {
                    token: token.to_string(),
                    logprob,
                    top_logprobs: vec![flotilla_protocol::TopLogprob {
                        token: token.to_string(),
                        logprob,
                    }],
                };
                let with = |text: &str, logprobs: Vec<TokenLogprob>| BackendEvent::Delta {
                    text: text.to_string(),
                    logprobs: Some(logprobs),
                };
                // The request fields, as the engine driver gets them.
                let fields = format!(
                    "seed={:?} logprobs={} top={:?}",
                    req.seed, req.logprobs, req.top_logprobs
                );
                tx.send(delta(&fields)).await.unwrap();
                tx.send(with("Hel", vec![entry("H", -0.25), entry("el", -1.5)]))
                    .await
                    .unwrap();
                // Entries the wire does not accept: the text still goes out.
                tx.send(with("lo", vec![entry("lo", f64::NAN)]))
                    .await
                    .unwrap();
                tx.send(with("!", vec![entry("!", 0.5)])).await.unwrap();
                tx.send(with("?", vec![entry("?", -0.1); MAX_CHUNK_LOGPROBS + 1]))
                    .await
                    .unwrap();
                tx.send(with(".", Vec::new())).await.unwrap();
                Ok(USAGE)
            }
            "reply-plain" => {
                tx.send(delta("ok")).await.unwrap();
                Ok(USAGE)
            }
            "hold" => {
                tx.send(delta("abcd")).await.unwrap();
                tx.send(delta("efgh")).await.unwrap();
                tokio::select! {
                    _ = cancel.cancelled() => Ok(partial(8)),
                    permit = self.gate.acquire() => {
                        permit.unwrap().forget();
                        tx.send(delta("done")).await.unwrap();
                        Ok(USAGE)
                    }
                }
            }
            "hold-reported" => {
                tx.send(delta("abcd")).await.unwrap();
                cancel.cancelled().await;
                Ok(REPORTED_AT_CANCEL)
            }
            "flood" => {
                let text = "x".repeat(8 * 1024);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return Ok(partial(0)),
                        sent = tx.send(delta(&text)) => {
                            if sent.is_err() {
                                return Ok(partial(0));
                            }
                        }
                    }
                }
            }
            "hold-silent" => {
                tokio::select! {
                    _ = cancel.cancelled() => Ok(partial(0)),
                    permit = self.gate.acquire() => {
                        permit.unwrap().forget();
                        Ok(USAGE)
                    }
                }
            }
            "cancel-then-error" => {
                tx.send(delta("abcd")).await.unwrap();
                cancel.cancelled().await;
                Err(BackendError::new(
                    JobFailedReason::RunFailed,
                    "stream broke",
                ))
            }
            "reply-secret" => {
                for text in ["secret words: ", "café ", "tango-7 !"] {
                    tx.send(delta(text)).await.unwrap();
                }
                tx.send(BackendEvent::Finish("stop".into())).await.unwrap();
                Ok(USAGE)
            }
            "reply-long" => {
                tx.send(delta(&"é".repeat(10 * 1024))).await.unwrap();
                Ok(USAGE)
            }
            "finish-only" => {
                tx.send(BackendEvent::Finish("length".into()))
                    .await
                    .unwrap();
                Ok(USAGE)
            }
            "fail-early" => Err(BackendError::new(JobFailedReason::OutOfMemory, "oom")),
            "fail-late" => {
                tx.send(delta("partial")).await.unwrap();
                Err(BackendError::new(JobFailedReason::OutOfMemory, "oom"))
            }
            "ignore-cancel" => {
                tx.send(delta("abcd")).await.unwrap();
                std::future::pending::<()>().await;
                unreachable!()
            }
            "ignore-cancel-silent" => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            "panic" => panic!("scripted engine panic"),
            other => panic!("no script named {other}"),
        }
    }
}

// ---- an in-memory coordinator ----

type Ws = WebSocketStream<DuplexStream>;

/// A byte stream a test WebSocket runs on: an in-memory pipe or a TCP connection.
trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}

/// Hands the agent one end of an in-memory byte pipe and the coordinator the other end.
struct PipeConnector {
    accepted: mpsc::UnboundedSender<Ws>,
    /// The number of connection attempts.
    attempts: AtomicUsize,
    /// When set, every attempt fails as a refused connection does.
    refuse: AtomicBool,
}

#[async_trait]
impl Connector for Arc<PipeConnector> {
    type Socket = Ws;

    async fn connect(&self, _config: &AgentConfig) -> Result<Ws, SessionError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(SessionError::Connect("refused".into()));
        }
        let (near, far) = tokio::io::duplex(64 * 1024);
        let client =
            WebSocketStream::from_raw_socket(near, Role::Client, Some(websocket_config())).await;
        let server = WebSocketStream::from_raw_socket(far, Role::Server, None).await;
        self.accepted
            .send(server)
            .map_err(|_| SessionError::Connect("the coordinator is gone".into()))?;
        Ok(client)
    }
}

struct Coordinator {
    connector: Arc<PipeConnector>,
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Ws>>,
    key: SigningKey,
    url: String,
    sessions: AtomicUsize,
}

struct Registered {
    session_id: Bytes32,
    nonce: Bytes32,
    provider: Address,
    class_claim: PrivacyClass,
    profile: CapabilityProfile,
    models: Vec<ModelSpec>,
    hpke_pubkey: Option<Bytes32>,
    xwing_pubkey: Option<Vec<u8>>,
    attestation: Option<Box<flotilla_protocol::AttestationBundle>>,
}

impl Coordinator {
    async fn start() -> Self {
        let (accepted, incoming) = mpsc::unbounded_channel();
        Self {
            connector: Arc::new(PipeConnector {
                accepted,
                attempts: AtomicUsize::new(0),
                refuse: AtomicBool::new(false),
            }),
            incoming: tokio::sync::Mutex::new(incoming),
            key: coordinator_key(),
            url: "wss://coordinator.test/ws/provider".to_string(),
            sessions: AtomicUsize::new(0),
        }
    }

    async fn accept(&self) -> Ws {
        tokio::time::timeout(WAIT, self.incoming.lock().await.recv())
            .await
            .expect("the agent connects")
            .expect("the connector is open")
    }

    /// Sends `server_hello` and checks the signed `register` that answers it.
    async fn hello<P: Pipe>(&self, ws: &mut WebSocketStream<P>) -> Registered {
        let count = self.sessions.fetch_add(1, Ordering::SeqCst) as u8 + 1;
        let session_id = [count; 32];
        let nonce = [count.wrapping_mul(7).wrapping_add(1); 32];
        send(
            ws,
            &WireMessage::ServerHello {
                session_id,
                nonce,
                coordinator: self.key.address(),
                chain_id: CHAIN_ID,
                verifying_contract: CONTRACT,
                issued_at: unix_now(),
            },
        )
        .await;
        let WireMessage::Register {
            session_id: got_session,
            nonce: got_nonce,
            provider,
            class_claim,
            profile,
            models,
            signature,
            hpke_pubkey,
            xwing_pubkey,
            attestation,
        } = recv(ws).await
        else {
            panic!("the agent answers server_hello with register");
        };
        assert_eq!(got_session, session_id);
        assert_eq!(got_nonce, nonce);
        let auth = SessionAuth {
            session_id,
            nonce,
            provider,
            coordinator: self.key.address(),
            class_claim,
        };
        verify_session_auth(&domain(), &auth, &signature).expect("register is signed");
        Registered {
            session_id,
            nonce,
            provider,
            class_claim,
            profile,
            models,
            hpke_pubkey,
            xwing_pubkey,
            attestation,
        }
    }

    async fn ack<P: Pipe>(
        &self,
        ws: &mut WebSocketStream<P>,
        registered: &Registered,
        heartbeat_interval_secs: u64,
    ) {
        self.ack_class(ws, registered, heartbeat_interval_secs, PrivacyClass::P0)
            .await;
    }

    async fn ack_class<P: Pipe>(
        &self,
        ws: &mut WebSocketStream<P>,
        registered: &Registered,
        heartbeat_interval_secs: u64,
        accepted_class: PrivacyClass,
    ) {
        let ack = SessionAck {
            session_id: registered.session_id,
            nonce: registered.nonce,
            provider: registered.provider,
            coordinator: self.key.address(),
            accepted_class,
        };
        let signature = self.key.sign_session_ack(&domain(), &ack).unwrap();
        send(
            ws,
            &WireMessage::RegisterAck {
                session_id: registered.session_id,
                nonce: registered.nonce,
                accepted_class,
                heartbeat_interval_secs,
                signature: signature.to_bytes().to_vec(),
            },
        )
        .await;
    }

    /// Accepts a connection and completes the handshake, with an hour between heartbeats so
    /// only the first heartbeat arrives.
    async fn establish(&self) -> (Ws, Registered) {
        let mut ws = self.accept().await;
        let registered = self.hello(&mut ws).await;
        self.ack(&mut ws, &registered, 3600).await;
        (ws, registered)
    }
}

async fn send<P: Pipe>(ws: &mut WebSocketStream<P>, message: &WireMessage) {
    let bytes = encode_frame(message).unwrap();
    ws.send(Message::text(String::from_utf8(bytes).unwrap()))
        .await
        .unwrap();
}

async fn recv<P: Pipe>(ws: &mut WebSocketStream<P>) -> WireMessage {
    tokio::time::timeout(WAIT, recv_frame(ws))
        .await
        .expect("a frame arrives in time")
        .expect("the frame decodes")
}

/// The next frame that is not a heartbeat.
async fn recv_job<P: Pipe>(ws: &mut WebSocketStream<P>) -> WireMessage {
    loop {
        match recv(ws).await {
            WireMessage::Heartbeat(_) => {}
            other => return other,
        }
    }
}

/// Asserts that no job frame arrives for a short time.
async fn assert_quiet<P: Pipe>(ws: &mut WebSocketStream<P>) {
    let waited = tokio::time::timeout(Duration::from_millis(150), async {
        loop {
            match recv_frame(ws).await {
                Ok(WireMessage::Heartbeat(_)) => {}
                other => return other,
            }
        }
    })
    .await;
    assert!(waited.is_err(), "an unexpected frame arrived: {waited:?}");
}

fn dispatch(job_id: &str, script: &str) -> WireMessage {
    dispatch_with(
        job_id,
        json!({"messages": [{"role": "user", "content": script}]}).to_string(),
    )
}

fn dispatch_with(job_id: &str, prompt_json: String) -> WireMessage {
    WireMessage::JobDispatch {
        job_id: job_id.to_string(),
        epoch: 42,
        consumer_id: "acct-7".to_string(),
        job_hash: job_hash(job_id),
        model: model(),
        privacy_class: PrivacyClass::P0,
        prompt_json,
        max_tokens: Some(64),
        stream: true,
        sealed_request: None,
    }
}

fn job_hash(job_id: &str) -> Bytes32 {
    flotilla_protocol::sha256(job_id.as_bytes())
}

fn cancel_job(job_id: &str) -> WireMessage {
    WireMessage::JobCancel {
        job_id: job_id.to_string(),
    }
}

struct Agent {
    task: JoinHandle<Result<(), SessionError>>,
    shutdown: CancellationToken,
}

impl Agent {
    async fn stop(self) -> Result<(), SessionError> {
        self.shutdown.cancel();
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("the session ends after shutdown")
            .unwrap()
    }

    async fn ended(self) -> Result<(), SessionError> {
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("the session ends")
            .unwrap()
    }
}

fn config(url: &str, max_concurrency: u32) -> AgentConfig {
    let mut config = AgentConfig::new(url, OwnerPolicy::new(max_concurrency).unwrap());
    config.handshake_timeout = Duration::from_secs(3);
    config.cancel_grace = Duration::from_millis(200);
    config.backoff = Backoff {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(40),
    };
    config
}

/// Runs one session against `coordinator`.
fn spawn_session(
    coordinator: &Coordinator,
    config: AgentConfig,
    backend: Arc<ScriptedBackend>,
) -> Agent {
    let shutdown = CancellationToken::new();
    let connector = coordinator.connector.clone();
    let task = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let backend: Arc<dyn InferenceBackend> = backend;
            let registered = AtomicBool::new(false);
            session(
                &config,
                &provider_key(),
                &backend,
                &shutdown,
                &registered,
                &connector,
            )
            .await
        })
    };
    Agent { task, shutdown }
}

/// Runs the reconnecting agent against `coordinator`.
fn spawn_agent(coordinator: &Coordinator, config: AgentConfig) -> Agent {
    let shutdown = CancellationToken::new();
    let connector = coordinator.connector.clone();
    let task = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let backend: Arc<dyn InferenceBackend> = ScriptedBackend::new();
            agent_loop(&config, &provider_key(), &backend, &shutdown, &connector).await
        })
    };
    Agent { task, shutdown }
}

/// Reads one job to its terminal message. Returns the chunks and the terminal message.
async fn read_job<P: Pipe>(
    ws: &mut WebSocketStream<P>,
    job_id: &str,
) -> (Vec<WireMessage>, WireMessage) {
    let mut chunks = Vec::new();
    loop {
        let message = recv_job(ws).await;
        match &message {
            WireMessage::JobChunk { job_id: id, .. } => {
                assert_eq!(id, job_id);
                chunks.push(message);
            }
            WireMessage::JobDone { job_id: id, .. } | WireMessage::JobFailed { job_id: id, .. } => {
                assert_eq!(id, job_id);
                return (chunks, message);
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

/// Checks rule 2: `seq` counts from 0 with no gap and only the final chunk is `last`.
fn assert_chunk_order(chunks: &[WireMessage]) -> Vec<String> {
    let mut texts = Vec::new();
    for (index, chunk) in chunks.iter().enumerate() {
        let WireMessage::JobChunk {
            seq,
            delta_content,
            last,
            ..
        } = chunk
        else {
            panic!("not a chunk");
        };
        assert_eq!(*seq, index as u64);
        assert_eq!(*last, index + 1 == chunks.len());
        texts.push(delta_content.clone());
    }
    texts
}

fn assert_receipt(done: &WireMessage, job_id: &str, provider: Address) -> Receipt {
    assert_receipt_class(done, job_id, provider, PrivacyClass::P0)
}

fn assert_receipt_class(
    done: &WireMessage,
    job_id: &str,
    provider: Address,
    class: PrivacyClass,
) -> Receipt {
    let WireMessage::JobDone {
        job_id: id,
        receipt,
        provider_signature,
    } = done
    else {
        panic!("expected job_done, got {done:?}");
    };
    assert_eq!(id, job_id);
    verify_provider_signature(&domain(), receipt, provider_signature)
        .expect("the receipt is signed by the provider");
    assert_eq!(receipt.epoch, 42);
    assert_eq!(receipt.consumer_id, "acct-7");
    assert_eq!(receipt.job_hash, job_hash(job_id));
    assert_eq!(receipt.model_id, model());
    assert_eq!(receipt.privacy_class, class);
    assert_eq!(receipt.provider, provider);
    assert_eq!(receipt.provider, provider_key().address());
    assert_eq!(receipt.coordinator, coordinator_key().address());
    assert!(receipt.completed_at >= receipt.started_at);
    assert!(unix_now().abs_diff(receipt.started_at) < 60);
    receipt.clone()
}

fn assert_failed(terminal: &WireMessage, reason: JobFailedReason) {
    match terminal {
        WireMessage::JobFailed { reason: got, .. } => assert_eq!(*got, reason),
        other => panic!("expected job_failed {reason:?}, got {other:?}"),
    }
}

// ---- handshake ----

#[tokio::test]
async fn the_agent_registers_with_a_signed_claim_and_sends_heartbeats() {
    let coordinator = Coordinator::start().await;
    let mut cfg = config(&coordinator.url, 3);
    cfg.vram_mb = 24_576;
    cfg.est_prefill_tps = 900.0;
    cfg.est_decode_tps = 45.0;
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());

    let mut ws = coordinator.accept().await;
    let registered = coordinator.hello(&mut ws).await;
    assert_eq!(registered.provider, provider_key().address());
    assert_eq!(registered.class_claim, PrivacyClass::P0);
    assert_eq!(
        registered.profile,
        CapabilityProfile {
            max_concurrency: 3,
            vram_mb: 24_576,
            est_prefill_tps: 900.0,
            est_decode_tps: 45.0,
        }
    );
    assert_eq!(
        registered.models,
        vec![ModelSpec {
            model_id: model(),
            context_window: 8192
        }]
    );

    coordinator.ack(&mut ws, &registered, 1).await;
    for _ in 0..2 {
        assert_eq!(
            recv(&mut ws).await,
            WireMessage::Heartbeat(Heartbeat::default())
        );
    }
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn configured_models_replace_the_engine_list() {
    let coordinator = Coordinator::start().await;
    let mut cfg = config(&coordinator.url, 1);
    let other = ModelId::new("other-model").unwrap();
    cfg.models = Some(vec![other.clone(), model(), other.clone()]);
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());

    let mut ws = coordinator.accept().await;
    let registered = coordinator.hello(&mut ws).await;
    assert_eq!(
        registered.models,
        vec![
            ModelSpec {
                model_id: other,
                context_window: DEFAULT_CONTEXT_WINDOW
            },
            ModelSpec {
                model_id: model(),
                context_window: 8192
            },
        ]
    );
    coordinator.ack(&mut ws, &registered, 3600).await;
    assert!(agent.stop().await.is_ok());

    let mut empty = config(&coordinator.url, 1);
    empty.models = Some(Vec::new());
    let ended = spawn_session(&coordinator, empty, ScriptedBackend::new())
        .ended()
        .await;
    assert!(matches!(ended, Err(SessionError::NoModels)));
}

/// Runs the handshake with an acknowledgement the test builds, and returns how the session
/// ended.
async fn session_with_ack(
    build: impl FnOnce(&Coordinator, &Registered) -> WireMessage,
) -> Result<(), SessionError> {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let mut ws = coordinator.accept().await;
    let registered = coordinator.hello(&mut ws).await;
    let ack = build(&coordinator, &registered);
    send(&mut ws, &ack).await;
    agent.ended().await
}

fn signed_ack(
    signer: &SigningKey,
    registered: &Registered,
    signed_class: PrivacyClass,
    sent_class: PrivacyClass,
) -> WireMessage {
    let ack = SessionAck {
        session_id: registered.session_id,
        nonce: registered.nonce,
        provider: registered.provider,
        coordinator: signer.address(),
        accepted_class: signed_class,
    };
    let signature = signer.sign_session_ack(&domain(), &ack).unwrap();
    WireMessage::RegisterAck {
        session_id: registered.session_id,
        nonce: registered.nonce,
        accepted_class: sent_class,
        heartbeat_interval_secs: 10,
        signature: signature.to_bytes().to_vec(),
    }
}

#[tokio::test]
async fn an_acknowledgement_signed_by_another_account_is_refused() {
    let ended = session_with_ack(|_, registered| {
        let other = SigningKey::from_bytes(&[0x0d; 32]).unwrap();
        signed_ack(&other, registered, PrivacyClass::P0, PrivacyClass::P0)
    })
    .await;
    assert!(
        matches!(
            ended,
            Err(SessionError::AckSignature(
                VerifyError::CoordinatorMismatch { .. }
            ))
        ),
        "{ended:?}"
    );
}

#[tokio::test]
async fn an_acknowledgement_with_a_broken_signature_is_refused() {
    let ended = session_with_ack(|coordinator, registered| {
        let mut ack = signed_ack(
            &coordinator.key,
            registered,
            PrivacyClass::P0,
            PrivacyClass::P0,
        );
        if let WireMessage::RegisterAck { signature, .. } = &mut ack {
            signature.truncate(64);
        }
        ack
    })
    .await;
    assert!(
        matches!(ended, Err(SessionError::AckSignature(_))),
        "{ended:?}"
    );
}

#[tokio::test]
async fn an_acknowledgement_above_the_claimed_class_is_refused() {
    // The signature is valid for P1, so only the class check refuses it.
    let ended = session_with_ack(|coordinator, registered| {
        signed_ack(
            &coordinator.key,
            registered,
            PrivacyClass::P1,
            PrivacyClass::P1,
        )
    })
    .await;
    assert!(
        matches!(
            ended,
            Err(SessionError::ClassAboveClaim {
                accepted: PrivacyClass::P1,
                claimed: PrivacyClass::P0
            })
        ),
        "{ended:?}"
    );
}

#[tokio::test]
async fn an_acknowledgement_for_another_session_or_nonce_is_refused() {
    for change_nonce in [false, true] {
        let ended = session_with_ack(|coordinator, registered| {
            let other = Registered {
                session_id: if change_nonce {
                    registered.session_id
                } else {
                    [0xee; 32]
                },
                nonce: if change_nonce {
                    [0xee; 32]
                } else {
                    registered.nonce
                },
                provider: registered.provider,
                class_claim: registered.class_claim,
                profile: registered.profile.clone(),
                models: registered.models.clone(),
                hpke_pubkey: None,
                xwing_pubkey: None,
                attestation: None,
            };
            signed_ack(&coordinator.key, &other, PrivacyClass::P0, PrivacyClass::P0)
        })
        .await;
        assert!(
            matches!(ended, Err(SessionError::SessionMismatch)),
            "{ended:?}"
        );
    }
}

#[tokio::test]
async fn an_acknowledgement_signed_for_another_class_is_refused() {
    let ended = session_with_ack(|coordinator, registered| {
        signed_ack(
            &coordinator.key,
            registered,
            PrivacyClass::P1,
            PrivacyClass::P0,
        )
    })
    .await;
    assert!(
        matches!(ended, Err(SessionError::AckSignature(_))),
        "{ended:?}"
    );
}

#[tokio::test]
async fn a_coordinator_with_the_provider_account_is_refused() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let mut ws = coordinator.accept().await;
    send(
        &mut ws,
        &WireMessage::ServerHello {
            session_id: [1; 32],
            nonce: [2; 32],
            coordinator: provider_key().address(),
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            issued_at: unix_now(),
        },
    )
    .await;
    let ended = agent.ended().await;
    assert!(matches!(ended, Err(SessionError::SameAccount)), "{ended:?}");
    assert!(
        !ended.unwrap_err().is_fatal(),
        "server_hello is not authenticated, so its content cannot stop the agent for good"
    );
}

#[tokio::test]
async fn the_agent_connects_again_after_a_hello_with_the_provider_account() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_agent(&coordinator, config(&coordinator.url, 1));

    let mut ws = coordinator.accept().await;
    send(
        &mut ws,
        &WireMessage::ServerHello {
            session_id: [1; 32],
            nonce: [2; 32],
            coordinator: provider_key().address(),
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            issued_at: unix_now(),
        },
    )
    .await;

    // The next connection registers and serves a job.
    let (mut ws, registered) = coordinator.establish().await;
    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-1").await;
    assert_receipt(&terminal, "job-1", registered.provider);
    assert!(agent.stop().await.is_ok());
}

// ---- the coordinator URL and identity ----

#[test]
fn a_plaintext_url_is_accepted_only_for_a_loopback_host() {
    for url in [
        "wss://coordinator.example/ws/provider",
        "wss://203.0.113.7:8443/ws",
        "ws://127.0.0.1/ws/provider",
        "ws://127.0.0.1:9000/ws/provider",
        "ws://127.0.0.1:9000",
        "ws://localhost:9000/ws",
        "ws://LOCALHOST/ws",
        "ws://localhost",
        "ws://[::1]:9000/ws",
        "ws://[::1]/ws",
        "ws://[::1]",
        "ws://127.0.0.1?x=1",
    ] {
        assert!(check_coordinator_url(url, false).is_ok(), "{url}");
    }
    for url in [
        "ws://coordinator.example/ws/provider",
        "ws://203.0.113.7:9000/ws",
        "ws://192.168.1.10/ws",
        "ws://0.0.0.0:9000/ws",
        "ws://127.0.0.1.example.com/ws",
        "ws://localhost.example.com/ws",
        "ws://127.0.0.1@example.com/ws",
        "ws://127.0.0.1:9000@example.com/ws",
        "ws://localhost:pass@example.com/ws",
        "ws://user@127.0.0.1/ws",
        "ws://example.com/127.0.0.1",
        "ws://example.com?localhost",
        "ws://example.com#[::1]",
        "ws://[::1].example.com/ws",
        "ws://[::1]9000/ws",
        "ws://[::2]/ws",
        "ws://[::1/ws",
        "ws://127.0.0.1\\@example.com/ws",
        "ws://",
    ] {
        let refused = check_coordinator_url(url, false);
        assert!(
            matches!(refused, Err(SessionError::InsecureUrl)),
            "{url} gave {refused:?}"
        );
        assert!(refused.unwrap_err().is_fatal());
        assert!(check_coordinator_url(url, true).is_ok(), "{url}");
    }
    for url in [
        "http://127.0.0.1:1",
        "https://h/ws",
        "not-a-url",
        "",
        "WSS://h",
    ] {
        for allow in [false, true] {
            assert!(
                matches!(check_coordinator_url(url, allow), Err(SessionError::Url)),
                "{url}"
            );
        }
    }
    assert!(!AgentConfig::new("wss://h/ws", OwnerPolicy::new(1).unwrap()).allow_insecure_ws);
}

#[tokio::test]
async fn a_plaintext_url_for_another_host_is_refused_before_any_connection() {
    let coordinator = Coordinator::start().await;
    let url = "ws://coordinator.test/ws/provider";

    let ended = spawn_agent(&coordinator, config(url, 1)).ended().await;
    assert!(matches!(ended, Err(SessionError::InsecureUrl)), "{ended:?}");
    assert_eq!(coordinator.connector.attempts.load(Ordering::SeqCst), 0);

    // The owner can allow it.
    let mut cfg = config(url, 1);
    cfg.allow_insecure_ws = true;
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let (_ws, _) = coordinator.establish().await;
    assert!(agent.stop().await.is_ok());
}

/// Sends a `server_hello` to an agent with `cfg`, and returns how the session ended and
/// whether the agent sent any frame.
async fn session_after_hello(cfg: AgentConfig, coordinator: &Coordinator) -> (SessionError, bool) {
    let agent = spawn_session(coordinator, cfg, ScriptedBackend::new());
    let mut ws = coordinator.accept().await;
    send(
        &mut ws,
        &WireMessage::ServerHello {
            session_id: [1; 32],
            nonce: [2; 32],
            coordinator: coordinator.key.address(),
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            issued_at: unix_now(),
        },
    )
    .await;
    let ended = agent.ended().await.unwrap_err();
    let sent_a_frame = tokio::time::timeout(WAIT, recv_frame(&mut ws))
        .await
        .expect("the connection ends")
        .is_ok();
    (ended, sent_a_frame)
}

#[tokio::test]
async fn nothing_is_signed_for_a_coordinator_or_chain_the_owner_does_not_expect() {
    let coordinator = Coordinator::start().await;
    let other: Address = [0x77; 20];

    let mut cfg = config(&coordinator.url, 1);
    cfg.expected_coordinator = Some(other);
    let (ended, sent_a_frame) = session_after_hello(cfg, &coordinator).await;
    assert!(
        matches!(
            ended,
            SessionError::CoordinatorMismatch { expected, got }
                if expected == other && got == coordinator.key.address()
        ),
        "{ended:?}"
    );
    assert!(!ended.is_fatal());
    assert!(!sent_a_frame, "no register is sent");

    let mut cfg = config(&coordinator.url, 1);
    cfg.expected_coordinator = Some(coordinator.key.address());
    cfg.expected_chain_id = Some(1);
    let (ended, sent_a_frame) = session_after_hello(cfg, &coordinator).await;
    assert!(
        matches!(
            ended,
            SessionError::ChainMismatch {
                expected: 1,
                got: CHAIN_ID
            }
        ),
        "{ended:?}"
    );
    assert!(!ended.is_fatal());
    assert!(!sent_a_frame, "no register is sent");

    // The expected account and chain register as usual.
    let mut cfg = config(&coordinator.url, 1);
    cfg.expected_coordinator = Some(coordinator.key.address());
    cfg.expected_chain_id = Some(CHAIN_ID);
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let (mut ws, registered) = coordinator.establish().await;
    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-1").await;
    assert_receipt(&terminal, "job-1", registered.provider);
    assert!(agent.stop().await.is_ok());
}

// ---- the write time limit ----

#[tokio::test]
async fn a_coordinator_that_stops_reading_ends_the_session_and_the_agent_connects_again() {
    let coordinator = Coordinator::start().await;
    let mut cfg = config(&coordinator.url, 1);
    cfg.write_timeout = Duration::from_millis(100);
    let policy = cfg.policy.clone();
    let agent = spawn_agent(&coordinator, cfg);

    // The coordinator sends a job that produces text without end, and then reads nothing.
    let (mut stalled, _) = coordinator.establish().await;
    send(&mut stalled, &dispatch("job-1", "flood")).await;

    // The write time limit ends the session, the job stops, and the agent connects again.
    let (mut ws, registered) = coordinator.establish().await;
    assert_eq!(policy.inflight(), 0, "the stalled job gave its slot back");
    send(&mut ws, &dispatch("job-2", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-2").await;
    assert_receipt(&terminal, "job-2", registered.provider);
    assert!(agent.stop().await.is_ok());
    drop(stalled);
}

#[tokio::test]
async fn a_write_that_takes_too_long_is_a_write_timeout() {
    // A pipe that holds 16 bytes and has no reader.
    let (near, _far) = tokio::io::duplex(16);
    let mut ws = WebSocketStream::from_raw_socket(near, Role::Client, None).await;
    let started = Instant::now();
    let sent = send_frame(
        &mut ws,
        &dispatch("job-1", "reply"),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(sent, Err(SessionError::WriteTimeout)), "{sent:?}");
    assert!(started.elapsed() < WAIT);
    assert!(!SessionError::WriteTimeout.is_fatal());
    assert_eq!(
        AgentConfig::new("wss://h/ws", OwnerPolicy::new(1).unwrap()).write_timeout,
        Duration::from_secs(10)
    );
}

#[tokio::test]
async fn a_message_out_of_place_ends_the_session() {
    // Before the handshake.
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let mut ws = coordinator.accept().await;
    send(&mut ws, &cancel_job("j")).await;
    let ended = agent.ended().await;
    assert!(
        matches!(
            ended,
            Err(SessionError::Unexpected {
                expected: "server_hello",
                got: "job_cancel"
            })
        ),
        "{ended:?}"
    );

    // After the handshake.
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, _) = coordinator.establish().await;
    send(&mut ws, &WireMessage::Heartbeat(Heartbeat::default())).await;
    let ended = agent.ended().await;
    assert!(
        matches!(ended, Err(SessionError::Unexpected { .. })),
        "{ended:?}"
    );

    // A frame that is not a protocol message.
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, _) = coordinator.establish().await;
    ws.send(Message::text("{\"type\":\"job_teleport\"}"))
        .await
        .unwrap();
    let ended = agent.ended().await;
    assert!(matches!(ended, Err(SessionError::Wire(_))), "{ended:?}");
}

#[tokio::test]
async fn a_silent_coordinator_times_out_and_a_bad_url_is_fatal() {
    let coordinator = Coordinator::start().await;
    let mut cfg = config(&coordinator.url, 1);
    cfg.handshake_timeout = Duration::from_millis(100);
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let _ws = coordinator.accept().await;
    let ended = agent.ended().await;
    assert!(
        matches!(ended, Err(SessionError::Timeout("server_hello"))),
        "{ended:?}"
    );

    let ended = spawn_session(
        &coordinator,
        config("http://127.0.0.1:1", 1),
        ScriptedBackend::new(),
    )
    .ended()
    .await;
    assert!(matches!(ended, Err(SessionError::Url)), "{ended:?}");
    assert!(ended.unwrap_err().is_fatal());
}

// ---- jobs ----

#[tokio::test]
async fn a_job_streams_ordered_chunks_and_ends_with_a_signed_receipt() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(assert_chunk_order(&chunks), ["Hel", "lo", "!", ""]);
    let WireMessage::JobChunk { finish_reason, .. } = chunks.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(finish_reason.as_deref(), Some("length"));
    for chunk in &chunks[..chunks.len() - 1] {
        let WireMessage::JobChunk { finish_reason, .. } = chunk else {
            unreachable!()
        };
        assert_eq!(*finish_reason, None);
    }

    let receipt = assert_receipt(&terminal, "job-1", registered.provider);
    assert_eq!(receipt.input_tokens, USAGE.input_tokens);
    assert_eq!(receipt.output_tokens, USAGE.output_tokens);

    // Rule 1: nothing follows the terminal message, also not for a late cancel.
    send(&mut ws, &cancel_job("job-1")).await;
    assert_quiet(&mut ws).await;

    // The slot is free again, and a job with no finish reason from the engine ends with `stop`.
    send(&mut ws, &dispatch("job-2", "reply-plain")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-2").await;
    assert_eq!(assert_chunk_order(&chunks), ["ok", ""]);
    let WireMessage::JobChunk { finish_reason, .. } = chunks.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(finish_reason.as_deref(), Some("stop"));
    assert_receipt(&terminal, "job-2", registered.provider);

    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn chunks_carry_the_log_probabilities_the_engine_reported() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, registered) = coordinator.establish().await;

    let prompt = json!({
        "messages": [{"role": "user", "content": "reply-logprobs"}],
        "temperature": 0.0,
        "seed": 1234,
        "logprobs": true,
        "top_logprobs": 3
    });
    send(&mut ws, &dispatch_with("job-1", prompt.to_string())).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(
        assert_chunk_order(&chunks),
        [
            "seed=Some(1234) logprobs=true top=Some(3)",
            "Hel",
            "lo",
            "!",
            "?",
            ".",
            ""
        ]
    );
    let carried: Vec<Option<Vec<(String, f64)>>> = chunks
        .iter()
        .map(|chunk| {
            let WireMessage::JobChunk { logprobs, .. } = chunk else {
                unreachable!()
            };
            logprobs.as_ref().map(|entries| {
                entries
                    .iter()
                    .map(|e| {
                        assert_eq!(e.top_logprobs.len(), 1);
                        (e.token.clone(), e.logprob)
                    })
                    .collect()
            })
        })
        .collect();
    assert_eq!(
        carried,
        vec![
            None,
            Some(vec![("H".to_string(), -0.25), ("el".to_string(), -1.5)]),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_receipt(&terminal, "job-1", registered.provider);

    // A job that does not ask gets the fields unset.
    send(&mut ws, &dispatch("job-2", "reply-logprobs")).await;
    let (chunks, _) = read_job(&mut ws, "job-2").await;
    assert_eq!(
        assert_chunk_order(&chunks)[0],
        "seed=None logprobs=false top=None"
    );

    assert!(agent.stop().await.is_ok());
}

#[test]
fn only_log_probabilities_within_the_wire_limits_are_sent() {
    let entry = |logprob: f64| TokenLogprob {
        token: "t".into(),
        logprob,
        top_logprobs: Vec::new(),
    };
    assert_eq!(wire_logprobs(None), None);
    assert_eq!(wire_logprobs(Some(Vec::new())), None);
    assert_eq!(
        wire_logprobs(Some(vec![entry(-1.0), entry(0.0)])),
        Some(vec![entry(-1.0), entry(0.0)])
    );
    assert_eq!(
        wire_logprobs(Some(vec![entry(-1.0); MAX_CHUNK_LOGPROBS]))
            .unwrap()
            .len(),
        MAX_CHUNK_LOGPROBS
    );
    assert_eq!(
        wire_logprobs(Some(vec![entry(-1.0); MAX_CHUNK_LOGPROBS + 1])),
        None
    );
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5] {
        assert_eq!(
            wire_logprobs(Some(vec![entry(-1.0), entry(bad)])),
            None,
            "{bad}"
        );
    }
    let long = TokenLogprob {
        token: "x".repeat(257),
        logprob: -1.0,
        top_logprobs: Vec::new(),
    };
    assert_eq!(wire_logprobs(Some(vec![long])), None);

    // Every list that is sent makes a frame the wire accepts.
    let chunk = WireMessage::JobChunk {
        job_id: "job-1".into(),
        seq: 0,
        delta_content: "t".into(),
        finish_reason: None,
        last: false,
        logprobs: wire_logprobs(Some(vec![entry(-1.0); MAX_CHUNK_LOGPROBS])),
        sealed_chunk: None,
    };
    assert_eq!(decode_frame(&encode_frame(&chunk).unwrap()).unwrap(), chunk);
}

#[tokio::test]
async fn a_job_above_the_concurrency_limit_fails_at_capacity_at_once() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let cfg = config(&coordinator.url, 1);
    let policy = cfg.policy.clone();
    let agent = spawn_session(&coordinator, cfg, backend.clone());
    let mut ws = coordinator.accept().await;
    let registered = coordinator.hello(&mut ws).await;
    coordinator.ack(&mut ws, &registered, 1).await;

    send(&mut ws, &dispatch("job-a", "hold")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 1, .. }
    ));
    assert_eq!(policy.inflight(), 1);

    send(&mut ws, &dispatch("job-b", "reply")).await;
    let refused = recv_job(&mut ws).await;
    assert_eq!(
        refused,
        WireMessage::JobFailed {
            job_id: "job-b".into(),
            reason: JobFailedReason::AtCapacity
        }
    );
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    // A heartbeat reports the running job.
    let beat = tokio::time::timeout(WAIT, async {
        loop {
            if let WireMessage::Heartbeat(beat) = recv(&mut ws).await {
                if beat.inflight_jobs == 1 {
                    return beat;
                }
            }
        }
    })
    .await
    .expect("a heartbeat reports one running job");
    assert_eq!(beat.queue_depth, 0);

    backend.gate.add_permits(1);
    let (chunks, terminal) = read_job(&mut ws, "job-a").await;
    assert_eq!(chunks.len(), 2, "the third text chunk and the final chunk");
    assert_receipt(&terminal, "job-a", registered.provider);

    // The slot is free after the terminal message.
    send(&mut ws, &dispatch("job-c", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-c").await;
    assert_receipt(&terminal, "job-c", registered.provider);
    assert!(agent.stop().await.is_ok());
    assert_eq!(policy.inflight(), 0);
}

#[tokio::test]
async fn a_job_outside_the_owner_window_fails_with_window_closed() {
    let coordinator = Coordinator::start().await;
    let hour = ((unix_now() / 3600) % 24) as u8;
    // A one-hour window that opens two hours from now.
    let closed = ScheduleWindow::new((hour + 2) % 24, (hour + 3) % 24).unwrap();
    let mut cfg = config(&coordinator.url, 1);
    cfg.policy = OwnerPolicy::new(1).unwrap().with_window(closed);
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, cfg, backend.clone());
    let (mut ws, _) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::BudgetWindowClosed);
    assert_eq!(backend.started.load(Ordering::SeqCst), 0);
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn a_cancel_after_a_chunk_gets_a_final_chunk_and_a_short_receipt() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, registered) = coordinator.establish().await;

    for (job_id, script) in [("job-1", "hold"), ("job-2", "cancel-then-error")] {
        send(&mut ws, &dispatch(job_id, script)).await;
        let first = recv_job(&mut ws).await;
        assert!(matches!(
            first,
            WireMessage::JobChunk {
                seq: 0,
                last: false,
                ..
            }
        ));
        if script == "hold" {
            assert!(matches!(
                recv_job(&mut ws).await,
                WireMessage::JobChunk { seq: 1, .. }
            ));
        }
        send(&mut ws, &cancel_job(job_id)).await;

        let (chunks, terminal) = read_job(&mut ws, job_id).await;
        assert_eq!(chunks.len(), 1, "only the final chunk follows the cancel");
        let text_chunks = if script == "hold" { 2 } else { 1 };
        assert_eq!(
            chunks[0],
            WireMessage::JobChunk {
                job_id: job_id.into(),
                seq: text_chunks,
                delta_content: String::new(),
                finish_reason: None,
                last: true,
                logprobs: None,
                sealed_chunk: None,
            }
        );
        let receipt = assert_receipt(&terminal, job_id, registered.provider);
        assert_eq!(
            receipt.output_tokens, text_chunks,
            "four bytes of text per chunk"
        );
        assert!(receipt.input_tokens > 0);
        assert_quiet(&mut ws).await;
    }
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn a_cancel_before_any_chunk_fails_as_cancelled_with_no_receipt() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 1), backend.clone());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "hold-silent")).await;
    tokio::time::timeout(WAIT, async {
        while backend.started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    send(&mut ws, &cancel_job("job-1")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::Cancelled);
    assert_quiet(&mut ws).await;

    // A cancel for a job the agent does not know is ignored.
    send(&mut ws, &cancel_job("no-such-job")).await;
    assert_quiet(&mut ws).await;

    send(&mut ws, &dispatch("job-2", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-2").await;
    assert_receipt(&terminal, "job-2", registered.provider);
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn an_engine_that_ignores_a_cancel_is_abandoned_after_the_grace_time() {
    let coordinator = Coordinator::start().await;
    let cfg = config(&coordinator.url, 2);
    let policy = cfg.policy.clone();
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "ignore-cancel")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    send(&mut ws, &dispatch("job-2", "ignore-cancel-silent")).await;
    send(&mut ws, &cancel_job("job-1")).await;
    send(&mut ws, &cancel_job("job-2")).await;

    let mut done = 0;
    let mut failed = 0;
    while done + failed < 2 {
        match recv_job(&mut ws).await {
            WireMessage::JobChunk {
                job_id, seq, last, ..
            } => {
                assert_eq!((job_id.as_str(), seq, last), ("job-1", 1, true));
            }
            terminal @ WireMessage::JobDone { .. } => {
                let receipt = assert_receipt(&terminal, "job-1", registered.provider);
                assert_eq!(receipt.output_tokens, 1);
                done += 1;
            }
            WireMessage::JobFailed { job_id, reason } => {
                assert_eq!(job_id, "job-2");
                assert_eq!(reason, JobFailedReason::Cancelled);
                failed += 1;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
    assert_eq!((done, failed), (1, 1));
    assert_quiet(&mut ws).await;
    assert_eq!(policy.inflight(), 0);
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn an_engine_failure_reports_its_reason_only_before_the_first_chunk() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, _) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "fail-early")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::OutOfMemory);

    send(&mut ws, &dispatch("job-2", "fail-late")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-2").await;
    assert_eq!(chunks.len(), 1);
    assert!(matches!(
        chunks[0],
        WireMessage::JobChunk { last: false, .. }
    ));
    assert_failed(&terminal, JobFailedReason::RunFailed);

    send(&mut ws, &dispatch("job-3", "panic")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-3").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::RunFailed);

    assert_quiet(&mut ws).await;
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn a_job_the_agent_must_not_run_is_refused_before_the_engine_sees_it() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 1), backend.clone());
    let (mut ws, _) = coordinator.establish().await;

    let with_model = |job_id: &str, name: &str| {
        let mut message = dispatch(job_id, "reply");
        if let WireMessage::JobDispatch { model, .. } = &mut message {
            *model = ModelId::new(name).unwrap();
        }
        message
    };
    let with_class = |job_id: &str| {
        let mut message = dispatch(job_id, "reply");
        if let WireMessage::JobDispatch {
            privacy_class,
            prompt_json,
            sealed_request,
            ..
        } = &mut message
        {
            let job_key = flotilla_protocol::seal::JobSecret::from_keying_material(&[0x5b; 32]);
            let (sealed, _) = flotilla_protocol::seal::seal_request(
                flotilla_protocol::seal::Ephemeral::from_keying_material(&[0x5c; 32]),
                &job_key.public_key(),
                b"",
                prompt_json.as_bytes(),
            )
            .unwrap();
            *privacy_class = PrivacyClass::P1;
            prompt_json.clear();
            *sealed_request = Some(flotilla_protocol::SealedRequestWire::from_sealed(&sealed));
        }
        message
    };
    let unsupported = json!({
        "messages": [{"role": "user", "content": "reply"}],
        "temperature": 9.0
    })
    .to_string();

    for (message, reason) in [
        (
            dispatch_with("job-1", "not json".into()),
            JobFailedReason::Malformed,
        ),
        (
            dispatch_with("job-2", unsupported),
            JobFailedReason::ParametersUnsupported,
        ),
        (
            with_model("job-3", "unknown-model"),
            JobFailedReason::ModelNotLoaded,
        ),
        (with_class("job-4"), JobFailedReason::CouldNotOpen),
    ] {
        let WireMessage::JobDispatch { job_id, .. } = &message else {
            unreachable!()
        };
        let job_id = job_id.clone();
        send(&mut ws, &message).await;
        let (chunks, terminal) = read_job(&mut ws, &job_id).await;
        assert!(chunks.is_empty());
        assert_failed(&terminal, reason);
    }
    assert_eq!(backend.started.load(Ordering::SeqCst), 0);
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn a_second_job_message_with_a_running_identifier_is_ignored() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 2), backend.clone());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "hold")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 1, .. }
    ));
    send(&mut ws, &dispatch("job-1", "reply")).await;
    assert_quiet(&mut ws).await;
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    backend.gate.add_permits(1);
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(chunks.len(), 2);
    assert_receipt(&terminal, "job-1", registered.provider);
    assert_quiet(&mut ws).await;
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn two_jobs_run_at_once_with_separate_chunk_sequences() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 2), backend.clone());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-a", "hold")).await;
    send(&mut ws, &dispatch("job-b", "hold")).await;
    backend.gate.add_permits(2);

    let mut chunks: HashMap<String, Vec<WireMessage>> = HashMap::new();
    let mut terminals = 0;
    while terminals < 2 {
        let message = recv_job(&mut ws).await;
        match &message {
            WireMessage::JobChunk { job_id, .. } => {
                chunks
                    .entry(job_id.clone())
                    .or_default()
                    .push(message.clone());
            }
            WireMessage::JobDone { job_id, .. } => {
                assert_receipt(&message, job_id, registered.provider);
                terminals += 1;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }
    for job_id in ["job-a", "job-b"] {
        assert_eq!(
            assert_chunk_order(&chunks[job_id]),
            ["abcd", "efgh", "done", ""]
        );
    }
    assert!(agent.stop().await.is_ok());
}

// ---- completed jobs ----

#[tokio::test]
async fn a_completed_job_does_not_run_again() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 2), backend.clone());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-1").await;
    assert_receipt(&terminal, "job-1", registered.provider);
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    // The same job message again: the job has its terminal message, so nothing is sent and
    // the engine does not run.
    send(&mut ws, &dispatch("job-1", "reply")).await;
    assert_quiet(&mut ws).await;
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    // The same job hash under a new identifier is refused, and no receipt is signed.
    let mut replay = dispatch("job-1-again", "reply");
    if let WireMessage::JobDispatch { job_hash: hash, .. } = &mut replay {
        *hash = job_hash("job-1");
    }
    send(&mut ws, &replay).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1-again").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::CouldNotOpen);
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    // A job that failed with no receipt may be sent again.
    send(&mut ws, &dispatch("job-2", "fail-early")).await;
    let (_, terminal) = read_job(&mut ws, "job-2").await;
    assert_failed(&terminal, JobFailedReason::OutOfMemory);
    send(&mut ws, &dispatch("job-2", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-2").await;
    assert_receipt(&terminal, "job-2", registered.provider);
    assert_eq!(backend.started.load(Ordering::SeqCst), 3);

    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn a_running_job_hash_under_another_identifier_is_refused() {
    let coordinator = Coordinator::start().await;
    let backend = ScriptedBackend::new();
    let agent = spawn_session(&coordinator, config(&coordinator.url, 2), backend.clone());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "hold")).await;
    for seq in [0, 1] {
        let chunk = recv_job(&mut ws).await;
        assert!(
            matches!(&chunk, WireMessage::JobChunk { job_id, seq: got, .. } if job_id == "job-1" && *got == seq),
            "{chunk:?}"
        );
    }

    // The same job hash under a new identifier, while the first job runs.
    let mut copy = dispatch("job-1-copy", "hold");
    if let WireMessage::JobDispatch { job_hash: hash, .. } = &mut copy {
        *hash = job_hash("job-1");
    }
    send(&mut ws, &copy).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1-copy").await;
    assert!(chunks.is_empty());
    assert_failed(&terminal, JobFailedReason::CouldNotOpen);
    assert_eq!(backend.started.load(Ordering::SeqCst), 1);

    // The first job ends with the one receipt for its job hash.
    backend.gate.add_permits(1);
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(chunks.len(), 2);
    assert_receipt(&terminal, "job-1", registered.provider);
    assert_quiet(&mut ws).await;
    assert!(agent.stop().await.is_ok());
}

#[test]
fn the_record_of_completed_jobs_is_bounded() {
    let hash = |n: u32| {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        bytes
    };
    let mut completed = CompletedJobs::new(3);
    for n in 0..3 {
        completed.record(&format!("job-{n}"), hash(n));
    }
    assert!((0..3).all(|n| completed.has_id(&format!("job-{n}")) && completed.has_hash(&hash(n))));

    // A job that is already there does not push another job out.
    completed.record("job-1", hash(1));
    assert!(completed.has_id("job-0"));

    // The fourth job pushes the oldest job out.
    completed.record("job-3", hash(3));
    assert!(!completed.has_id("job-0") && !completed.has_hash(&hash(0)));
    assert!((1..4).all(|n| completed.has_id(&format!("job-{n}")) && completed.has_hash(&hash(n))));

    let mut completed = CompletedJobs::new(COMPLETED_JOBS_KEPT);
    for n in 0..(2 * COMPLETED_JOBS_KEPT as u32) {
        completed.record(&format!("job-{n}"), hash(n));
    }
    assert_eq!(completed.order.len(), COMPLETED_JOBS_KEPT);
    assert_eq!(completed.ids.len(), COMPLETED_JOBS_KEPT);
    assert_eq!(completed.hashes.len(), COMPLETED_JOBS_KEPT);
    assert!(!completed.has_id("job-0"));
    assert!(completed.has_id(&format!("job-{}", 2 * COMPLETED_JOBS_KEPT - 1)));
}

// ---- the privacy class ----

#[tokio::test]
async fn a_job_above_plaintext_class_is_never_admitted_and_never_signed() {
    let served_model = model();
    let served: HashSet<&ModelId> = [&served_model].into_iter().collect();
    let policy = OwnerPolicy::new(1).unwrap();
    let prompt = json!({"messages": [{"role": "user", "content": "reply"}]}).to_string();

    // Also a session the coordinator accepted at a higher class refuses the job.
    for accepted in PrivacyClass::ALL {
        let refused = admit(
            &policy,
            accepted,
            &served,
            &served_model,
            PrivacyClass::P1,
            &prompt,
            None,
        );
        assert_eq!(refused.unwrap_err(), JobFailedReason::CouldNotOpen);
        assert!(admit(
            &policy,
            accepted,
            &served,
            &served_model,
            PrivacyClass::P0,
            &prompt,
            None
        )
        .is_ok());
    }

    // A job of a higher class that reaches the job runner does not reach the engine, and no
    // receipt is signed for it.
    let backend = ScriptedBackend::new();
    let context = JobContext {
        key: provider_key(),
        backend: backend.clone(),
        domain: domain(),
        coordinator: coordinator_key().address(),
        cancel_grace: Duration::from_millis(200),
    };
    let spec = JobSpec {
        job_id: "job-1".into(),
        epoch: 42,
        consumer_id: "acct-7".into(),
        job_hash: job_hash("job-1"),
        model: model(),
        privacy_class: PrivacyClass::P1,
    };
    let request = parse_job_request(&model(), &prompt, None).unwrap();
    let (out, mut out_rx) = mpsc::channel(8);
    let (end, _) = run_job(
        &context,
        spec,
        request,
        None,
        &CancellationToken::new(),
        &JobDelivery::default(),
        &out,
    )
    .await;
    assert!(matches!(end, JobEnd::Failed(JobFailedReason::CouldNotOpen)));
    assert_eq!(backend.started.load(Ordering::SeqCst), 0);
    assert!(out_rx.try_recv().is_err());
}

// ---- cancel and a full outbound queue ----

#[tokio::test]
async fn a_cancel_is_not_held_up_by_a_full_outbound_queue() {
    let (out, mut out_rx) = mpsc::channel(1);
    out.send(cancel_job("fills-the-queue")).await.unwrap();
    let cancel = CancellationToken::new();
    let mut stream = ChunkStream {
        job_id: "job-1",
        out: &out,
        cancel: &cancel,
        next_seq: 0,
        output_bytes: 0,
        finish_reason: None,
        sealed: None,
    };

    {
        // With no room in the queue, the chunk waits.
        let waiting = stream.relay(BackendEvent::delta("abcd"));
        tokio::pin!(waiting);
        let early = tokio::time::timeout(Duration::from_millis(50), &mut waiting).await;
        assert!(early.is_err(), "the chunk waits for room");

        // A cancel ends that same wait. The text that was not sent is not counted.
        cancel.cancel();
        let relayed = tokio::time::timeout(WAIT, &mut waiting)
            .await
            .expect("a cancel ends the wait for room");
        assert_eq!(relayed, Ok(()));
    }
    assert_eq!((stream.next_seq, stream.output_bytes), (0, 0));

    // Text after the cancel is not sent either.
    let relayed = tokio::time::timeout(WAIT, stream.relay(BackendEvent::delta("efgh")))
        .await
        .expect("a cancelled job does not wait for room");
    assert_eq!(relayed, Ok(()));
    assert_eq!((stream.next_seq, stream.output_bytes), (0, 0));
    assert_eq!(out_rx.recv().await, Some(cancel_job("fills-the-queue")));
    assert!(out_rx.try_recv().is_err(), "no chunk follows a cancel");
}

/// Runs the `hold` script up to its two queued chunks, then cancels it. `written` chunks
/// are marked as written to the connection before the cancel.
async fn cancel_with_queued_chunks(written: usize) -> (JobEnd, Vec<WireMessage>) {
    let context = JobContext {
        key: provider_key(),
        backend: ScriptedBackend::new(),
        domain: domain(),
        coordinator: coordinator_key().address(),
        cancel_grace: Duration::from_millis(200),
    };
    let spec = JobSpec {
        job_id: "job-1".into(),
        epoch: 42,
        consumer_id: "acct-7".into(),
        job_hash: job_hash("job-1"),
        model: model(),
        privacy_class: PrivacyClass::P0,
    };
    let prompt = json!({"messages": [{"role": "user", "content": "hold"}]}).to_string();
    let request = parse_job_request(&model(), &prompt, None).unwrap();
    let (out, mut out_rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let delivery = JobDelivery::default();
    let run = run_job(&context, spec, request, None, &cancel, &delivery, &out);
    tokio::pin!(run);
    let mut queued = Vec::new();
    while queued.len() < 2 {
        tokio::select! {
            _ = &mut run => panic!("the job ended before its cancel"),
            chunk = out_rx.recv() => queued.push(chunk.unwrap()),
        }
    }
    for _ in 0..written {
        assert!(delivery.deliver());
    }
    // As the session loop does on a cancel.
    delivery.withhold();
    cancel.cancel();
    let (end, _) = tokio::time::timeout(WAIT, run).await.unwrap();
    // A withheld job's chunks are not written.
    assert_eq!(delivery.deliver(), written > 0);
    (end, queued)
}

#[tokio::test]
async fn a_cancel_before_any_queued_chunk_is_written_fails_as_cancelled_with_no_receipt() {
    let (end, queued) = cancel_with_queued_chunks(0).await;
    assert_eq!(queued.len(), 2, "two chunks were queued");
    assert!(
        matches!(end, JobEnd::Failed(JobFailedReason::Cancelled)),
        "a job with no written chunk signs no receipt"
    );

    // Once a chunk is written, the cancel gets a final chunk and a receipt.
    let (end, _) = cancel_with_queued_chunks(1).await;
    let JobEnd::Done(messages) = end else {
        panic!("a job with a written chunk ends with a receipt");
    };
    assert!(matches!(
        messages.last_chunk,
        WireMessage::JobChunk {
            seq: 2,
            last: true,
            finish_reason: None,
            ..
        }
    ));
    assert!(matches!(messages.done, WireMessage::JobDone { .. }));
}

#[test]
fn the_delivery_of_a_job_is_settled_once() {
    // A job that ran to its end before a chunk was written is not withheld by a late cancel.
    let delivery = JobDelivery::default();
    assert!(!delivery.settle(false));
    delivery.withhold();
    assert!(delivery.deliver());

    // A cancel the job sees first withholds it, and no chunk is written after that.
    let delivery = JobDelivery::default();
    assert!(delivery.settle(true));
    assert!(!delivery.deliver());

    // A cancel from the session that comes before the job settles withholds it, also when
    // the job did not see the cancel yet.
    let delivery = JobDelivery::default();
    delivery.withhold();
    assert!(delivery.settle(false));

    // After a written chunk, a cancel does not withhold the job.
    let delivery = JobDelivery::default();
    assert!(delivery.deliver());
    delivery.withhold();
    assert!(!delivery.settle(true));
    assert!(delivery.deliver());
}

#[tokio::test]
async fn the_chunks_of_a_withheld_job_are_dropped_and_its_terminal_message_is_written() {
    let written = Arc::new(std::sync::Mutex::new(Vec::<WireMessage>::new()));
    let mut sink = Box::pin(futures_util::sink::unfold(
        Arc::clone(&written),
        |written, message: Message| async move {
            let Message::Text(text) = message else {
                panic!("a job message is a text frame");
            };
            written
                .lock()
                .unwrap()
                .push(decode_frame(text.as_bytes()).unwrap());
            Ok::<_, WsError>(written)
        },
    ));
    let mut jobs = HashMap::new();
    let mut completed = CompletedJobs::new(4);
    for (job_id, withheld) in [("job-1", true), ("job-2", false)] {
        let delivery = Arc::new(JobDelivery::default());
        if withheld {
            delivery.withhold();
        }
        jobs.insert(
            job_id.to_string(),
            RunningJob {
                cancel: CancellationToken::new(),
                job_hash: job_hash(job_id),
                delivery,
            },
        );
    }
    let chunk = |job_id: &str| WireMessage::JobChunk {
        job_id: job_id.into(),
        seq: 0,
        delta_content: "abcd".into(),
        finish_reason: None,
        last: false,
        logprobs: None,
        sealed_chunk: None,
    };
    let failed = WireMessage::JobFailed {
        job_id: "job-1".into(),
        reason: JobFailedReason::Cancelled,
    };
    for message in [chunk("job-1"), chunk("job-2"), failed.clone()] {
        forward_job_message(&mut sink, &mut jobs, &mut completed, message, WAIT)
            .await
            .unwrap();
    }
    assert_eq!(*written.lock().unwrap(), [chunk("job-2"), failed]);
    assert!(!jobs.contains_key("job-1"));
    assert!(jobs.contains_key("job-2"));
}

#[tokio::test]
async fn a_cancelled_job_keeps_the_token_counts_the_engine_reported() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_session(
        &coordinator,
        config(&coordinator.url, 1),
        ScriptedBackend::new(),
    );
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "hold-reported")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    send(&mut ws, &cancel_job("job-1")).await;
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(chunks.len(), 1);
    let receipt = assert_receipt(&terminal, "job-1", registered.provider);
    assert_eq!(receipt.input_tokens, REPORTED_AT_CANCEL.input_tokens);
    assert_eq!(receipt.output_tokens, REPORTED_AT_CANCEL.output_tokens);
    assert!(agent.stop().await.is_ok());
}

// ---- session end and reconnect ----

#[tokio::test]
async fn a_shutdown_lets_a_running_job_send_its_terminal_message() {
    let coordinator = Coordinator::start().await;
    let cfg = config(&coordinator.url, 1);
    let policy = cfg.policy.clone();
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let (mut ws, registered) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "hold")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 1, .. }
    ));
    agent.shutdown.cancel();
    let (chunks, terminal) = read_job(&mut ws, "job-1").await;
    assert_eq!(chunks.len(), 1);
    assert_receipt(&terminal, "job-1", registered.provider);
    assert!(agent.ended().await.is_ok());
    assert_eq!(policy.inflight(), 0);
}

#[tokio::test]
async fn a_lost_connection_stops_running_jobs_and_frees_their_slots() {
    let coordinator = Coordinator::start().await;
    let cfg = config(&coordinator.url, 1);
    let policy = cfg.policy.clone();
    let agent = spawn_session(&coordinator, cfg, ScriptedBackend::new());
    let (mut ws, _) = coordinator.establish().await;

    send(&mut ws, &dispatch("job-1", "ignore-cancel")).await;
    assert!(matches!(
        recv_job(&mut ws).await,
        WireMessage::JobChunk { seq: 0, .. }
    ));
    assert_eq!(policy.inflight(), 1);
    drop(ws);

    let ended = agent.ended().await;
    assert!(
        matches!(
            ended,
            Err(SessionError::Closed | SessionError::Transport(_))
        ),
        "{ended:?}"
    );
    assert_eq!(policy.inflight(), 0);
}

#[tokio::test]
async fn the_agent_connects_again_after_the_connection_is_lost() {
    let coordinator = Coordinator::start().await;
    let agent = spawn_agent(&coordinator, config(&coordinator.url, 1));

    // The first connection is dropped before the handshake, the second after it.
    drop(coordinator.accept().await);
    let (ws, first) = coordinator.establish().await;
    drop(ws);

    let (mut ws, second) = coordinator.establish().await;
    assert_eq!(first.provider, second.provider);
    assert_ne!(
        first.nonce, second.nonce,
        "each session signs a fresh nonce"
    );
    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-1").await;
    assert_receipt(&terminal, "job-1", second.provider);
    assert_eq!(coordinator.connector.attempts.load(Ordering::SeqCst), 3);

    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn the_agent_keeps_trying_while_the_coordinator_refuses_connections() {
    let coordinator = Coordinator::start().await;
    coordinator.connector.refuse.store(true, Ordering::SeqCst);
    let agent = spawn_agent(&coordinator, config(&coordinator.url, 1));
    tokio::time::timeout(WAIT, async {
        while coordinator.connector.attempts.load(Ordering::SeqCst) < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the agent tries again after each refusal");

    coordinator.connector.refuse.store(false, Ordering::SeqCst);
    let (mut ws, registered) = coordinator.establish().await;
    send(&mut ws, &dispatch("job-1", "reply")).await;
    let (_, terminal) = read_job(&mut ws, "job-1").await;
    assert_receipt(&terminal, "job-1", registered.provider);
    assert!(agent.stop().await.is_ok());
}

#[tokio::test]
async fn the_agent_stops_during_a_delay_and_returns_a_fatal_error() {
    let coordinator = Coordinator::start().await;
    coordinator.connector.refuse.store(true, Ordering::SeqCst);
    let mut cfg = config(&coordinator.url, 1);
    cfg.backoff = Backoff {
        initial: Duration::from_secs(30),
        max: Duration::from_secs(30),
    };
    let agent = spawn_agent(&coordinator, cfg);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!agent.task.is_finished());
    assert_eq!(coordinator.connector.attempts.load(Ordering::SeqCst), 1);
    assert!(agent.stop().await.is_ok());

    let fatal = spawn_agent(&coordinator, config("not-a-url", 1))
        .ended()
        .await;
    assert!(matches!(fatal, Err(SessionError::Url)), "{fatal:?}");
    assert_eq!(coordinator.connector.attempts.load(Ordering::SeqCst), 1);
}

// ---- a real WebSocket on a loopback TCP port ----

#[tokio::test]
async fn the_agent_serves_a_job_over_a_tcp_websocket_and_connects_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws/provider", listener.local_addr().unwrap());
    let coordinator = Coordinator::start().await;
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run_agent(
        config(&url, 1),
        provider_key(),
        ScriptedBackend::new(),
        shutdown.clone(),
    ));

    for round in 0..2 {
        let (stream, _) = tokio::time::timeout(WAIT, listener.accept())
            .await
            .expect("the agent connects")
            .unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let registered = coordinator.hello(&mut ws).await;
        coordinator.ack(&mut ws, &registered, 3600).await;
        let job_id = format!("job-{round}");
        send(&mut ws, &dispatch(&job_id, "reply")).await;
        let (chunks, terminal) = read_job(&mut ws, &job_id).await;
        assert_eq!(assert_chunk_order(&chunks), ["Hel", "lo", "!", ""]);
        assert_receipt(&terminal, &job_id, registered.provider);
        // Dropping the socket ends the session; the agent then connects again.
    }

    shutdown.cancel();
    let ended = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
}

#[test]
fn the_delay_doubles_up_to_its_limit() {
    let backoff = Backoff {
        initial: Duration::from_millis(100),
        max: Duration::from_millis(1000),
    };
    let full: Vec<u128> = (0..6).map(|n| backoff.delay(n, 1.0).as_millis()).collect();
    assert_eq!(full, [100, 200, 400, 800, 1000, 1000]);
    let half: Vec<u128> = (0..6).map(|n| backoff.delay(n, 0.0).as_millis()).collect();
    assert_eq!(half, [50, 100, 200, 400, 500, 500]);
    assert_eq!(backoff.delay(u32::MAX, 1.0), Duration::from_millis(1000));
    assert_eq!(backoff.delay(40, 0.5), Duration::from_millis(750));
    assert_eq!(backoff.delay(0, f64::NAN), Duration::from_millis(100));
    assert_eq!(backoff.delay(0, 7.0), Duration::from_millis(100));
    for attempt in 0..64 {
        let delay = Backoff::default().delay(attempt, 0.3);
        assert!(delay <= Duration::from_secs(60) && delay >= Duration::from_millis(500));
    }
}

// ---- sealed (P1) jobs ----

mod sealed_jobs {
    use super::*;
    use crate::attestation::TestPkiAttestationSource;
    use flotilla_protocol::seal::{seal_request, Ephemeral, ResponseContext, SealedChunk};
    use flotilla_protocol::{verify_p1_attestation, AttestationBundle};

    fn p1_config(
        url: &str,
        max_concurrency: u32,
        source: &Arc<TestPkiAttestationSource>,
    ) -> AgentConfig {
        let mut cfg = config(url, max_concurrency);
        cfg.policy = OwnerPolicy::new(max_concurrency)
            .unwrap()
            .with_allowed_class(PrivacyClass::P1)
            .unwrap();
        cfg.attestation = Some(Arc::clone(source) as Arc<dyn AttestationSource>);
        cfg
    }

    /// Checks a P1 registration: the claim, the key and the evidence for this session.
    fn assert_attested(registered: &Registered, source: &TestPkiAttestationSource) -> Bytes32 {
        assert_eq!(registered.class_claim, PrivacyClass::P1);
        let hpke_pubkey = registered
            .hpke_pubkey
            .expect("a p1 claim carries a job key");
        let bundle = registered
            .attestation
            .as_deref()
            .expect("a p1 claim carries evidence");
        let binding = P1Binding {
            xwing_pubkey_hash: registered
                .xwing_pubkey
                .as_deref()
                .map(flotilla_protocol::sha256),
            provider: registered.provider,
            hpke_pubkey,
            session_id: registered.session_id,
            session_nonce: registered.nonce,
        };
        verify_p1_attestation(bundle, source.policy(), &binding, unix_now())
            .expect("the evidence verifies for this session and key");
        hpke_pubkey
    }

    /// Accepts a connection, checks the P1 registration and accepts it at `accepted`.
    async fn establish_p1(
        coordinator: &Coordinator,
        source: &TestPkiAttestationSource,
        accepted: PrivacyClass,
    ) -> (Ws, Registered) {
        let mut ws = coordinator.accept().await;
        let registered = coordinator.hello(&mut ws).await;
        assert_attested(&registered, source);
        coordinator
            .ack_class(&mut ws, &registered, 3600, accepted)
            .await;
        (ws, registered)
    }

    /// What a consumer seals, and how it is addressed.
    struct Seal<'a> {
        plaintext: Vec<u8>,
        recipient: Bytes32,
        provider: Address,
        session_id: Bytes32,
        aad_job_id: &'a str,
        aad_model: ModelId,
    }

    impl<'a> Seal<'a> {
        fn to(registered: &Registered, job_id: &'a str, script: &str) -> Self {
            Self {
                plaintext: json!({"messages": [
                    {"role": "user", "content": script},
                    {"role": "user", "content": "classified: tango-7 alpha"}
                ]})
                .to_string()
                .into_bytes(),
                recipient: registered.hpke_pubkey.unwrap(),
                provider: registered.provider,
                session_id: registered.session_id,
                aad_job_id: job_id,
                aad_model: model(),
            }
        }

        fn seal(&self) -> (SealedRequestWire, ResponseContext) {
            let mut keying_material = [0u8; 32];
            rand::fill(&mut keying_material);
            let aad = sealed_request_aad(
                &self.provider,
                &self.session_id,
                self.aad_job_id,
                &self.aad_model,
            );
            let (sealed, context) = seal_request(
                Ephemeral::from_keying_material(&keying_material),
                &self.recipient,
                &aad,
                &self.plaintext,
            )
            .unwrap();
            (SealedRequestWire::from_sealed(&sealed), context)
        }
    }

    fn sealed_dispatch(job_id: &str, sealed_request: SealedRequestWire) -> WireMessage {
        WireMessage::JobDispatch {
            job_id: job_id.to_string(),
            epoch: 42,
            consumer_id: "acct-7".to_string(),
            job_hash: job_hash(job_id),
            model: model(),
            privacy_class: PrivacyClass::P1,
            prompt_json: String::new(),
            max_tokens: Some(64),
            stream: true,
            sealed_request: Some(sealed_request),
        }
    }

    /// Sends a sealed job and returns the consumer's side of its response.
    async fn send_sealed<P: Pipe>(
        ws: &mut WebSocketStream<P>,
        registered: &Registered,
        job_id: &str,
        script: &str,
    ) -> ResponseContext {
        let (sealed, context) = Seal::to(registered, job_id, script).seal();
        send(ws, &sealed_dispatch(job_id, sealed)).await;
        context
    }

    /// Opens a sealed stream as the consumer does. Checks that no frame carries plaintext,
    /// that the salt is on chunk 0 only, and the chunk order.
    fn open_chunks(
        chunks: &[WireMessage],
        context: ResponseContext,
        registered: &Registered,
        job_id: &str,
    ) -> Vec<SealedChunkPlaintext> {
        let binding = sealed_chunk_aad(
            &registered.provider,
            &registered.session_id,
            job_id,
            &model(),
        );
        let mut key = None;
        let mut context = Some(context);
        let mut opened = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let WireMessage::JobChunk {
                seq,
                delta_content,
                finish_reason,
                last,
                logprobs,
                sealed_chunk,
                ..
            } = chunk
            else {
                panic!("not a chunk: {chunk:?}");
            };
            assert_eq!(*seq, index as u64);
            assert_eq!(*last, index + 1 == chunks.len());
            assert!(delta_content.is_empty(), "no plaintext on the wire");
            assert!(finish_reason.is_none() && logprobs.is_none());
            let sealed = sealed_chunk.as_ref().expect("every chunk is sealed");
            assert_eq!(sealed.salt.is_some(), *seq == 0);
            if let Some(salt) = sealed.salt {
                key = Some(context.take().unwrap().response_key(salt));
            }
            let chunk: SealedChunk = sealed.to_sealed(*seq, *last).unwrap();
            let plaintext = key
                .as_mut()
                .expect("chunk 0 carries the salt")
                .open_chunk_bound(&chunk, &binding)
                .expect("the chunk opens under the job binding");
            opened.push(serde_json::from_slice(&plaintext).unwrap());
        }
        opened
    }

    fn assert_no_plaintext(frames: &[WireMessage], secrets: &[&str]) {
        for frame in frames {
            let text = String::from_utf8(encode_frame(frame).unwrap()).unwrap();
            for secret in secrets {
                assert!(!text.contains(secret), "{secret:?} is on the wire: {text}");
            }
        }
    }

    fn deltas(opened: &[SealedChunkPlaintext]) -> Vec<&str> {
        opened.iter().map(|c| c.delta.as_str()).collect()
    }

    #[tokio::test]
    async fn a_p1_agent_registers_a_fresh_job_key_with_evidence_bound_to_each_session() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let agent = spawn_agent(&coordinator, p1_config(&coordinator.url, 1, &source));

        let mut keys = Vec::new();
        for _ in 0..2 {
            let mut ws = coordinator.accept().await;
            let registered = coordinator.hello(&mut ws).await;
            keys.push(assert_attested(&registered, &source));
            // The evidence does not verify for another session or another key.
            let bundle = registered.attestation.as_deref().unwrap();
            let other_session = P1Binding {
                xwing_pubkey_hash: registered
                    .xwing_pubkey
                    .as_deref()
                    .map(flotilla_protocol::sha256),
                provider: registered.provider,
                hpke_pubkey: keys[keys.len() - 1],
                session_id: [0xee; 32],
                session_nonce: registered.nonce,
            };
            assert!(
                verify_p1_attestation(bundle, source.policy(), &other_session, unix_now()).is_err()
            );
            let other_key = P1Binding {
                hpke_pubkey: [0xee; 32],
                session_id: registered.session_id,
                ..other_session
            };
            assert!(
                verify_p1_attestation(bundle, source.policy(), &other_key, unix_now()).is_err()
            );
            coordinator
                .ack_class(&mut ws, &registered, 3600, PrivacyClass::P1)
                .await;
            assert!(matches!(recv(&mut ws).await, WireMessage::Heartbeat(_)));
            // The connection ends; the agent connects again with a new key.
            drop(ws);
        }
        assert_ne!(keys[0], keys[1], "each session has its own job key");
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_changed_endpoint_stops_an_active_private_job() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let backend = ScriptedBackend::new();
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            backend.clone(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;
        send_sealed(&mut ws, &registered, "active", "hold").await;
        recv_job(&mut ws).await;
        backend.endpoint_changed.store(true, Ordering::SeqCst);
        assert!(matches!(
            agent.ended().await,
            Err(SessionError::Attestation(_))
        ));
    }

    #[tokio::test]
    async fn monitor_rejects_a_changed_gpu_and_replayed_nonce() {
        let source = TestPkiAttestationSource::new(unix_now());
        let binding = P1Binding {
            xwing_pubkey_hash: Some([1; 32]),
            provider: [2; 20],
            hpke_pubkey: [3; 32],
            session_id: [4; 32],
            session_nonce: [5; 32],
        };
        let bundle = source.bundle(&binding).unwrap();
        let monitor = GpuMonitor::new(binding, &bundle).unwrap();
        monitor.refresh(&source).await.unwrap();
        assert!(monitor
            .refresh(&TestPkiAttestationSource::new(unix_now()))
            .await
            .is_err());
        assert!(monitor.check(&bundle.gpu_evidence, &[6; 32]).is_err());
    }

    #[tokio::test]
    async fn a_sealed_job_streams_only_ciphertext_and_ends_with_a_p1_receipt() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let backend = ScriptedBackend::new();
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            backend.clone(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;

        let context = send_sealed(&mut ws, &registered, "job-1", "reply-secret").await;
        let (chunks, terminal) = read_job(&mut ws, "job-1").await;
        assert_no_plaintext(
            &chunks,
            &["secret words", "café", "tango-7", "classified", "\"stop\""],
        );
        assert_no_plaintext(
            std::slice::from_ref(&terminal),
            &["secret words", "tango-7"],
        );
        let opened = open_chunks(&chunks, context, &registered, "job-1");
        assert_eq!(
            deltas(&opened),
            ["secret words: ", "café ", "tango-7 !", ""]
        );
        for chunk in &opened[..opened.len() - 1] {
            assert_eq!(chunk.finish_reason, None);
        }
        assert_eq!(
            opened.last().unwrap().finish_reason.as_deref(),
            Some("stop")
        );
        let receipt =
            assert_receipt_class(&terminal, "job-1", registered.provider, PrivacyClass::P1);
        assert_eq!(receipt.job_hash, job_hash("job-1"));
        assert_eq!(
            (receipt.input_tokens, receipt.output_tokens),
            (USAGE.input_tokens, USAGE.output_tokens)
        );

        // Two jobs get two independent salts and streams.
        let first = send_sealed(&mut ws, &registered, "job-2", "reply").await;
        let (chunks_2, terminal) = read_job(&mut ws, "job-2").await;
        assert_receipt_class(&terminal, "job-2", registered.provider, PrivacyClass::P1);
        let second = send_sealed(&mut ws, &registered, "job-3", "reply").await;
        let (chunks_3, terminal) = read_job(&mut ws, "job-3").await;
        assert_receipt_class(&terminal, "job-3", registered.provider, PrivacyClass::P1);
        let salt = |chunks: &[WireMessage]| match &chunks[0] {
            WireMessage::JobChunk {
                sealed_chunk: Some(sealed),
                ..
            } => sealed.salt.unwrap(),
            other => panic!("{other:?}"),
        };
        assert_ne!(salt(&chunks_2), salt(&chunks_3));
        let opened = open_chunks(&chunks_2, first, &registered, "job-2");
        assert_eq!(deltas(&opened), ["Hel", "lo", "!", ""]);
        assert_eq!(opened[3].finish_reason.as_deref(), Some("length"));
        // A chunk does not open under another job's binding, and opens under its own.
        let WireMessage::JobChunk {
            sealed_chunk: Some(sealed),
            seq,
            last,
            ..
        } = &chunks_3[0]
        else {
            panic!("not a sealed chunk");
        };
        let mut stream_key = second.response_key(sealed.salt.unwrap());
        let chunk = sealed.to_sealed(*seq, *last).unwrap();
        let binding = |job_id: &str| {
            sealed_chunk_aad(
                &registered.provider,
                &registered.session_id,
                job_id,
                &model(),
            )
        };
        assert!(stream_key
            .open_chunk_bound(&chunk, &binding("job-2"))
            .is_err());
        assert!(stream_key
            .open_chunk_bound(&chunk, &binding("job-3"))
            .is_ok());
        assert_eq!(backend.started.load(Ordering::SeqCst), 3);
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn sealed_chunks_carry_log_probabilities_and_long_text_inside_the_ciphertext() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            ScriptedBackend::new(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;

        let mut seal = Seal::to(&registered, "job-1", "reply-logprobs");
        seal.plaintext = json!({
            "messages": [{"role": "user", "content": "reply-logprobs"}],
            "logprobs": true,
            "top_logprobs": 1,
            "seed": 7
        })
        .to_string()
        .into_bytes();
        let (sealed, context) = seal.seal();
        send(&mut ws, &sealed_dispatch("job-1", sealed)).await;
        let (chunks, terminal) = read_job(&mut ws, "job-1").await;
        assert_receipt_class(&terminal, "job-1", registered.provider, PrivacyClass::P1);
        let opened = open_chunks(&chunks, context, &registered, "job-1");
        assert_eq!(
            deltas(&opened),
            [
                "seed=Some(7) logprobs=true top=Some(1)",
                "Hel",
                "lo",
                "!",
                "?",
                ".",
                ""
            ]
        );
        let tokens = |chunk: &SealedChunkPlaintext| {
            chunk
                .logprobs
                .as_ref()
                .map(|entries| entries.iter().map(|e| e.token.clone()).collect::<Vec<_>>())
        };
        assert_eq!(tokens(&opened[1]), Some(vec!["H".into(), "el".into()]));
        // Entries the wire refuses are left out, as for a plaintext job: a NaN, a positive
        // log-probability, a list above the chunk limit, and an empty list.
        assert_eq!(tokens(&opened[2]), None);
        assert_eq!(tokens(&opened[3]), None);
        assert_eq!(tokens(&opened[4]), None);
        assert_eq!(tokens(&opened[5]), None);

        // A delta longer than one sealed piece is split, and nothing is lost.
        let context = send_sealed(&mut ws, &registered, "job-2", "reply-long").await;
        let (chunks, terminal) = read_job(&mut ws, "job-2").await;
        assert_receipt_class(&terminal, "job-2", registered.provider, PrivacyClass::P1);
        let opened = open_chunks(&chunks, context, &registered, "job-2");
        assert_eq!(
            opened.len(),
            4,
            "20 KiB of text in three pieces, then the final chunk"
        );
        let text: String = opened.iter().map(|c| c.delta.as_str()).collect();
        assert_eq!(text, "é".repeat(10 * 1024));
        assert!(opened
            .iter()
            .all(|c| c.delta.len() <= SEALED_DELTA_PIECE_BYTES));
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_sealed_job_with_no_text_sends_the_salt_on_its_final_chunk() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            ScriptedBackend::new(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;
        let context = send_sealed(&mut ws, &registered, "job-1", "finish-only").await;
        let (chunks, terminal) = read_job(&mut ws, "job-1").await;
        assert_eq!(chunks.len(), 1);
        let opened = open_chunks(&chunks, context, &registered, "job-1");
        assert_eq!(
            opened,
            [SealedChunkPlaintext {
                delta: String::new(),
                finish_reason: Some("length".into()),
                logprobs: None,
            }]
        );
        assert_receipt_class(&terminal, "job-1", registered.provider, PrivacyClass::P1);
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_sealed_request_that_does_not_open_or_names_a_model_never_reaches_the_engine() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let backend = ScriptedBackend::new();
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            backend.clone(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;

        let other_key = crate::sealed::JobKey::generate().public_key();
        let unknown = ModelId::new("unknown-model").unwrap();
        type SealCase<'a> = (
            &'a str,
            Box<dyn Fn(&mut Seal<'_>)>,
            Option<ModelId>,
            JobFailedReason,
        );
        let cases: Vec<SealCase<'_>> = vec![
            (
                "job-1",
                Box::new(|s: &mut Seal<'_>| s.aad_job_id = "job-x"),
                None,
                JobFailedReason::CouldNotOpen,
            ),
            (
                "job-2",
                Box::new(|s: &mut Seal<'_>| s.aad_model = ModelId::new("other-model").unwrap()),
                None,
                JobFailedReason::CouldNotOpen,
            ),
            (
                "job-3",
                Box::new(move |s: &mut Seal<'_>| s.recipient = other_key),
                None,
                JobFailedReason::CouldNotOpen,
            ),
            (
                "job-4",
                Box::new(|s: &mut Seal<'_>| s.session_id = [0xab; 32]),
                None,
                JobFailedReason::CouldNotOpen,
            ),
            (
                "job-5",
                Box::new(|s: &mut Seal<'_>| s.provider = [0xcd; 20]),
                None,
                JobFailedReason::CouldNotOpen,
            ),
            (
                "job-6",
                Box::new(|s: &mut Seal<'_>| {
                    s.plaintext = json!({
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "reply"}]
                    })
                    .to_string()
                    .into_bytes()
                }),
                None,
                JobFailedReason::PlaintextCarriesModel,
            ),
            (
                "job-7",
                Box::new(|s: &mut Seal<'_>| s.plaintext = b"not json".to_vec()),
                None,
                JobFailedReason::Malformed,
            ),
            (
                "job-8",
                Box::new(|s: &mut Seal<'_>| s.aad_model = ModelId::new("unknown-model").unwrap()),
                Some(unknown),
                JobFailedReason::ModelNotLoaded,
            ),
        ];
        for (job_id, change, dispatch_model, reason) in cases {
            let mut seal = Seal::to(&registered, job_id, "reply");
            change(&mut seal);
            let (sealed, _) = seal.seal();
            let mut message = sealed_dispatch(job_id, sealed);
            if let (Some(name), WireMessage::JobDispatch { model, .. }) =
                (dispatch_model, &mut message)
            {
                *model = name;
            }
            send(&mut ws, &message).await;
            let (chunks, terminal) = read_job(&mut ws, job_id).await;
            assert!(chunks.is_empty(), "{job_id}");
            assert_failed(&terminal, reason);
        }
        // A ciphertext with a changed byte does not open.
        let (mut sealed, _) = Seal::to(&registered, "job-9", "reply").seal();
        let mut bytes = base64_decode(&sealed.ciphertext_b64);
        bytes[10] ^= 1;
        sealed.ciphertext_b64 = base64_encode(&bytes);
        send(&mut ws, &sealed_dispatch("job-9", sealed)).await;
        let (_, terminal) = read_job(&mut ws, "job-9").await;
        assert_failed(&terminal, JobFailedReason::CouldNotOpen);
        assert_eq!(backend.started.load(Ordering::SeqCst), 0);

        // The session still serves a well-formed sealed job.
        let context = send_sealed(&mut ws, &registered, "job-10", "reply").await;
        let (chunks, terminal) = read_job(&mut ws, "job-10").await;
        assert_eq!(
            deltas(&open_chunks(&chunks, context, &registered, "job-10")),
            ["Hel", "lo", "!", ""]
        );
        assert_receipt_class(&terminal, "job-10", registered.provider, PrivacyClass::P1);
        assert!(agent.stop().await.is_ok());
    }

    fn base64_decode(text: &str) -> Vec<u8> {
        let wire = SealedChunkWire {
            salt: None,
            ciphertext_b64: text.to_string(),
        };
        // The request ciphertext is not a chunk size, so decode it with the request type.
        let request = SealedRequestWire {
            encapped_key: vec![0; 32],
            suite: None,
            padding_profile: None,
            ciphertext_b64: wire.ciphertext_b64,
        };
        request.to_sealed().unwrap().ciphertext
    }

    fn base64_encode(bytes: &[u8]) -> String {
        SealedRequestWire::from_sealed(&flotilla_protocol::seal::SealedRequest {
            enc: [0; 32],
            ciphertext: bytes.to_vec(),
        })
        .ciphertext_b64
    }

    #[tokio::test]
    async fn a_sealed_job_on_a_session_not_accepted_at_p1_is_refused() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let backend = ScriptedBackend::new();
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            backend.clone(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P0).await;
        send_sealed(&mut ws, &registered, "job-1", "reply").await;
        let (chunks, terminal) = read_job(&mut ws, "job-1").await;
        assert!(chunks.is_empty());
        assert_failed(&terminal, JobFailedReason::CouldNotOpen);
        assert_eq!(backend.started.load(Ordering::SeqCst), 0);

        // A plaintext job still runs on the session.
        send(&mut ws, &dispatch("job-2", "reply")).await;
        let (chunks, terminal) = read_job(&mut ws, "job-2").await;
        assert_eq!(assert_chunk_order(&chunks), ["Hel", "lo", "!", ""]);
        assert_receipt(&terminal, "job-2", registered.provider);
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_p0_agent_refuses_a_sealed_job_and_sends_no_key_or_evidence() {
        let coordinator = Coordinator::start().await;
        let backend = ScriptedBackend::new();
        let agent = spawn_session(&coordinator, config(&coordinator.url, 1), backend.clone());
        let mut ws = coordinator.accept().await;
        let registered = coordinator.hello(&mut ws).await;
        assert_eq!(registered.class_claim, PrivacyClass::P0);
        assert!(registered.hpke_pubkey.is_none() && registered.attestation.is_none());
        coordinator.ack(&mut ws, &registered, 3600).await;

        let recipient = crate::sealed::JobKey::generate().public_key();
        let mut seal = Seal::to(
            &registered_with_key(&registered, recipient),
            "job-1",
            "reply",
        );
        seal.recipient = recipient;
        let (sealed, _) = seal.seal();
        send(&mut ws, &sealed_dispatch("job-1", sealed)).await;
        let (_, terminal) = read_job(&mut ws, "job-1").await;
        assert_failed(&terminal, JobFailedReason::CouldNotOpen);
        assert_eq!(backend.started.load(Ordering::SeqCst), 0);
        assert!(agent.stop().await.is_ok());
    }

    fn registered_with_key(registered: &Registered, key: Bytes32) -> Registered {
        Registered {
            session_id: registered.session_id,
            nonce: registered.nonce,
            provider: registered.provider,
            class_claim: registered.class_claim,
            profile: registered.profile.clone(),
            models: registered.models.clone(),
            hpke_pubkey: Some(key),
            xwing_pubkey: registered.xwing_pubkey.clone(),
            attestation: None,
        }
    }

    #[tokio::test]
    async fn a_cancelled_sealed_job_ends_with_a_sealed_final_chunk_or_as_cancelled() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let backend = ScriptedBackend::new();
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            backend.clone(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;

        let context = send_sealed(&mut ws, &registered, "job-1", "hold").await;
        let first = recv_job(&mut ws).await;
        let second = recv_job(&mut ws).await;
        send(&mut ws, &cancel_job("job-1")).await;
        let (rest, terminal) = read_job(&mut ws, "job-1").await;
        assert_eq!(rest.len(), 1, "only the final chunk follows the cancel");
        let chunks = [first, second, rest[0].clone()];
        let opened = open_chunks(&chunks, context, &registered, "job-1");
        assert_eq!(deltas(&opened), ["abcd", "efgh", ""]);
        assert_eq!(
            opened[2].finish_reason, None,
            "a cancelled stream has no finish reason"
        );
        let receipt =
            assert_receipt_class(&terminal, "job-1", registered.provider, PrivacyClass::P1);
        assert_eq!(receipt.output_tokens, 2);
        assert_quiet(&mut ws).await;

        let before = backend.started.load(Ordering::SeqCst);
        send_sealed(&mut ws, &registered, "job-2", "hold-silent").await;
        tokio::time::timeout(WAIT, async {
            while backend.started.load(Ordering::SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        send(&mut ws, &cancel_job("job-2")).await;
        let (chunks, terminal) = read_job(&mut ws, "job-2").await;
        assert!(chunks.is_empty());
        assert_failed(&terminal, JobFailedReason::Cancelled);
        assert_quiet(&mut ws).await;
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_sealed_request_above_the_plaintext_frame_limit_is_received_and_served() {
        assert_eq!(
            websocket_config().max_message_size,
            Some(MAX_SEALED_WIRE_FRAME_BYTES)
        );
        assert_eq!(
            websocket_config().max_frame_size,
            Some(MAX_SEALED_WIRE_FRAME_BYTES)
        );

        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let agent = spawn_session(
            &coordinator,
            p1_config(&coordinator.url, 1, &source),
            ScriptedBackend::new(),
        );
        let (mut ws, registered) = establish_p1(&coordinator, &source, PrivacyClass::P1).await;
        let mut seal = Seal::to(&registered, "job-1", "reply");
        let big = "x".repeat(3 * 1024 * 1024 + 512 * 1024);
        seal.plaintext = json!({"messages": [
            {"role": "user", "content": "reply"},
            {"role": "user", "content": big}
        ]})
        .to_string()
        .into_bytes();
        let (sealed, context) = seal.seal();
        let message = sealed_dispatch("job-1", sealed);
        let frame = encode_frame(&message).unwrap();
        assert!(frame.len() > flotilla_protocol::MAX_WIRE_FRAME_BYTES);
        send(&mut ws, &message).await;
        let (chunks, terminal) = read_job(&mut ws, "job-1").await;
        assert_eq!(
            deltas(&open_chunks(&chunks, context, &registered, "job-1")),
            ["Hel", "lo", "!", ""]
        );
        assert_receipt_class(&terminal, "job-1", registered.provider, PrivacyClass::P1);
        assert!(agent.stop().await.is_ok());
    }

    #[tokio::test]
    async fn a_p1_policy_without_an_attestation_source_is_a_fatal_error() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        let mut cfg = p1_config(&coordinator.url, 1, &source);
        cfg.attestation = None;
        let agent = spawn_agent(&coordinator, cfg);
        let ended = agent.ended().await;
        assert!(
            matches!(ended, Err(SessionError::AttestationNotConfigured)),
            "{ended:?}"
        );
        assert!(SessionError::AttestationNotConfigured.is_fatal());
        assert_eq!(coordinator.connector.attempts.load(Ordering::SeqCst), 0);
    }

    /// A source that fails, or that answers with evidence for another session.
    #[derive(Debug)]
    enum BadSource {
        Fails,
        OtherSession(Arc<TestPkiAttestationSource>),
        Slow,
    }

    #[async_trait]
    impl AttestationSource for BadSource {
        async fn attest(
            &self,
            binding: &P1Binding,
        ) -> Result<AttestationBundle, AttestationSourceError> {
            match self {
                BadSource::Fails => Err(AttestationSourceError::Source("no device".into())),
                BadSource::OtherSession(source) => source.bundle(&P1Binding {
                    session_nonce: [0x99; 32],
                    ..*binding
                }),
                BadSource::Slow => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Err(AttestationSourceError::Source("too late".into()))
                }
            }
        }
    }

    #[tokio::test]
    async fn no_register_is_sent_without_evidence_for_this_session() {
        let coordinator = Coordinator::start().await;
        let source = Arc::new(TestPkiAttestationSource::new(unix_now()));
        for bad in [
            BadSource::Fails,
            BadSource::OtherSession(Arc::clone(&source)),
            BadSource::Slow,
        ] {
            let mut cfg = p1_config(&coordinator.url, 1, &source);
            cfg.attestation_timeout = Duration::from_millis(100);
            let label = format!("{bad:?}");
            cfg.attestation = Some(Arc::new(bad));
            let (ended, sent_a_frame) = session_after_hello(cfg, &coordinator).await;
            match &ended {
                SessionError::Attestation(AttestationSourceError::Source(_)) => {
                    assert!(label.starts_with("Fails"))
                }
                SessionError::Attestation(AttestationSourceError::Binding(_)) => {
                    assert!(label.starts_with("OtherSession"))
                }
                SessionError::Timeout(_) => assert!(label.starts_with("Slow")),
                other => panic!("{label}: {other:?}"),
            }
            assert!(!ended.is_fatal(), "{label}");
            assert!(!sent_a_frame, "{label}: no register is sent");
        }
    }

    #[test]
    fn a_text_is_split_on_character_boundaries() {
        assert_eq!(split_text("", 4), Vec::<&str>::new());
        assert_eq!(split_text("abc", 4), ["abc"]);
        assert_eq!(split_text("abcd", 4), ["abcd"]);
        assert_eq!(split_text("abcde", 4), ["abcd", "e"]);
        assert_eq!(split_text("ééé", 4), ["éé", "é"]);
        assert_eq!(split_text("a€b", 2), ["a", "€", "b"]);
        let long = "日本語".repeat(5000);
        let pieces = split_text(&long, SEALED_DELTA_PIECE_BYTES);
        assert!(pieces.iter().all(|p| p.len() <= SEALED_DELTA_PIECE_BYTES));
        assert_eq!(pieces.concat(), long);
    }

    #[test]
    fn the_worst_escaped_piece_fits_one_sealed_chunk() {
        // Every byte a control character: JSON escapes each as six bytes.
        let piece = "\u{1}".repeat(SEALED_DELTA_PIECE_BYTES);
        let plaintext = SealedChunkPlaintext {
            delta: piece,
            finish_reason: None,
            logprobs: None,
        };
        assert!(serde_json::to_vec(&plaintext).unwrap().len() <= MAX_CHUNK_PLAINTEXT_BYTES);
    }

    #[tokio::test]
    async fn a_job_runner_refuses_a_class_and_stream_that_do_not_match() {
        let backend = ScriptedBackend::new();
        let context = JobContext {
            key: provider_key(),
            backend: backend.clone(),
            domain: domain(),
            coordinator: coordinator_key().address(),
            cancel_grace: Duration::from_millis(200),
        };
        let prompt = json!({"messages": [{"role": "user", "content": "reply"}]}).to_string();
        let job = || {
            let key = crate::sealed::JobKey::generate();
            let (sealed, _) = seal_request(
                Ephemeral::from_keying_material(&[3; 32]),
                &key.public_key(),
                b"",
                b"x",
            )
            .unwrap();
            let (_, response) = key.open(&sealed, b"").unwrap();
            SealedJob {
                response,
                chunk_binding: Default::default(),
            }
        };
        for (class, sealed) in [(PrivacyClass::P0, Some(job())), (PrivacyClass::P1, None)] {
            let spec = JobSpec {
                job_id: "job-1".into(),
                epoch: 42,
                consumer_id: "acct-7".into(),
                job_hash: job_hash("job-1"),
                model: model(),
                privacy_class: class,
            };
            let request = parse_job_request(&model(), &prompt, None).unwrap();
            let (out, mut out_rx) = mpsc::channel(8);
            let (end, _) = run_job(
                &context,
                spec,
                request,
                sealed,
                &CancellationToken::new(),
                &JobDelivery::default(),
                &out,
            )
            .await;
            assert!(
                matches!(end, JobEnd::Failed(JobFailedReason::CouldNotOpen)),
                "{class}"
            );
            assert!(out_rx.try_recv().is_err());
        }
        assert_eq!(backend.started.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_sealed_path_checks_the_session_before_it_opens_anything() {
        let served_model = model();
        let served: HashSet<&ModelId> = [&served_model].into_iter().collect();
        let policy = OwnerPolicy::new(1)
            .unwrap()
            .with_allowed_class(PrivacyClass::P1)
            .unwrap();
        let key = crate::sealed::JobKey::generate();
        let provider = provider_key().address();
        let session_id = [0x21; 32];
        let aad = sealed_request_aad(&provider, &session_id, "job-1", &served_model);
        let (sealed, _) = seal_request(
            Ephemeral::from_keying_material(&[4; 32]),
            &key.public_key(),
            &aad,
            br#"{"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .unwrap();
        let wire = SealedRequestWire::from_sealed(&sealed);
        let dispatch = |privacy_class, prompt_json, sealed_request| SealedDispatch {
            job_id: "job-1",
            model: &served_model,
            privacy_class,
            prompt_json,
            sealed_request,
            max_tokens: None,
        };
        let session = |accepted_class, job_key| SealedSession {
            accepted_class,
            job_key,
            provider,
            session_id,
        };
        let refused = |s: &SealedSession<'_>, d: SealedDispatch<'_>| {
            admit_sealed(&policy, s, &served, d).err()
        };

        let p1 = session(PrivacyClass::P1, Some(&key));
        assert_eq!(
            refused(
                &session(PrivacyClass::P0, Some(&key)),
                dispatch(PrivacyClass::P1, "", Some(&wire))
            ),
            Some(JobFailedReason::CouldNotOpen)
        );
        assert_eq!(
            refused(&p1, dispatch(PrivacyClass::P0, "", Some(&wire))),
            Some(JobFailedReason::CouldNotOpen)
        );
        assert_eq!(
            refused(
                &session(PrivacyClass::P1, None),
                dispatch(PrivacyClass::P1, "", Some(&wire))
            ),
            Some(JobFailedReason::ProviderMismatch)
        );
        assert_eq!(
            refused(&p1, dispatch(PrivacyClass::P1, "", None)),
            Some(JobFailedReason::CouldNotOpen)
        );
        assert_eq!(
            refused(&p1, dispatch(PrivacyClass::P1, "{}", Some(&wire))),
            Some(JobFailedReason::CouldNotOpen)
        );
        let (_, request, sealed_job) = admit_sealed(
            &policy,
            &p1,
            &served,
            dispatch(PrivacyClass::P1, "", Some(&wire)),
        )
        .unwrap();
        assert_eq!(request.messages[0].content, "hi");
        assert_eq!(
            sealed_job.chunk_binding[0],
            sealed_chunk_aad(&provider, &session_id, "job-1", &served_model)
        );
        // A P0 policy refuses the job after it opens, before it takes a slot.
        let p0_policy = OwnerPolicy::new(1).unwrap();
        assert_eq!(
            admit_sealed(
                &p0_policy,
                &p1,
                &served,
                dispatch(PrivacyClass::P1, "", Some(&wire))
            )
            .err(),
            Some(JobFailedReason::CouldNotOpen)
        );
    }
}
