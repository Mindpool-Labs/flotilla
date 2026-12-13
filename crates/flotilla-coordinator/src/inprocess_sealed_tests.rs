//! In-process tests of the P1 relay: attested registration, `/v1/sealed/providers` and
//! `/v1/sealed/chat/completions`. The handlers are called directly and registrations run
//! through the hub's real admission path, so these tests need no network. The loopback tests in
//! `tests/sealed_loopback.rs` cover the same paths over real connections.
//!
//! Every attestation here is real: P-384 certificate chains, a signed 1,184-byte SEV-SNP report
//! and signed SPDM GPU evidence, from `attestation::test_pki`. Every request and chunk is
//! really sealed with HPKE and ChaCha20-Poly1305.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use flotilla_protocol::attestation::test_pki::{self, TestAttestation};
use flotilla_protocol::attestation::SEV_POLICY_DEBUG;
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::seal::{
    open_request, seal_request, Ephemeral, JobSecret, ResponseContext, SealedChunk,
};
use flotilla_protocol::{
    encode_frame, format_hex, parse_hex_fixed, sealed_chunk_aad, sealed_request_aad, sha256,
    verify_dual_signed_receipt, verify_p1_attestation, Address, AttestationBundle,
    AttestationPolicy, Bytes32, CapabilityProfile, Eip712Domain, JobFailedReason, ModelId,
    ModelSpec, P1Binding, PrivacyClass, Receipt, SealedChunkWire, SealedRequestWire, SessionAuth,
    SigningKey, WireMessage,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::api::{chat_completions, receipt, JOB_HASH_HEADER, PRIVACY_CLASS_HEADER};
use crate::hub::RegisterRefusal;
use crate::ledger_store::LedgerStore;
use crate::sealed::{sealed_chat_completions, sealed_providers, ProvidersQuery};
use crate::{unix_now, CoordinatorConfig, CoordinatorState};

const MODEL: &str = "m-1";
const TOKEN: &str = "sk-alice";
const BROKE_TOKEN: &str = "sk-broke";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);
/// A prompt that must never appear in any frame or answer the coordinator produces.
const SECRET_PROMPT: &str = "the launch codes are 0000";

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x30;
    b[31] = n;
    SigningKey::from_bytes(&b).unwrap()
}

fn template() -> TestAttestation {
    TestAttestation::new(
        P1Binding {
            xwing_pubkey_hash: None,
            provider: [0; 20],
            hpke_pubkey: [0; 32],
            session_id: [0; 32],
            session_nonce: [0; 32],
        },
        unix_now(),
    )
}

fn config(policy: &AttestationPolicy) -> CoordinatorConfig {
    CoordinatorConfig {
        fee_bps: 1000,
        holdback_bps: 2000,
        prices: vec![ModelPrice {
            model_id: ModelId::new(MODEL).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 2_000_000,
        }],
        max_accepted_class: PrivacyClass::P1,
        attestation_policy: Some(policy.clone()),
        ..CoordinatorConfig::default()
    }
}

fn seed(ledger: &LedgerStore) {
    ledger
        .seed_api_key(TOKEN, "alice", PrivacyClass::P1, CREDIT)
        .unwrap();
    ledger
        .seed_api_key(BROKE_TOKEN, "bob", PrivacyClass::P1, 0)
        .unwrap();
}

fn state(
    policy: &AttestationPolicy,
    tune: impl FnOnce(&mut CoordinatorConfig),
) -> CoordinatorState {
    let ledger = LedgerStore::open_in_memory().unwrap();
    seed(&ledger);
    let mut config = config(policy);
    tune(&mut config);
    CoordinatorState::new(config, SigningKey::from_bytes(&[0x42; 32]).unwrap(), ledger).unwrap()
}

fn profile() -> CapabilityProfile {
    CapabilityProfile {
        max_concurrency: 4,
        vram_mb: 81_920,
        est_prefill_tps: 1500.0,
        est_decode_tps: 120.0,
    }
}

fn models() -> Vec<ModelSpec> {
    vec![ModelSpec {
        model_id: ModelId::new(MODEL).unwrap(),
        context_window: 8192,
    }]
}

/// Binds the attestation to a session, then re-signs the GPU evidence and the report.
fn bind(att: &mut TestAttestation, provider: Address, hpke: Bytes32, sid: Bytes32, nonce: Bytes32) {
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

#[allow(clippy::too_many_arguments)]
fn register_msg(
    domain: &Eip712Domain,
    coordinator: Address,
    key: &SigningKey,
    sid: Bytes32,
    nonce: Bytes32,
    class: PrivacyClass,
    hpke: Option<Bytes32>,
    attestation: Option<AttestationBundle>,
) -> WireMessage {
    let auth = SessionAuth {
        session_id: sid,
        nonce,
        provider: key.address(),
        coordinator,
        class_claim: class,
    };
    let signature = key
        .sign_session_auth(domain, &auth)
        .unwrap()
        .to_bytes()
        .to_vec();
    WireMessage::Register {
        xwing_pubkey: None,
        session_id: sid,
        nonce,
        provider: key.address(),
        class_claim: class,
        profile: profile(),
        models: models(),
        signature,
        hpke_pubkey: hpke,
        attestation: attestation.map(Box::new),
    }
}

/// What a scripted P1 provider does with one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Seals every part, then signs a correct P1 receipt.
    Honest,
    /// Sends the first part as a plaintext chunk.
    PlaintextChunk,
    /// Signs a receipt that names P0.
    P0Receipt,
}

/// A P1 provider's job key and session, and the logic that answers a sealed job.
struct SealedEngine {
    key: SigningKey,
    secret: JobSecret,
    session_id: Bytes32,
    coordinator: Address,
    domain: Eip712Domain,
}

impl SealedEngine {
    /// Opens a sealed dispatch exactly as a provider would, and returns the opened request and
    /// the frames that answer it.
    fn answer(
        &self,
        dispatch: &WireMessage,
        parts: &[&str],
        behaviour: Behaviour,
    ) -> (Value, Vec<WireMessage>) {
        let WireMessage::JobDispatch {
            job_id,
            epoch,
            consumer_id,
            job_hash,
            model,
            privacy_class,
            prompt_json,
            sealed_request: Some(sealed),
            ..
        } = dispatch
        else {
            panic!("expected a sealed dispatch, got {dispatch:?}");
        };
        assert_eq!(*privacy_class, PrivacyClass::P1);
        assert!(prompt_json.is_empty(), "a P1 dispatch carried plaintext");
        let sealed = sealed.to_sealed().unwrap();
        // The coordinator's job hash is the hash of exactly what the consumer sealed.
        let mut cat = sealed.enc.to_vec();
        cat.extend_from_slice(&sealed.ciphertext);
        assert_eq!(*job_hash, sha256(&cat));
        let provider = self.key.address();
        let aad = sealed_request_aad(&provider, &self.session_id, job_id, model);
        let (plaintext, context) = open_request(&self.secret, &sealed, &aad).unwrap();
        let request: Value = serde_json::from_slice(&plaintext).unwrap();
        assert!(request.get("model").is_none());

        let salt: [u8; 32] = rand::random();
        let mut stream = context.response_key(salt);
        let binding = sealed_chunk_aad(&provider, &self.session_id, job_id, model);
        let mut frames = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let seq = i as u64;
            if behaviour == Behaviour::PlaintextChunk && i == 0 {
                frames.push(WireMessage::JobChunk {
                    job_id: job_id.clone(),
                    seq,
                    delta_content: (*part).to_owned(),
                    finish_reason: None,
                    last,
                    logprobs: None,
                    sealed_chunk: None,
                });
                continue;
            }
            let text = json!({ "delta": part, "finish_reason": last.then_some("stop") });
            let chunk = stream
                .seal_chunk_bound(text.to_string().as_bytes(), last, &binding)
                .unwrap();
            frames.push(WireMessage::JobChunk {
                job_id: job_id.clone(),
                seq,
                delta_content: String::new(),
                finish_reason: None,
                last,
                logprobs: None,
                sealed_chunk: Some(SealedChunkWire::from_sealed(
                    &chunk,
                    (seq == 0).then_some(salt),
                )),
            });
        }
        let t = unix_now();
        let receipt = Receipt {
            epoch: *epoch,
            job_hash: *job_hash,
            model_id: model.clone(),
            privacy_class: if behaviour == Behaviour::P0Receipt {
                PrivacyClass::P0
            } else {
                PrivacyClass::P1
            },
            input_tokens: 12,
            output_tokens: parts.len() as u64,
            provider,
            consumer_id: consumer_id.clone(),
            coordinator: self.coordinator,
            started_at: t,
            completed_at: t,
        };
        let provider_signature = self
            .key
            .sign_receipt(&self.domain, &receipt)
            .unwrap()
            .to_bytes()
            .to_vec();
        frames.push(WireMessage::JobDone {
            job_id: job_id.clone(),
            receipt,
            provider_signature,
        });
        (request, frames)
    }
}

/// A P1 provider registered through the hub's real admission path, without a socket.
struct P1Provider {
    state: CoordinatorState,
    engine: SealedEngine,
    rx: mpsc::Receiver<WireMessage>,
}

impl P1Provider {
    /// Registers with an attestation bound to the new session. `tamper` may change it after.
    fn register(
        state: &CoordinatorState,
        key: SigningKey,
        att: &mut TestAttestation,
        tamper: impl FnOnce(&mut TestAttestation),
    ) -> Result<(Self, PrivacyClass), RegisterRefusal> {
        let secret = JobSecret::from_keying_material(&rand::random());
        let hpke = secret.public_key();
        let domain = state.domain();
        let coordinator = state.coordinator_address();
        let (session_id, class, rx) = state.hub().register_test_session(|sid, nonce| {
            bind(att, key.address(), hpke, sid, nonce);
            tamper(att);
            let msg = register_msg(
                &domain,
                coordinator,
                &key,
                sid,
                nonce,
                PrivacyClass::P1,
                Some(hpke),
                Some(att.bundle.clone()),
            );
            encode_frame(&msg).unwrap()
        })?;
        Ok((
            Self {
                state: state.clone(),
                engine: SealedEngine {
                    key,
                    secret,
                    session_id,
                    coordinator,
                    domain,
                },
                rx,
            },
            class,
        ))
    }

    fn address(&self) -> Address {
        self.engine.key.address()
    }

    async fn next(&mut self) -> Option<WireMessage> {
        tokio::time::timeout(WAIT, self.rx.recv())
            .await
            .ok()
            .flatten()
    }

    fn assert_idle(&mut self) {
        assert!(self.rx.try_recv().is_err(), "the provider got a message");
    }

    /// Takes the next dispatch, answers it, and returns the opened request and the raw
    /// dispatch frame.
    async fn serve(&mut self, parts: &[&str], behaviour: Behaviour) -> (Value, String) {
        let dispatch = self.next().await.expect("a dispatch");
        let frame = String::from_utf8(encode_frame(&dispatch).unwrap()).unwrap();
        let (request, frames) = self.engine.answer(&dispatch, parts, behaviour);
        for f in &frames {
            if !self
                .state
                .hub()
                .feed_test_frame(self.address(), self.engine.session_id, f)
            {
                break;
            }
        }
        (request, frame)
    }
}

/// A P0 provider: a plain session with no attestation.
fn attach_p0(state: &CoordinatorState, key: &SigningKey) -> (Bytes32, mpsc::Receiver<WireMessage>) {
    state
        .hub()
        .attach_test_session(key.address(), PrivacyClass::P0, profile(), models())
}

fn auth(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

async fn read(r: Response) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn read_json(r: Response) -> (StatusCode, Value) {
    let status = r.status();
    (status, serde_json::from_str(&read(r).await).unwrap())
}

fn sse_data(body: &str) -> Vec<String> {
    body.split("\n\n")
        .filter_map(|event| {
            let lines: Vec<&str> = event
                .lines()
                .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                .collect();
            (!lines.is_empty()).then(|| lines.join("\n"))
        })
        .collect()
}

async fn providers(state: &CoordinatorState, model: Option<&str>) -> (StatusCode, Value) {
    let r = match sealed_providers(
        State(state.clone()),
        Query(ProvidersQuery {
            model: model.map(str::to_owned),
        }),
    )
    .await
    {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    };
    read_json(r).await
}

async fn post_sealed(state: &CoordinatorState, token: &str, body: &Value) -> Response {
    match sealed_chat_completions(
        State(state.clone()),
        auth(token),
        Bytes::from(body.to_string()),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn get_receipt(state: &CoordinatorState, job_hash: &str) -> (StatusCode, Value) {
    let r = match receipt(State(state.clone()), Path(job_hash.to_owned())).await {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    };
    read_json(r).await
}

fn balance(state: &CoordinatorState) -> i64 {
    state
        .ledger()
        .lookup_api_key(TOKEN)
        .unwrap()
        .unwrap()
        .credit_balance_micro_usd
}

fn reserved(state: &CoordinatorState) -> i64 {
    state
        .ledger()
        .lookup_api_key(TOKEN)
        .unwrap()
        .unwrap()
        .reserved_micro_usd
}

async fn wait_unreserved(state: &CoordinatorState) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while reserved(state) != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the reservation is still held"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A consumer's view of one listed session: what it verifies and seals to.
struct Target {
    provider: Address,
    session_id: Bytes32,
    hpke_pubkey: Bytes32,
}

/// Verifies a listed entry's attestation independently, as a consumer must before sealing.
fn verify_entry(entry: &Value, policy: &AttestationPolicy) -> Target {
    let hex32 = |k: &str| -> Bytes32 { parse_hex_fixed(entry[k].as_str().unwrap()).unwrap() };
    let provider: Address = parse_hex_fixed(entry["provider"].as_str().unwrap()).unwrap();
    let bundle: AttestationBundle = serde_json::from_value(entry["attestation"].clone()).unwrap();
    let binding = P1Binding {
        xwing_pubkey_hash: None,
        provider,
        hpke_pubkey: hex32("hpke_pubkey"),
        session_id: hex32("session_id"),
        session_nonce: hex32("session_nonce"),
    };
    verify_p1_attestation(&bundle, policy, &binding, unix_now()).unwrap();
    Target {
        provider,
        session_id: binding.session_id,
        hpke_pubkey: binding.hpke_pubkey,
    }
}

/// Seals a chat request to a target and returns the request body and the HPKE context.
fn seal_for(target: &Target, job_id: &str, stream: bool) -> (Value, ResponseContext, Vec<u8>) {
    let model = ModelId::new(MODEL).unwrap();
    let plaintext = json!({
        "messages": [{"role": "user", "content": SECRET_PROMPT}],
        "max_tokens": 16,
    });
    let aad = sealed_request_aad(&target.provider, &target.session_id, job_id, &model);
    let (sealed, context) = seal_request(
        Ephemeral::from_keying_material(&rand::random()),
        &target.hpke_pubkey,
        &aad,
        plaintext.to_string().as_bytes(),
    )
    .unwrap();
    let body = json!({
        "model": MODEL,
        "provider": format_hex(&target.provider),
        "session_id": format_hex(&target.session_id),
        "job_id": job_id,
        "max_tokens": 16,
        "stream": stream,
        "sealed_request": SealedRequestWire::from_sealed(&sealed),
    });
    let chunk_aad = sealed_chunk_aad(&target.provider, &target.session_id, job_id, &model);
    (body, context, chunk_aad)
}

/// Opens relayed chunks with the consumer's context and returns the deltas.
fn open_chunks(context: ResponseContext, chunks: &[Value], aad: &[u8]) -> Vec<String> {
    let first = &chunks[0]["sealed_chunk"];
    let salt: [u8; 32] = parse_hex_fixed(first["salt"].as_str().unwrap()).unwrap();
    let mut stream = context.response_key(salt);
    chunks
        .iter()
        .map(|c| {
            let wire: SealedChunkWire = serde_json::from_value(c["sealed_chunk"].clone()).unwrap();
            let seq = c["seq"].as_u64().unwrap();
            let last = c["last"].as_bool().unwrap();
            let SealedChunk { ciphertext, .. } = wire.to_sealed(seq, last).unwrap();
            let plain = stream
                .open_chunk_bound(
                    &SealedChunk {
                        seq,
                        last,
                        ciphertext,
                    },
                    aad,
                )
                .unwrap();
            let v: Value = serde_json::from_slice(&plain).unwrap();
            v["delta"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn verify_p1_receipt(state: &CoordinatorState, body: &Value) -> Receipt {
    let receipt: Receipt = serde_json::from_value(body["receipt"].clone()).unwrap();
    let hex = |k: &str| flotilla_protocol::types::parse_hex_vec(body[k].as_str().unwrap()).unwrap();
    verify_dual_signed_receipt(
        &state.domain(),
        &receipt,
        &hex("provider_signature"),
        &hex("coordinator_signature"),
    )
    .unwrap();
    assert_eq!(receipt.privacy_class, PrivacyClass::P1);
    receipt
}

// ---------------------------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_attested_p1_provider_registers_at_p1() {
    let mut att = template();
    let s = state(&att.policy, |_| {});
    let (p, class) = P1Provider::register(&s, key(1), &mut att, |_| {}).unwrap();
    assert_eq!(class, PrivacyClass::P1);
    assert_eq!(
        s.hub().effective_class(&p.address()),
        Some(PrivacyClass::P1)
    );
}

#[tokio::test]
async fn a_debug_guest_is_refused_at_registration() {
    let mut att = template();
    let s = state(&att.policy, |_| {});
    let r = P1Provider::register(&s, key(1), &mut att, |att| {
        att.bundle.sev_snp_report = test_pki::unsigned_sev_report(
            &[0; 64],
            &test_pki::TEST_SEV_MEASUREMENT,
            test_pki::TEST_SEV_TCB,
            test_pki::TEST_SEV_GUEST_POLICY | SEV_POLICY_DEBUG,
        );
        att.reseal();
    });
    assert_eq!(r.err(), Some(RegisterRefusal::BadAttestation));
    assert_eq!(s.hub().session_count(), 0);
}

#[tokio::test]
async fn an_attestation_for_another_nonce_is_refused_at_registration() {
    let mut att = template();
    let s = state(&att.policy, |_| {});
    let r = P1Provider::register(&s, key(1), &mut att, |att| {
        let b = att.binding;
        bind(att, b.provider, b.hpke_pubkey, b.session_id, rand::random());
    });
    assert_eq!(r.err(), Some(RegisterRefusal::BadAttestation));
    assert_eq!(s.hub().session_count(), 0);
}

#[tokio::test]
async fn a_p1_claim_without_a_policy_is_capped_at_p0() {
    let mut att = template();
    let s = state(&att.policy, |c| {
        c.attestation_policy = None;
        c.max_accepted_class = PrivacyClass::P0;
    });
    let (_, class) = P1Provider::register(&s, key(1), &mut att, |_| {}).unwrap();
    assert_eq!(class, PrivacyClass::P0);
    let (status, body) = providers(&s, Some(MODEL)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "no_eligible_capacity");
}

// ---------------------------------------------------------------------------------------------
// GET /v1/sealed/providers
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn lists_only_attested_p1_providers() {
    let mut att = template();
    let s = state(&att.policy, |_| {});
    let (p, _) = P1Provider::register(&s, key(1), &mut att, |_| {}).unwrap();
    let p0 = key(2);
    let _p0_session = attach_p0(&s, &p0);

    let (status, body) = providers(&s, Some(MODEL)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["object"], "list");
    assert_eq!(body["privacy_class"], "p1");
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 1, "{body}");
    let entry = &data[0];
    assert_eq!(entry["provider"], format_hex(&p.address()));
    assert_ne!(entry["provider"], format_hex(&p0.address()));
    assert_eq!(entry["session_id"], format_hex(&p.engine.session_id));
    assert_eq!(
        entry["hpke_pubkey"],
        format_hex(&p.engine.secret.public_key())
    );
    assert_eq!(entry["models"][0]["model_id"], MODEL);
    assert_eq!(entry["est_prefill_tps"], 1500.0);
    assert_eq!(entry["est_decode_tps"], 120.0);
    for field in ["session_nonce", "attestation"] {
        assert!(!entry[field].is_null(), "{field}");
    }
    // The consumer verifies the AMD and NVIDIA chains and the binding on its own.
    let target = verify_entry(entry, &att.policy);
    assert_eq!(target.provider, p.address());
}

#[tokio::test]
async fn answers_503_when_only_p0_providers_serve_the_model() {
    let att = template();
    let s = state(&att.policy, |_| {});
    let _p0 = attach_p0(&s, &key(2));
    let (status, body) = providers(&s, Some(MODEL)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "no_eligible_capacity");
    assert_eq!(body["error"]["eligible_classes"], json!(["p0"]));
    assert!(body.get("data").is_none());
}

#[tokio::test]
async fn the_providers_route_checks_its_model() {
    let att = template();
    let s = state(&att.policy, |_| {});
    assert_eq!(providers(&s, None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        providers(&s, Some("bad model")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        providers(&s, Some("m-unpriced")).await.0,
        StatusCode::NOT_FOUND
    );
}

// ---------------------------------------------------------------------------------------------
// POST /v1/sealed/chat/completions
// ---------------------------------------------------------------------------------------------

/// Registers one P1 provider and returns it with its verified target.
async fn p1_setup(
    tune: impl FnOnce(&mut CoordinatorConfig),
) -> (CoordinatorState, P1Provider, Target, TestAttestation) {
    let mut att = template();
    let s = state(&att.policy, tune);
    let (p, _) = P1Provider::register(&s, key(1), &mut att, |_| {}).unwrap();
    let (_, body) = providers(&s, Some(MODEL)).await;
    let target = verify_entry(&body["data"][0], &att.policy);
    (s, p, target, att)
}

#[tokio::test]
async fn streams_a_sealed_completion_and_records_a_p1_receipt() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let (body, context, chunk_aad) = seal_for(&target, "job-stream-1", true);
    let serve = tokio::spawn(async move {
        let out = p.serve(&["Hel", "lo", "!"], Behaviour::Honest).await;
        (p, out)
    });

    let r = post_sealed(&s, TOKEN, &body).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    assert_eq!(r.headers()[PRIVACY_CLASS_HEADER], "p1");
    let job_hash = r.headers()[JOB_HASH_HEADER].to_str().unwrap().to_owned();
    let text = read(r).await;
    let (_p, (opened, dispatch_frame)) = serve.await.unwrap();

    // The provider opened the consumer's exact request; nothing in clear left the consumer.
    assert_eq!(opened["messages"][0]["content"], SECRET_PROMPT);
    assert!(!dispatch_frame.contains(SECRET_PROMPT));
    assert!(!text.contains(SECRET_PROMPT));

    let events = sse_data(&text);
    assert_eq!(events.last().unwrap(), "[DONE]");
    let parsed: Vec<Value> = events[..events.len() - 1]
        .iter()
        .map(|e| serde_json::from_str(e).unwrap())
        .collect();
    let (chunks, rest) = parsed.split_at(parsed.len() - 1);
    assert_eq!(chunks.len(), 3);
    for (i, c) in chunks.iter().enumerate() {
        assert_eq!(c["object"], "flotilla.sealed.chunk");
        assert_eq!(c["job_id"], "job-stream-1");
        assert_eq!(c["seq"], i as u64);
        assert_eq!(c["last"], i == 2);
        assert_eq!(c["sealed_chunk"]["salt"].is_string(), i == 0);
    }
    assert_eq!(open_chunks(context, chunks, &chunk_aad).concat(), "Hello!");
    let done = &rest[0];
    assert_eq!(done["object"], "flotilla.sealed.done");
    assert_eq!(done["job_hash"], job_hash);
    assert_eq!(done["usage"]["prompt_tokens"], 12);
    assert_eq!(done["usage"]["completion_tokens"], 3);
    assert_eq!(done["flotilla"]["privacy_class"], "p1");
    assert_eq!(done["flotilla"]["receipt_recorded"], true);

    // The job hash is sha256(encapped_key || ciphertext).
    let wire: SealedRequestWire = serde_json::from_value(body["sealed_request"].clone()).unwrap();
    let sealed = wire.to_sealed().unwrap();
    let mut cat = sealed.enc.to_vec();
    cat.extend_from_slice(&sealed.ciphertext);
    assert_eq!(job_hash, format_hex(&sha256(&cat)));

    let (status, rbody) = get_receipt(&s, &job_hash).await;
    assert_eq!(status, StatusCode::OK);
    let receipt = verify_p1_receipt(&s, &rbody);
    assert_eq!(format_hex(&receipt.job_hash), job_hash);
    assert_eq!(receipt.provider, target.provider);
    assert_eq!(receipt.consumer_id, "alice");
    // 12 input tokens at 1 and 3 output tokens at 2 micro-USD per token.
    assert_eq!(rbody["split"]["amount_micro_usd"], 18);
    assert_eq!(balance(&s), CREDIT - 18);
    assert_eq!(reserved(&s), 0);
}

#[tokio::test]
async fn answers_a_non_streaming_sealed_request_with_one_body() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let (body, context, chunk_aad) = seal_for(&target, "job-json-1", false);
    let serve = tokio::spawn(async move {
        p.serve(&["Hello", ", world"], Behaviour::Honest).await;
    });
    let r = post_sealed(&s, TOKEN, &body).await;
    assert_eq!(r.headers()[PRIVACY_CLASS_HEADER], "p1");
    let job_hash = r.headers()[JOB_HASH_HEADER].to_str().unwrap().to_owned();
    let (status, v) = read_json(r).await;
    serve.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["object"], "flotilla.sealed.completion");
    assert_eq!(v["job_hash"], job_hash);
    assert_eq!(v["job_id"], "job-json-1");
    assert_eq!(v["provider"], format_hex(&target.provider));
    assert_eq!(v["session_id"], format_hex(&target.session_id));
    assert_eq!(v["usage"]["completion_tokens"], 2);
    assert_eq!(v["flotilla"]["receipt_recorded"], true);
    let chunks = v["chunks"].as_array().unwrap();
    assert_eq!(
        open_chunks(context, chunks, &chunk_aad).concat(),
        "Hello, world"
    );
    let (_, rbody) = get_receipt(&s, &job_hash).await;
    verify_p1_receipt(&s, &rbody);
}

#[tokio::test]
async fn a_sealed_request_to_a_p0_session_is_never_downgraded() {
    let att = template();
    let s = state(&att.policy, |_| {});
    let p0 = key(2);
    let (p0_session, mut p0_rx) = attach_p0(&s, &p0);
    // A consumer that names the P0 session as if it were attested.
    let target = Target {
        provider: p0.address(),
        session_id: p0_session,
        hpke_pubkey: JobSecret::from_keying_material(&[1; 32]).public_key(),
    };
    let (body, _, _) = seal_for(&target, "job-p0-1", true);
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    assert!(p0_rx.try_recv().is_err(), "the P0 session got the job");
    assert_eq!(balance(&s), CREDIT);
    assert_eq!(reserved(&s), 0);
}

#[tokio::test]
async fn a_sealed_request_to_an_unknown_session_is_refused() {
    let (s, mut p, mut target, _att) = p1_setup(|_| {}).await;
    target.session_id = rand::random();
    let (body, _, _) = seal_for(&target, "job-gone-1", true);
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    p.assert_idle();
}

#[tokio::test]
async fn a_sealed_request_for_another_model_is_refused() {
    let (s, mut p, target, _att) = p1_setup(|c| {
        c.prices.push(ModelPrice {
            model_id: ModelId::new("m-2").unwrap(),
            input_micro_usd_per_million: 1,
            output_micro_usd_per_million: 1,
        });
    })
    .await;
    let (mut body, _, _) = seal_for(&target, "job-m2-1", true);
    body["model"] = json!("m-2");
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    p.assert_idle();
}

#[tokio::test]
async fn a_plaintext_chunk_on_a_p1_job_fails_it_and_cools_the_provider() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let provider = p.address();
    let (body, _, _) = seal_for(&target, "job-leak-1", true);
    let serve = tokio::spawn(async move {
        p.serve(&["leaked", "rest"], Behaviour::PlaintextChunk)
            .await;
        p
    });
    let r = post_sealed(&s, TOKEN, &body).await;
    let (status, v) = read_json(r).await;
    let _p = serve.await.unwrap();
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(v["error"]["code"], "provider_protocol_error");
    assert!(!v.to_string().contains("leaked"));
    assert!(s.hub().is_cooling_down(&provider));
    wait_unreserved(&s).await;
    assert_eq!(balance(&s), CREDIT);
    // A cooling provider is not listed.
    assert_eq!(
        providers(&s, Some(MODEL)).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn a_receipt_that_names_p0_is_refused() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let provider = p.address();
    let (body, _, _) = seal_for(&target, "job-p0r-1", false);
    let serve = tokio::spawn(async move {
        p.serve(&["x"], Behaviour::P0Receipt).await;
    });
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    serve.await.unwrap();
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(v["error"]["code"], "settlement_failed");
    assert!(s.hub().is_cooling_down(&provider));
    wait_unreserved(&s).await;
    assert_eq!(balance(&s), CREDIT);
}

#[tokio::test]
async fn a_failed_sealed_job_is_not_retried_elsewhere() {
    let mut att = template();
    let s = state(&att.policy, |_| {});
    let (mut p, _) = P1Provider::register(&s, key(1), &mut att, |_| {}).unwrap();
    let (mut q, _) = P1Provider::register(&s, key(3), &mut att, |_| {}).unwrap();
    let (_, list) = providers(&s, Some(MODEL)).await;
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    let target = Target {
        provider: p.address(),
        session_id: p.engine.session_id,
        hpke_pubkey: p.engine.secret.public_key(),
    };
    let (body, _, _) = seal_for(&target, "job-fail-1", false);
    let serve = tokio::spawn(async move {
        let Some(WireMessage::JobDispatch { job_id, .. }) = p.next().await else {
            panic!("no dispatch");
        };
        p.state.hub().feed_test_frame(
            p.address(),
            p.engine.session_id,
            &WireMessage::JobFailed {
                job_id,
                reason: JobFailedReason::AtCapacity,
            },
        );
    });
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    serve.await.unwrap();
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(v["error"]["code"], "provider_failed");
    q.assert_idle();
    wait_unreserved(&s).await;
}

#[tokio::test]
async fn a_replayed_sealed_request_is_refused() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let (body, _, _) = seal_for(&target, "job-replay-1", false);
    let serve = tokio::spawn(async move {
        p.serve(&["once"], Behaviour::Honest).await;
        p
    });
    assert_eq!(post_sealed(&s, TOKEN, &body).await.status(), StatusCode::OK);
    let mut p = serve.await.unwrap();
    let (status, v) = read_json(post_sealed(&s, TOKEN, &body).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(v["error"]["code"] == "duplicate_job" || v["error"]["code"] == "duplicate_job_id");
    p.assert_idle();
    assert_eq!(reserved(&s), 0);
}

#[tokio::test]
async fn a_job_id_in_use_is_refused() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let (first, _, _) = seal_for(&target, "job-dup-1", false);
    let (second, _, _) = seal_for(&target, "job-dup-1", false);
    let s2 = s.clone();
    let pending = tokio::spawn(async move { post_sealed(&s2, TOKEN, &first).await.status() });
    let dispatch = p.next().await.expect("a dispatch");
    let (status, v) = read_json(post_sealed(&s, TOKEN, &second).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(v["error"]["code"], "duplicate_job_id");
    // Finish the first job.
    let (_, frames) = p.engine.answer(&dispatch, &["ok"], Behaviour::Honest);
    for f in &frames {
        p.state
            .hub()
            .feed_test_frame(p.address(), p.engine.session_id, f);
    }
    assert_eq!(pending.await.unwrap(), StatusCode::OK);
    wait_unreserved(&s).await;
}

#[tokio::test]
async fn sealed_requests_need_a_key_and_credit() {
    let (s, mut p, target, _att) = p1_setup(|_| {}).await;
    let (body, _, _) = seal_for(&target, "job-auth-1", true);
    let r = post_sealed(&s, "sk-nobody", &body).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = post_sealed(&s, BROKE_TOKEN, &body).await;
    assert_eq!(r.status(), StatusCode::PAYMENT_REQUIRED);
    let mut unpriced = body.clone();
    unpriced["model"] = json!("m-unpriced");
    assert_eq!(
        post_sealed(&s, TOKEN, &unpriced).await.status(),
        StatusCode::NOT_FOUND
    );
    p.assert_idle();
}

#[tokio::test]
async fn the_plaintext_route_never_runs_p1_even_with_attested_capacity() {
    let (s, mut p, _target, _att) = p1_setup(|_| {}).await;
    let body = json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": SECRET_PROMPT}],
        "flotilla_privacy_class": "p1",
    });
    let r = match chat_completions(State(s.clone()), auth(TOKEN), Bytes::from(body.to_string()))
        .await
    {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    let (status, v) = read_json(r).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    p.assert_idle();
}
