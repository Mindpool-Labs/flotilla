//! Loopback tests of the P1 relay: a whole coordinator on an ephemeral port, a P1 provider on a
//! real WebSocket, and a consumer on real HTTP.
//!
//! Every attestation here is real: P-384 certificate chains, a signed 1,184-byte SEV-SNP report
//! and signed SPDM GPU evidence, from `attestation::test_pki`. Every request and chunk is
//! really sealed with HPKE and ChaCha20-Poly1305. The coordinator sees only ciphertext.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flotilla_coordinator::api::{JOB_HASH_HEADER, PRIVACY_CLASS_HEADER};
use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::attestation::test_pki::{self, TestAttestation};
use flotilla_protocol::attestation::SEV_POLICY_DEBUG;
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::seal::{
    open_request, seal_request, Ephemeral, JobSecret, ResponseContext, SealedChunk,
};
use flotilla_protocol::{
    decode_frame, encode_frame, format_hex, parse_hex_fixed, sealed_chunk_aad, sealed_request_aad,
    sha256, verify_dual_signed_receipt, verify_p1_attestation, Address, AttestationBundle,
    AttestationPolicy, Bytes32, CapabilityProfile, Eip712Domain, ModelId, ModelSpec, P1Binding,
    PrivacyClass, Receipt, SealedChunkWire, SealedRequestWire, SessionAuth, SigningKey,
    WireMessage,
};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const MODEL: &str = "m-1";
const TOKEN: &str = "sk-alice";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);
/// A prompt that must never appear in anything the coordinator answers.
const SECRET_PROMPT: &str = "the launch codes are 0000";

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x50;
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
        now(),
    )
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

fn debug_guest(att: &mut TestAttestation) {
    att.bundle.sev_snp_report = test_pki::unsigned_sev_report(
        &[0; 64],
        &test_pki::TEST_SEV_MEASUREMENT,
        test_pki::TEST_SEV_TCB,
        test_pki::TEST_SEV_GUEST_POLICY | SEV_POLICY_DEBUG,
    );
    att.reseal();
}

struct Harness {
    addr: SocketAddr,
    state: CoordinatorState,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn start(policy: &AttestationPolicy) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let ledger = LedgerStore::open(&dir.path().join("ledger.sqlite")).unwrap();
    ledger
        .seed_api_key(TOKEN, "alice", PrivacyClass::P1, CREDIT)
        .unwrap();
    let config = CoordinatorConfig {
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
    };
    let state = CoordinatorState::new(config, SigningKey::from_bytes(&[0x42; 32]).unwrap(), ledger)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(run_server(listener, state.clone(), std::future::pending()));
    Harness {
        addr,
        state,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        _dir: dir,
    }
}

impl Harness {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let r = self.http.get(self.url(path)).send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn post_sealed(&self, body: &Value) -> reqwest::Response {
        self.http
            .post(self.url("/v1/sealed/chat/completions"))
            .bearer_auth(TOKEN)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn list(&self) -> (u16, Value) {
        self.get(&format!("/v1/sealed/providers?model={MODEL}"))
            .await
    }
}

async fn send(ws: &mut Ws, msg: &WireMessage) {
    let bytes = encode_frame(msg).unwrap();
    ws.send(Message::text(String::from_utf8(bytes).unwrap()))
        .await
        .unwrap();
}

/// The next coordinator message, or `None` when the connection closes.
async fn recv(ws: &mut Ws) -> Option<WireMessage> {
    loop {
        let next = tokio::time::timeout(WAIT, ws.next()).await.ok()??;
        match next {
            Ok(Message::Text(t)) => return Some(decode_frame(t.as_bytes()).unwrap()),
            Ok(Message::Binary(b)) => return Some(decode_frame(&b).unwrap()),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => continue,
        }
    }
}

struct Hello {
    session_id: Bytes32,
    nonce: Bytes32,
    coordinator: Address,
    domain: Eip712Domain,
}

async fn open(addr: SocketAddr) -> (Ws, Hello) {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws/provider"))
        .await
        .unwrap();
    let Some(WireMessage::ServerHello {
        session_id,
        nonce,
        coordinator,
        chain_id,
        verifying_contract,
        ..
    }) = recv(&mut ws).await
    else {
        panic!("no server hello");
    };
    (
        ws,
        Hello {
            session_id,
            nonce,
            coordinator,
            domain: Eip712Domain {
                chain_id,
                verifying_contract,
            },
        },
    )
}

fn register_msg(
    hello: &Hello,
    key: &SigningKey,
    class: PrivacyClass,
    p1: Option<(Bytes32, AttestationBundle)>,
) -> WireMessage {
    let auth = SessionAuth {
        session_id: hello.session_id,
        nonce: hello.nonce,
        provider: key.address(),
        coordinator: hello.coordinator,
        class_claim: class,
    };
    let signature = key
        .sign_session_auth(&hello.domain, &auth)
        .unwrap()
        .to_bytes()
        .to_vec();
    WireMessage::Register {
        xwing_pubkey: None,
        session_id: hello.session_id,
        nonce: hello.nonce,
        provider: key.address(),
        class_claim: class,
        profile: CapabilityProfile {
            max_concurrency: 4,
            vram_mb: 81_920,
            est_prefill_tps: 1500.0,
            est_decode_tps: 120.0,
        },
        models: vec![ModelSpec {
            model_id: ModelId::new(MODEL).unwrap(),
            context_window: 8192,
        }],
        signature,
        hpke_pubkey: p1.as_ref().map(|(k, _)| *k),
        attestation: p1.map(|(_, b)| Box::new(b)),
    }
}

/// A P1 provider on a real WebSocket: its connection, account, job key and session.
struct P1Provider {
    ws: Ws,
    key: SigningKey,
    secret: JobSecret,
    hello: Hello,
}

/// Connects and registers at P1 with a fresh job key. `tamper` may change the attestation
/// after it is bound to the session. Returns the provider and the coordinator's answer to the
/// `register`: an ack, or `None` when it closed the connection.
async fn connect_p1(
    addr: SocketAddr,
    key: SigningKey,
    att: &mut TestAttestation,
    tamper: impl FnOnce(&mut TestAttestation),
) -> (P1Provider, Option<WireMessage>) {
    let (mut ws, hello) = open(addr).await;
    let secret = JobSecret::from_keying_material(&rand::random());
    let hpke = secret.public_key();
    bind(att, key.address(), hpke, hello.session_id, hello.nonce);
    tamper(att);
    let msg = register_msg(
        &hello,
        &key,
        PrivacyClass::P1,
        Some((hpke, att.bundle.clone())),
    );
    send(&mut ws, &msg).await;
    let ack = recv(&mut ws).await;
    (
        P1Provider {
            ws,
            key,
            secret,
            hello,
        },
        ack,
    )
}

impl P1Provider {
    /// Takes the next dispatch, opens it as a provider would, streams `parts` sealed and signs
    /// a P1 receipt. Returns the opened request.
    async fn serve(&mut self, parts: &[&str]) -> Value {
        let dispatch = recv(&mut self.ws).await.expect("a dispatch");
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
        assert_eq!(privacy_class, PrivacyClass::P1);
        assert!(prompt_json.is_empty());
        let sealed = sealed.to_sealed().unwrap();
        let provider = self.key.address();
        let sid = self.hello.session_id;
        let aad = sealed_request_aad(&provider, &sid, &job_id, &model);
        let (plaintext, context) = open_request(&self.secret, &sealed, &aad).unwrap();
        let request: Value = serde_json::from_slice(&plaintext).unwrap();

        let salt: [u8; 32] = rand::random();
        let mut stream = context.response_key(salt);
        let binding = sealed_chunk_aad(&provider, &sid, &job_id, &model);
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let seq = i as u64;
            let text = json!({ "delta": part, "finish_reason": last.then_some("stop") });
            let chunk = stream
                .seal_chunk_bound(text.to_string().as_bytes(), last, &binding)
                .unwrap();
            let msg = WireMessage::JobChunk {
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
            };
            send(&mut self.ws, &msg).await;
        }
        let t = now();
        let receipt = Receipt {
            epoch,
            job_hash,
            model_id: model,
            privacy_class: PrivacyClass::P1,
            input_tokens: 12,
            output_tokens: parts.len() as u64,
            provider,
            consumer_id,
            coordinator: self.hello.coordinator,
            started_at: t,
            completed_at: t,
        };
        let provider_signature = self
            .key
            .sign_receipt(&self.hello.domain, &receipt)
            .unwrap()
            .to_bytes()
            .to_vec();
        send(
            &mut self.ws,
            &WireMessage::JobDone {
                job_id,
                receipt,
                provider_signature,
            },
        )
        .await;
        request
    }
}

/// A consumer's view of one listed session.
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
    verify_p1_attestation(&bundle, policy, &binding, now()).unwrap();
    Target {
        provider,
        session_id: binding.session_id,
        hpke_pubkey: binding.hpke_pubkey,
    }
}

/// Seals a chat request to a target. Returns the body, the HPKE context and the chunk binding.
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
    let salt: [u8; 32] =
        parse_hex_fixed(chunks[0]["sealed_chunk"]["salt"].as_str().unwrap()).unwrap();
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

fn job_hash_of(body: &Value) -> String {
    let wire: SealedRequestWire = serde_json::from_value(body["sealed_request"].clone()).unwrap();
    let sealed = wire.to_sealed().unwrap();
    let mut cat = sealed.enc.to_vec();
    cat.extend_from_slice(&sealed.ciphertext);
    format_hex(&sha256(&cat))
}

#[tokio::test]
async fn a_p1_provider_serves_a_sealed_stream_over_real_connections() {
    let mut att = template();
    let h = start(&att.policy).await;
    let (mut p, ack) = connect_p1(h.addr, key(1), &mut att, |_| {}).await;
    match ack {
        Some(WireMessage::RegisterAck { accepted_class, .. }) => {
            assert_eq!(accepted_class, PrivacyClass::P1)
        }
        other => panic!("expected an ack, got {other:?}"),
    }

    let (status, list) = h.list().await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    let target = verify_entry(&list["data"][0], &att.policy);
    assert_eq!(target.session_id, p.hello.session_id);

    let (body, context, chunk_aad) = seal_for(&target, "loop-stream-1", true);
    let provider = tokio::spawn(async move {
        let opened = p.serve(&["sealed ", "over ", "tcp"]).await;
        (opened, p)
    });
    let r = h.post_sealed(&body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()[PRIVACY_CLASS_HEADER], "p1");
    let job_hash = r.headers()[JOB_HASH_HEADER].to_str().unwrap().to_owned();
    assert_eq!(job_hash, job_hash_of(&body));
    let text = r.text().await.unwrap();
    let (opened, _p) = provider.await.unwrap();
    assert_eq!(opened["messages"][0]["content"], SECRET_PROMPT);
    assert!(!text.contains(SECRET_PROMPT));

    let events = sse_data(&text);
    assert_eq!(events.last().unwrap(), "[DONE]");
    let parsed: Vec<Value> = events[..events.len() - 1]
        .iter()
        .map(|e| serde_json::from_str(e).unwrap())
        .collect();
    let (chunks, done) = parsed.split_at(parsed.len() - 1);
    assert_eq!(chunks.len(), 3);
    assert_eq!(
        open_chunks(context, chunks, &chunk_aad).concat(),
        "sealed over tcp"
    );
    assert_eq!(done[0]["object"], "flotilla.sealed.done");
    assert_eq!(done[0]["job_hash"], job_hash);
    assert_eq!(done[0]["usage"]["completion_tokens"], 3);

    let (status, rbody) = h.get(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(status, 200);
    let receipt = verify_p1_receipt(&h.state, &rbody);
    assert_eq!(receipt.provider, target.provider);
    assert_eq!(rbody["split"]["amount_micro_usd"], 18);
}

#[tokio::test]
async fn a_p1_provider_answers_a_non_streaming_request_over_real_connections() {
    let mut att = template();
    let h = start(&att.policy).await;
    let (mut p, _) = connect_p1(h.addr, key(1), &mut att, |_| {}).await;
    let (_, list) = h.list().await;
    let target = verify_entry(&list["data"][0], &att.policy);
    let (body, context, chunk_aad) = seal_for(&target, "loop-json-1", false);
    let provider = tokio::spawn(async move {
        p.serve(&["one body"]).await;
        p
    });
    let r = h.post_sealed(&body).await;
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    let _p = provider.await.unwrap();
    assert_eq!(v["object"], "flotilla.sealed.completion");
    let chunks = v["chunks"].as_array().unwrap();
    assert_eq!(
        open_chunks(context, chunks, &chunk_aad).concat(),
        "one body"
    );
    let job_hash = v["job_hash"].as_str().unwrap();
    let (_, rbody) = h.get(&format!("/v1/receipts/{job_hash}")).await;
    verify_p1_receipt(&h.state, &rbody);
}

#[tokio::test]
async fn a_debug_guest_is_closed_at_registration_and_never_listed() {
    let mut att = template();
    let h = start(&att.policy).await;
    let (_p, ack) = connect_p1(h.addr, key(1), &mut att, debug_guest).await;
    assert_eq!(ack, None, "the coordinator acknowledged a debug guest");
    assert_eq!(h.state.hub().session_count(), 0);
    let (status, v) = h.list().await;
    assert_eq!(status, 503);
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
}

#[tokio::test]
async fn a_wrong_nonce_attestation_is_closed_at_registration() {
    let mut att = template();
    let h = start(&att.policy).await;
    let (_p, ack) = connect_p1(h.addr, key(1), &mut att, |att| {
        let b = att.binding;
        bind(att, b.provider, b.hpke_pubkey, b.session_id, rand::random());
    })
    .await;
    assert_eq!(ack, None);
    assert_eq!(h.state.hub().session_count(), 0);
}

#[tokio::test]
async fn an_unattested_p0_provider_is_never_listed_or_used_for_a_sealed_job() {
    let att = template();
    let h = start(&att.policy).await;
    let (mut ws, hello) = open(h.addr).await;
    let p0 = key(2);
    send(&mut ws, &register_msg(&hello, &p0, PrivacyClass::P0, None)).await;
    assert!(matches!(
        recv(&mut ws).await,
        Some(WireMessage::RegisterAck {
            accepted_class: PrivacyClass::P0,
            ..
        })
    ));
    let (status, _) = h.list().await;
    assert_eq!(status, 503);

    // A consumer that names the P0 session as if it were attested.
    let target = Target {
        provider: p0.address(),
        session_id: hello.session_id,
        hpke_pubkey: JobSecret::from_keying_material(&[1; 32]).public_key(),
    };
    let (body, _, _) = seal_for(&target, "loop-p0-1", true);
    let r = h.post_sealed(&body).await;
    assert_eq!(r.status(), 503);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), ws.next())
            .await
            .is_err(),
        "the P0 provider got a frame"
    );
}
