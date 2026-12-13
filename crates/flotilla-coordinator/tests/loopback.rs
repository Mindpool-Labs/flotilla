//! Loopback tests: a whole coordinator on an ephemeral port, driven over real HTTP and real
//! WebSocket connections by scripted test providers.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::{
    decode_frame, encode_frame, format_hex, parse_hex_fixed, verify_dual_signed_receipt,
    verify_session_ack, Address, Bytes32, CapabilityProfile, Eip712Domain, JobFailedReason,
    ModelId, ModelSpec, PrivacyClass, Receipt, SessionAck, SessionAuth, SigningKey, WireMessage,
    MAX_WIRE_FRAME_BYTES,
};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const MODEL: &str = "m-1";
const TOKEN: &str = "sk-alice";
const BROKE_TOKEN: &str = "sk-broke";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x10;
    b[31] = n;
    SigningKey::from_bytes(&b).unwrap()
}

fn coordinator_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32]).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Harness {
    addr: SocketAddr,
    state: CoordinatorState,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn start(tune: impl FnOnce(&mut CoordinatorConfig)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let ledger = LedgerStore::open(&dir.path().join("ledger.sqlite")).unwrap();
    ledger
        .seed_api_key(TOKEN, "alice", PrivacyClass::P0, CREDIT)
        .unwrap();
    ledger
        .seed_api_key(BROKE_TOKEN, "bob", PrivacyClass::P0, 0)
        .unwrap();
    let mut config = CoordinatorConfig {
        fee_bps: 1000,
        holdback_bps: 2000,
        prices: vec![ModelPrice {
            model_id: ModelId::new(MODEL).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 2_000_000,
        }],
        ..CoordinatorConfig::default()
    };
    tune(&mut config);
    let state = CoordinatorState::new(config, coordinator_key(), ledger).unwrap();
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

    async fn chat(&self, token: &str, body: Value) -> reqwest::Response {
        self.http
            .post(self.url("/v1/chat/completions"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn get_json(&self, path: &str) -> (u16, Value) {
        let r = self.http.get(self.url(path)).send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    fn balance(&self) -> i64 {
        self.state
            .ledger()
            .lookup_api_key(TOKEN)
            .unwrap()
            .unwrap()
            .credit_balance_micro_usd
    }

    async fn wait_for_receipt(&self, job_hash: &str) -> Value {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let (status, body) = self.get_json(&format!("/v1/receipts/{job_hash}")).await;
            if status == 200 {
                return body;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no receipt recorded"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_until(&self, what: &str, mut cond: impl FnMut(&CoordinatorState) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !cond(&self.state) {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn chat_body(stream: bool) -> Value {
    json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": "Say hello."}],
        "stream": stream,
        "max_tokens": 32,
    })
}

fn profile(prefill: f64, decode: f64) -> CapabilityProfile {
    CapabilityProfile {
        max_concurrency: 4,
        vram_mb: 16_384,
        est_prefill_tps: prefill,
        est_decode_tps: decode,
    }
}

fn models() -> Vec<ModelSpec> {
    vec![ModelSpec {
        model_id: ModelId::new(MODEL).unwrap(),
        context_window: 8192,
    }]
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
        match ws.next().await? {
            Ok(Message::Text(t)) => return Some(decode_frame(t.as_bytes()).unwrap()),
            Ok(Message::Binary(b)) => return Some(decode_frame(&b).unwrap()),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => continue,
        }
    }
}

#[tokio::test]
async fn pending_handshakes_are_bounded_and_release_capacity() {
    let h = start(|_| {}).await;
    let mut pending = Vec::new();
    for _ in 0..16 {
        pending.push(open(h.addr).await.0);
    }
    let (mut excess, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws/provider", h.addr))
        .await
        .unwrap();
    assert!(tokio::time::timeout(WAIT, recv(&mut excess))
        .await
        .unwrap()
        .is_none());
    let mut refused = pending.pop().unwrap();
    refused.send(Message::text("{}")).await.unwrap();
    assert!(tokio::time::timeout(WAIT, recv(&mut refused))
        .await
        .unwrap()
        .is_none());
    let _replacement = open(h.addr).await;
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
        issued_at,
    }) = recv(&mut ws).await
    else {
        panic!("no server hello");
    };
    assert!(issued_at.abs_diff(now()) < 5);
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
    profile: CapabilityProfile,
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
    let (hpke_pubkey, attestation) = if class == PrivacyClass::P1 {
        let hpke = [0x42u8; 32];
        let issued = flotilla_protocol::attestation::test_pki::TestAttestation::new(
            flotilla_protocol::attestation::P1Binding {
                xwing_pubkey_hash: None,
                provider: key.address(),
                hpke_pubkey: hpke,
                session_id: hello.session_id,
                session_nonce: hello.nonce,
            },
            now(),
        );
        (Some(hpke), Some(Box::new(issued.bundle)))
    } else {
        (None, None)
    };
    WireMessage::Register {
        xwing_pubkey: None,
        session_id: hello.session_id,
        nonce: hello.nonce,
        provider: key.address(),
        class_claim: class,
        profile,
        models: models(),
        signature,
        hpke_pubkey,
        attestation,
    }
}

/// A registered test provider connection.
struct Provider {
    ws: Ws,
    key: SigningKey,
    hello: Hello,
    accepted: PrivacyClass,
}

async fn connect(
    addr: SocketAddr,
    key: SigningKey,
    class: PrivacyClass,
    profile: CapabilityProfile,
) -> Provider {
    let (mut ws, hello) = open(addr).await;
    send(&mut ws, &register_msg(&hello, &key, class, profile)).await;
    let Some(WireMessage::RegisterAck {
        session_id,
        nonce,
        accepted_class,
        heartbeat_interval_secs,
        signature,
    }) = recv(&mut ws).await
    else {
        panic!("registration refused");
    };
    assert_eq!((session_id, nonce), (hello.session_id, hello.nonce));
    assert!(heartbeat_interval_secs > 0);
    let ack = SessionAck {
        session_id,
        nonce,
        provider: key.address(),
        coordinator: hello.coordinator,
        accepted_class,
    };
    verify_session_ack(&hello.domain, &ack, &signature).unwrap();
    assert!(accepted_class <= class);
    Provider {
        ws,
        key,
        hello,
        accepted: accepted_class,
    }
}

/// The dispatch fields a test provider needs to answer.
#[derive(Debug, Clone)]
struct Job {
    job_id: String,
    epoch: u64,
    consumer_id: String,
    job_hash: Bytes32,
    model: ModelId,
    privacy_class: PrivacyClass,
    prompt_json: String,
}

impl Provider {
    fn address(&self) -> Address {
        self.key.address()
    }

    async fn next_job(&mut self) -> Job {
        match tokio::time::timeout(WAIT, recv(&mut self.ws)).await {
            Ok(Some(WireMessage::JobDispatch {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
                prompt_json,
                ..
            })) => Job {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
                prompt_json,
            },
            other => panic!("expected a dispatch, got {other:?}"),
        }
    }

    async fn expect_cancel(&mut self, job: &Job) {
        match tokio::time::timeout(WAIT, recv(&mut self.ws)).await {
            Ok(Some(WireMessage::JobCancel { job_id })) => assert_eq!(job_id, job.job_id),
            other => panic!("expected a cancel, got {other:?}"),
        }
    }

    async fn expect_silence(&mut self, for_: Duration) {
        if let Ok(msg) = tokio::time::timeout(for_, recv(&mut self.ws)).await {
            panic!("expected no message, got {msg:?}");
        }
    }

    async fn chunk(&mut self, job: &Job, seq: u64, text: &str, last: bool) {
        let msg = WireMessage::JobChunk {
            job_id: job.job_id.clone(),
            seq,
            delta_content: text.into(),
            finish_reason: last.then(|| "stop".to_owned()),
            last,
            logprobs: None,
            sealed_chunk: None,
        };
        send(&mut self.ws, &msg).await;
    }

    fn receipt(&self, job: &Job, input: u64, output: u64) -> Receipt {
        let t = now();
        Receipt {
            epoch: job.epoch,
            job_hash: job.job_hash,
            model_id: job.model.clone(),
            privacy_class: job.privacy_class,
            input_tokens: input,
            output_tokens: output,
            provider: self.address(),
            consumer_id: job.consumer_id.clone(),
            coordinator: self.hello.coordinator,
            started_at: t,
            completed_at: t,
        }
    }

    async fn done(&mut self, job: &Job, input: u64, output: u64) -> Receipt {
        let receipt = self.receipt(job, input, output);
        let sig = self
            .key
            .sign_receipt(&self.hello.domain, &receipt)
            .unwrap()
            .to_bytes()
            .to_vec();
        let msg = WireMessage::JobDone {
            job_id: job.job_id.clone(),
            receipt: receipt.clone(),
            provider_signature: sig,
        };
        send(&mut self.ws, &msg).await;
        receipt
    }

    async fn fail(&mut self, job: &Job, reason: JobFailedReason) {
        let msg = WireMessage::JobFailed {
            job_id: job.job_id.clone(),
            reason,
        };
        send(&mut self.ws, &msg).await;
    }

    /// Streams `parts` and finishes with a receipt of one token per part.
    async fn serve_stream(&mut self, parts: &[&str]) -> Receipt {
        let job = self.next_job().await;
        for (i, p) in parts.iter().enumerate() {
            self.chunk(&job, i as u64, p, i + 1 == parts.len()).await;
        }
        self.done(&job, 5, parts.len() as u64).await
    }
}

/// The `data:` payloads of an SSE body, in order.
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

fn job_hash_header(r: &reqwest::Response) -> String {
    r.headers()
        .get("x-flotilla-job-hash")
        .expect("job hash header")
        .to_str()
        .unwrap()
        .to_owned()
}

fn verify_receipt_body(body: &Value, domain: &Eip712Domain) -> Receipt {
    let receipt: Receipt = serde_json::from_value(body["receipt"].clone()).unwrap();
    let psig =
        flotilla_protocol::types::parse_hex_vec(body["provider_signature"].as_str().unwrap())
            .unwrap();
    let csig =
        flotilla_protocol::types::parse_hex_vec(body["coordinator_signature"].as_str().unwrap())
            .unwrap();
    let published = Eip712Domain {
        chain_id: body["domain"]["chain_id"].as_u64().unwrap(),
        verifying_contract: parse_hex_fixed(body["domain"]["verifying_contract"].as_str().unwrap())
            .unwrap(),
    };
    assert_eq!(&published, domain);
    verify_dual_signed_receipt(domain, &receipt, &psig, &csig).unwrap();
    receipt
}

#[tokio::test]
async fn health_and_models_report_live_capacity() {
    let h = start(|_| {}).await;
    let (status, body) = h.get_json("/healthz").await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"status": "ok", "providers_online": 0, "models": []})
    );

    let _p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let (_, body) = h.get_json("/healthz").await;
    assert_eq!(body["providers_online"], 1);
    assert_eq!(body["models"], json!([MODEL]));

    let (status, body) = h.get_json("/v1/models").await;
    assert_eq!(status, 200);
    assert_eq!(body["object"], "list");
    assert_eq!(body["data"][0]["id"], MODEL);
    assert_eq!(body["data"][0]["flotilla_privacy_classes"], json!(["p0"]));
    assert_eq!(
        body["data"][0]["pricing"],
        json!({"input_micro_usd_per_million": 1_000_000, "output_micro_usd_per_million": 2_000_000})
    );
}

#[tokio::test]
async fn streams_a_p0_completion_and_records_a_dual_signed_receipt() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let provider = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        let prompt: Value = serde_json::from_str(&job.prompt_json).unwrap();
        assert_eq!(
            prompt,
            json!({"messages": [{"role": "user", "content": "Say hello."}], "max_tokens": 32})
        );
        assert_eq!(job.consumer_id, "alice");
        for (i, part) in ["Hel", "lo", "!"].iter().enumerate() {
            p.chunk(&job, i as u64, part, i == 2).await;
        }
        p.done(&job, 5, 3).await;
        p
    });

    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    assert_eq!(r.headers()["x-flotilla-privacy-class"], "p0");
    let job_hash = job_hash_header(&r);
    let events = sse_data(&r.text().await.unwrap());
    serve.await.unwrap();

    assert_eq!(events.last().unwrap(), "[DONE]");
    let chunks: Vec<Value> = events[..events.len() - 1]
        .iter()
        .map(|e| serde_json::from_str(e).unwrap())
        .collect();
    let text: String = chunks
        .iter()
        .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
        .collect();
    assert_eq!(text, "Hello!");
    assert_eq!(chunks[0]["choices"][0]["delta"]["role"], "assistant");
    assert!(chunks
        .iter()
        .all(|c| c["object"] == "chat.completion.chunk" && c["model"] == MODEL));
    assert_eq!(
        chunks.last().unwrap()["choices"][0]["finish_reason"],
        "stop"
    );

    // The receipt is recorded before [DONE] is sent.
    let (status, body) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(status, 200);
    let receipt = verify_receipt_body(&body, &h.state.domain());
    assert_eq!(format_hex(&receipt.job_hash), job_hash);
    assert_eq!(receipt.provider, provider);
    assert_eq!(receipt.coordinator, h.state.coordinator_address());
    assert_eq!((receipt.input_tokens, receipt.output_tokens), (5, 3));
    // 5 * 1 + 3 * 2 = 11 micro-USD; fee 10% = 1; holdback 20% of 10 = 2.
    assert_eq!(
        body["split"],
        json!({"amount_micro_usd": 11, "fee_micro_usd": 1, "available_micro_usd": 8, "holdback_micro_usd": 2})
    );
    assert_eq!(h.balance(), CREDIT - 11);
    let bal = h
        .state
        .ledger()
        .get_provider_balance(&provider)
        .unwrap()
        .unwrap();
    assert_eq!((bal.available_micro_usd, bal.holdback_micro_usd), (8, 2));
}

#[tokio::test]
async fn answers_a_non_streaming_completion_as_one_json_body() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let serve = tokio::spawn(async move { p.serve_stream(&["Hello", ", ", "world"]).await });

    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 200);
    let job_hash = job_hash_header(&r);
    let body: Value = r.json().await.unwrap();
    let sent = serve.await.unwrap();

    assert_eq!(body["object"], "chat.completion");
    assert_eq!(body["choices"][0]["message"]["role"], "assistant");
    assert_eq!(body["choices"][0]["message"]["content"], "Hello, world");
    assert_eq!(body["choices"][0]["finish_reason"], "stop");
    assert_eq!(
        body["usage"],
        json!({"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8})
    );
    assert_eq!(body["flotilla"]["receipt_recorded"], true);
    let (_, rbody) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(verify_receipt_body(&rbody, &h.state.domain()), sent);
}

#[tokio::test]
async fn includes_usage_in_the_stream_when_asked() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let serve = tokio::spawn(async move { p.serve_stream(&["a", "b"]).await });
    let mut body = chat_body(true);
    body["stream_options"] = json!({"include_usage": true});
    let r = h.chat(TOKEN, body).await;
    let events = sse_data(&r.text().await.unwrap());
    serve.await.unwrap();
    let usage: Value = serde_json::from_str(&events[events.len() - 2]).unwrap();
    assert_eq!(usage["choices"], json!([]));
    assert_eq!(usage["usage"]["completion_tokens"], 2);
}

#[tokio::test]
async fn never_downgrades_a_p1_request_to_p0_capacity() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let mut body = chat_body(true);
    body["flotilla_privacy_class"] = json!("p1");
    let r = h.chat(TOKEN, body).await;
    assert_eq!(r.status(), 503);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "no_eligible_capacity");
    assert_eq!(err["error"]["eligible_classes"], json!(["p0"]));
    p.expect_silence(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn reports_no_eligible_class_when_nothing_is_online() {
    let h = start(|_| {}).await;
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 503);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "no_eligible_capacity");
    assert_eq!(err["error"]["eligible_classes"], json!([]));
}

#[tokio::test]
async fn retries_a_retryable_failure_before_the_first_chunk() {
    let h = start(|_| {}).await;
    // The fast provider is picked first; the slow one is outside the tie band.
    let mut fast = connect(h.addr, key(1), PrivacyClass::P0, profile(5000.0, 500.0)).await;
    let mut slow = connect(h.addr, key(2), PrivacyClass::P0, profile(50.0, 5.0)).await;
    let fast_addr = fast.address();
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.fail(&job, JobFailedReason::AtCapacity).await;
        fast.expect_silence(Duration::from_millis(300)).await;
    });
    let slow_task =
        tokio::spawn(async move { slow.serve_stream(&["one ", "clean ", "stream"]).await });

    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 200);
    let job_hash = job_hash_header(&r);
    let events = sse_data(&r.text().await.unwrap());
    let text: String = events
        .iter()
        .filter(|e| *e != "[DONE]")
        .filter_map(|e| {
            serde_json::from_str::<Value>(e).unwrap()["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(text, "one clean stream");
    assert_eq!(events.last().unwrap(), "[DONE]");
    fast_task.await.unwrap();
    let sent = slow_task.await.unwrap();
    assert!(!h.state.hub().is_cooling_down(&fast_addr));
    let (_, body) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(verify_receipt_body(&body, &h.state.domain()), sent);
}

#[tokio::test]
async fn retries_when_the_session_drops_before_the_first_chunk() {
    let h = start(|_| {}).await;
    let mut fast = connect(h.addr, key(1), PrivacyClass::P0, profile(5000.0, 500.0)).await;
    let mut slow = connect(h.addr, key(2), PrivacyClass::P0, profile(50.0, 5.0)).await;
    let fast_task = tokio::spawn(async move {
        let _job = fast.next_job().await;
        fast.ws.close(None).await.unwrap();
    });
    let slow_task = tokio::spawn(async move { slow.serve_stream(&["ok"]).await });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "ok");
    fast_task.await.unwrap();
    slow_task.await.unwrap();
}

#[tokio::test]
async fn does_not_retry_a_terminal_failure() {
    let h = start(|_| {}).await;
    let mut fast = connect(h.addr, key(1), PrivacyClass::P0, profile(5000.0, 500.0)).await;
    let mut slow = connect(h.addr, key(2), PrivacyClass::P0, profile(50.0, 5.0)).await;
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.fail(&job, JobFailedReason::RunFailed).await;
    });
    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 502);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "provider_failed");
    fast_task.await.unwrap();
    slow.expect_silence(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn stops_after_three_attempts() {
    let h = start(|_| {}).await;
    let mut providers = Vec::new();
    for n in 1..=4u8 {
        providers.push(connect(h.addr, key(n), PrivacyClass::P0, profile(500.0, 50.0)).await);
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    for mut p in providers {
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Ok(Some(WireMessage::JobDispatch { job_id, .. })) =
                tokio::time::timeout(Duration::from_secs(2), recv(&mut p.ws)).await
            {
                tx.send(()).unwrap();
                let msg = WireMessage::JobFailed {
                    job_id,
                    reason: JobFailedReason::OutOfMemory,
                };
                send(&mut p.ws, &msg).await;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
    }
    drop(tx);
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 503);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "provider_unavailable");
    let mut dispatches = 0;
    while tokio::time::timeout(Duration::from_millis(2500), rx.recv())
        .await
        .ok()
        .flatten()
        .is_some()
    {
        dispatches += 1;
    }
    assert_eq!(dispatches, 3);
}

#[tokio::test]
async fn a_consumer_drop_cancels_the_job_and_records_the_partial_receipt() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "partial", false).await;
        p.expect_cancel(&job).await;
        cancelled_tx.send(()).unwrap();
        p.chunk(&job, 1, "", true).await;
        p.done(&job, 5, 1).await
    });

    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 200);
    let job_hash = job_hash_header(&r);
    let mut body = r.bytes_stream();
    let first = body.next().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("partial"));
    drop(body);

    tokio::time::timeout(WAIT, cancelled_rx)
        .await
        .expect("the provider got no cancel")
        .unwrap();
    let sent = serve.await.unwrap();
    let receipt_body = h.wait_for_receipt(&job_hash).await;
    let receipt = verify_receipt_body(&receipt_body, &h.state.domain());
    assert_eq!(receipt, sent);
    assert_eq!(receipt.output_tokens, 1);
    assert_eq!(h.balance(), CREDIT - 7);
}

#[tokio::test]
async fn an_inter_chunk_hang_cancels_and_cools_the_provider() {
    let h = start(|c| {
        c.inter_chunk_timeout = Duration::from_millis(300);
    })
    .await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "start", false).await;
        p.expect_cancel(&job).await;
        p
    });
    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 200);
    let events = sse_data(&r.text().await.unwrap());
    let _p = serve.await.unwrap();
    assert_ne!(events.last().unwrap(), "[DONE]");
    let last: Value = serde_json::from_str(events.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "provider_timeout");
    assert!(h.state.hub().is_cooling_down(&addr));

    // A cooling provider takes no job.
    let r = h.chat(TOKEN, chat_body(true)).await;
    assert_eq!(r.status(), 503);
}

#[tokio::test]
async fn a_prefill_hang_answers_504_and_cancels() {
    let h = start(|c| {
        c.prefill_timeout = Duration::from_millis(300);
    })
    .await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.expect_cancel(&job).await;
        p
    });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 504);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "provider_timeout");
    let _p = serve.await.unwrap();
    assert!(h.state.hub().is_cooling_down(&addr));
}

#[tokio::test]
async fn chunks_keep_a_slow_job_alive() {
    let h = start(|c| {
        c.inter_chunk_timeout = Duration::from_millis(400);
    })
    .await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        for i in 0..5u64 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            p.chunk(&job, i, "x", i == 4).await;
        }
        p.done(&job, 5, 5).await;
    });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "xxxxx");
    serve.await.unwrap();
}

#[tokio::test]
async fn a_second_terminal_is_refused_and_cools_the_provider() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "hi", true).await;
        p.done(&job, 5, 1).await;
        p.fail(&job, JobFailedReason::RunFailed).await;
        p
    });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 200);
    let job_hash = job_hash_header(&r);
    let _p = serve.await.unwrap();
    h.wait_until("cooldown", |s| s.hub().is_cooling_down(&addr))
        .await;
    // The first terminal stands.
    let (status, _) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn refuses_to_countersign_an_inflated_receipt() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "tiny", true).await;
        p.done(&job, 5, 30).await;
        format_hex(&job.job_hash)
    });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 502);
    let body: Value = r.json().await.unwrap();
    let job_hash = serve.await.unwrap();
    assert_eq!(body["error"]["code"], "settlement_failed");
    let (status, _) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(status, 404);
    assert_eq!(h.balance(), CREDIT);
    assert!(h.state.hub().is_cooling_down(&addr));
}

#[tokio::test]
async fn refuses_a_receipt_signed_by_another_key() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "x", true).await;
        let receipt = p.receipt(&job, 1, 1);
        let forged = key(9)
            .sign_digest(&receipt.signing_digest(&p.hello.domain))
            .unwrap()
            .to_bytes()
            .to_vec();
        let msg = WireMessage::JobDone {
            job_id: job.job_id.clone(),
            receipt,
            provider_signature: forged,
        };
        send(&mut p.ws, &msg).await;
        format_hex(&job.job_hash)
    });
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 502);
    let body: Value = r.json().await.unwrap();
    let job_hash = serve.await.unwrap();
    assert_eq!(body["error"]["code"], "settlement_failed");
    let (status, _) = h.get_json(&format!("/v1/receipts/{job_hash}")).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn refuses_a_register_with_a_bad_signature() {
    let h = start(|_| {}).await;
    let (mut ws, hello) = open(h.addr).await;
    let mut msg = register_msg(&hello, &key(1), PrivacyClass::P0, profile(500.0, 50.0));
    if let WireMessage::Register { provider, .. } = &mut msg {
        *provider = key(2).address();
    }
    send(&mut ws, &msg).await;
    assert_eq!(recv(&mut ws).await, None);
    assert_eq!(h.state.hub().session_count(), 0);
    let (_, body) = h.get_json("/healthz").await;
    assert_eq!(body["providers_online"], 0);
}

#[tokio::test]
async fn refuses_a_replayed_register() {
    let h = start(|_| {}).await;
    let (mut ws1, hello1) = open(h.addr).await;
    let captured = register_msg(&hello1, &key(1), PrivacyClass::P0, profile(500.0, 50.0));
    send(&mut ws1, &captured).await;
    assert!(matches!(
        recv(&mut ws1).await,
        Some(WireMessage::RegisterAck { .. })
    ));

    // The same frame on a fresh connection names a nonce this connection was not given.
    let (mut ws2, _hello2) = open(h.addr).await;
    send(&mut ws2, &captured).await;
    assert_eq!(recv(&mut ws2).await, None);

    // A second register on the live session is a protocol fault that ends it.
    send(&mut ws1, &captured).await;
    assert_eq!(recv(&mut ws1).await, None);
    h.wait_until("sessions closed", |s| s.hub().session_count() == 0)
        .await;
}

#[tokio::test]
async fn refuses_a_register_reusing_another_connections_nonce() {
    let h = start(|_| {}).await;
    let (_ws1, hello1) = open(h.addr).await;
    let (mut ws2, hello2) = open(h.addr).await;
    let spliced = Hello {
        session_id: hello2.session_id,
        nonce: hello1.nonce,
        coordinator: hello2.coordinator,
        domain: hello2.domain,
    };
    send(
        &mut ws2,
        &register_msg(&spliced, &key(1), PrivacyClass::P0, profile(500.0, 50.0)),
    )
    .await;
    assert_eq!(recv(&mut ws2).await, None);
    assert_eq!(h.state.hub().session_count(), 0);
}

#[tokio::test]
async fn refuses_the_coordinator_account_as_a_provider() {
    let h = start(|_| {}).await;
    let (mut ws, hello) = open(h.addr).await;
    let coordinator = coordinator_key();
    let auth = SessionAuth {
        session_id: hello.session_id,
        nonce: hello.nonce,
        provider: coordinator.address(),
        coordinator: hello.coordinator,
        class_claim: PrivacyClass::P0,
    };
    let signature = coordinator
        .sign_digest(&auth.signing_digest(&hello.domain))
        .unwrap()
        .to_bytes()
        .to_vec();
    let msg = WireMessage::Register {
        xwing_pubkey: None,
        session_id: hello.session_id,
        nonce: hello.nonce,
        provider: coordinator.address(),
        class_claim: PrivacyClass::P0,
        profile: profile(500.0, 50.0),
        models: models(),
        signature,
        hpke_pubkey: None,
        attestation: None,
    };
    send(&mut ws, &msg).await;
    assert_eq!(recv(&mut ws).await, None);
    assert_eq!(h.state.hub().session_count(), 0);
}

#[tokio::test]
async fn closes_a_connection_that_never_registers() {
    let h = start(|c| {
        c.nonce_ttl = Duration::from_millis(200);
    })
    .await;
    let (mut ws, _hello) = open(h.addr).await;
    let closed = tokio::time::timeout(Duration::from_secs(3), recv(&mut ws)).await;
    assert_eq!(closed, Ok(None));
}

#[tokio::test]
async fn closes_a_session_that_sends_an_oversized_frame() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    assert_eq!(h.state.hub().session_count(), 1);
    let big = "x".repeat(MAX_WIRE_FRAME_BYTES + 1);
    let _ = p.ws.send(Message::text(big)).await;
    let _ = tokio::time::timeout(WAIT, recv(&mut p.ws)).await;
    h.wait_until("session closed", |s| s.hub().session_count() == 0)
        .await;
}

#[tokio::test]
async fn closes_a_session_that_sends_a_malformed_frame() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    p.ws.send(Message::text("{\"type\":\"nonsense\"}"))
        .await
        .unwrap();
    assert_eq!(recv(&mut p.ws).await, None);
    h.wait_until("session closed", |s| s.hub().session_count() == 0)
        .await;
    assert!(h.state.hub().is_cooling_down(&p.address()));
}

#[tokio::test]
async fn a_p1_claim_is_accepted_at_p0_only() {
    let h = start(|_| {}).await;
    let high = connect(h.addr, key(1), PrivacyClass::P1, profile(500.0, 50.0)).await;
    assert_eq!(high.accepted, PrivacyClass::P0);
    let (_, models) = h.get_json("/v1/models").await;
    assert_eq!(models["data"][0]["flotilla_privacy_classes"], json!(["p0"]));

    let mut body = chat_body(false);
    body["flotilla_privacy_class"] = json!("p1");
    let r = h.chat(TOKEN, body).await;
    assert_eq!(r.status(), 503);
    assert!(r.headers().get("x-flotilla-privacy-class").is_none());
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["eligible_classes"], json!(["p0"]));
}

#[test]
fn a_p1_class_ceiling_is_refused() {
    let config = CoordinatorConfig {
        max_accepted_class: PrivacyClass::P1,
        ..CoordinatorConfig::default()
    };
    let ledger = LedgerStore::open_in_memory().unwrap();
    assert!(CoordinatorState::new(config, coordinator_key(), ledger).is_err());
}

#[tokio::test]
async fn refuses_requests_without_a_valid_key_or_credit() {
    let h = start(|_| {}).await;
    let _p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    let r = h
        .http
        .post(h.url("/v1/chat/completions"))
        .json(&chat_body(false))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = h.chat("sk-unknown", chat_body(false)).await;
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_api_key");

    let r = h.chat(BROKE_TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 402);

    let mut body = chat_body(false);
    body["model"] = json!("unpriced");
    let r = h.chat(TOKEN, body).await;
    assert_eq!(r.status(), 404);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "model_not_found");

    let r = h
        .http
        .post(h.url("/v1/chat/completions"))
        .bearer_auth(TOKEN)
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn the_receipt_endpoint_checks_its_argument() {
    let h = start(|_| {}).await;
    let (status, body) = h.get_json("/v1/receipts/0x1234").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "invalid_job_hash");
    let (status, body) = h
        .get_json(&format!("/v1/receipts/{}", format_hex(&[0u8; 32])))
        .await;
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "receipt_not_found");
}

#[tokio::test]
async fn heartbeats_are_accepted() {
    let h = start(|_| {}).await;
    let mut p = connect(h.addr, key(1), PrivacyClass::P0, profile(500.0, 50.0)).await;
    send(
        &mut p.ws,
        &WireMessage::Heartbeat(flotilla_protocol::Heartbeat {
            queue_depth: 0,
            inflight_jobs: 4,
            memory_pressure_pct: 10,
            thermal_throttled: false,
            observed_decode_tps: Some(40.0),
        }),
    )
    .await;
    // A provider that reports all slots busy takes no job.
    h.wait_until("heartbeat applied", |s| {
        s.hub()
            .snapshots()
            .first()
            .is_some_and(|snap| snap.heartbeat.inflight_jobs == 4)
    })
    .await;
    let r = h.chat(TOKEN, chat_body(false)).await;
    assert_eq!(r.status(), 503);
}

#[tokio::test]
async fn the_epoch_route_is_public_and_checks_its_path() {
    let h = start(|c| c.fee_address = [0xfe; 20]).await;
    let (status, body) = h.get_json("/v1/epochs/7").await;
    assert_eq!(status, 200);
    assert_eq!(body["epoch"], 7);
    assert_eq!(body["receipt_count"], 0);
    assert_eq!(
        body["receipt_root"],
        format_hex(&flotilla_protocol::ledger::empty_root())
    );
    assert_eq!(
        body["cumulative_payout_root"],
        format_hex(&flotilla_protocol::ledger::empty_payout_root())
    );
    assert_eq!(body["cumulative_total"], "0");
    assert_eq!(body["fee_address"], format_hex(&[0xfeu8; 20]));
    assert_eq!(
        body["coordinator"],
        format_hex(&h.state.coordinator_address())
    );

    let (status, body) = h.get_json("/v1/epochs/latest").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"]["code"], "invalid_epoch");
}
