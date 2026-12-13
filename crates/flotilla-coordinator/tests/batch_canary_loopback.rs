//! Loopback tests of the batch lane, the canary spot-checker and holdback forfeiture: a whole
//! coordinator on an ephemeral port, driven over real HTTP and real WebSocket connections by
//! scripted test providers.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flotilla_coordinator::batches::{spawn_batch_worker, BatchWorkerConfig};
use flotilla_coordinator::canary::{run_canary_once, CanaryConfig, CANARY_CONSUMER_PREFIX};
use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::canary::{CanaryMessage, CanarySpec, TokenLogprob};
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::{
    decode_frame, encode_frame, parse_hex_fixed, verify_dual_signed_receipt, Address, Bytes32,
    CapabilityProfile, Eip712Domain, JobFailedReason, ModelId, ModelSpec, PrivacyClass, Receipt,
    SessionAuth, SigningKey, WireMessage,
};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const MODEL: &str = "m-1";
const ALICE: &str = "sk-alice";
const BOB: &str = "sk-bob";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x50;
    b[31] = n;
    SigningKey::from_bytes(&b).unwrap()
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
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
        self.worker.abort();
    }
}

async fn start(path: &Path) -> Harness {
    let ledger = LedgerStore::open(path).unwrap();
    ledger
        .seed_api_key(ALICE, "alice", PrivacyClass::P0, CREDIT)
        .unwrap();
    ledger
        .seed_api_key(BOB, "bob", PrivacyClass::P0, CREDIT)
        .unwrap();
    let config = CoordinatorConfig {
        fee_bps: 1000,
        holdback_bps: 2000,
        prices: vec![ModelPrice {
            model_id: ModelId::new(MODEL).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 2_000_000,
        }],
        ..CoordinatorConfig::default()
    };
    let state = CoordinatorState::new(config, SigningKey::from_bytes(&[0x42; 32]).unwrap(), ledger)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(run_server(listener, state.clone(), std::future::pending()));
    let worker = spawn_batch_worker(
        state.clone(),
        BatchWorkerConfig {
            poll_interval: Duration::from_millis(20),
            ..BatchWorkerConfig::default()
        },
    );
    Harness {
        addr,
        state,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        server,
        worker,
    }
}

impl Harness {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn post(&self, token: &str, path: &str, body: Value) -> (u16, Value) {
        let r = self
            .http
            .post(self.url(path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, token: Option<&str>, path: &str) -> (u16, String) {
        let mut req = self.http.get(self.url(path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.text().await.unwrap())
    }

    async fn get_json(&self, token: Option<&str>, path: &str) -> (u16, Value) {
        let (status, text) = self.get(token, path).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn wait_status(&self, id: &str, want: &str) -> Value {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let (_, b) = self
                .get_json(Some(ALICE), &format!("/v1/batches/{id}"))
                .await;
            if b["status"] == want {
                return b;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "batch never reached {want}: {b}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn reserved(&self, token: &str) -> i64 {
        self.state
            .ledger()
            .lookup_api_key(token)
            .unwrap()
            .unwrap()
            .reserved_micro_usd
    }
}

async fn send(ws: &mut Ws, msg: &WireMessage) {
    let bytes = encode_frame(msg).unwrap();
    ws.send(Message::text(String::from_utf8(bytes).unwrap()))
        .await
        .unwrap();
}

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

struct Provider {
    ws: Ws,
    key: SigningKey,
    coordinator: Address,
    domain: Eip712Domain,
}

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

async fn connect(addr: SocketAddr, key: SigningKey, max_concurrency: u32) -> Provider {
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
    let domain = Eip712Domain {
        chain_id,
        verifying_contract,
    };
    let auth = SessionAuth {
        session_id,
        nonce,
        provider: key.address(),
        coordinator,
        class_claim: PrivacyClass::P0,
    };
    let signature = key
        .sign_session_auth(&domain, &auth)
        .unwrap()
        .to_bytes()
        .to_vec();
    send(
        &mut ws,
        &WireMessage::Register {
            xwing_pubkey: None,
            session_id,
            nonce,
            provider: key.address(),
            class_claim: PrivacyClass::P0,
            profile: CapabilityProfile {
                max_concurrency,
                vram_mb: 16_384,
                est_prefill_tps: 500.0,
                est_decode_tps: 50.0,
            },
            models: vec![ModelSpec {
                model_id: ModelId::new(MODEL).unwrap(),
                context_window: 8192,
            }],
            signature,
            hpke_pubkey: None,
            attestation: None,
        },
    )
    .await;
    let Some(WireMessage::RegisterAck { .. }) = recv(&mut ws).await else {
        panic!("registration refused");
    };
    Provider {
        ws,
        key,
        coordinator,
        domain,
    }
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

    async fn expect_silence(&mut self, for_: Duration) {
        if let Ok(msg) = tokio::time::timeout(for_, recv(&mut self.ws)).await {
            panic!("expected no message, got {msg:?}");
        }
    }

    async fn chunk(&mut self, job: &Job, text: &str, logprobs: Option<Vec<TokenLogprob>>) {
        let msg = WireMessage::JobChunk {
            job_id: job.job_id.clone(),
            seq: 0,
            delta_content: text.into(),
            finish_reason: Some("stop".into()),
            last: true,
            logprobs,
            sealed_chunk: None,
        };
        send(&mut self.ws, &msg).await;
    }

    async fn done(&mut self, job: &Job, output: u64) -> Receipt {
        let t = now();
        let receipt = Receipt {
            epoch: job.epoch,
            job_hash: job.job_hash,
            model_id: job.model.clone(),
            privacy_class: job.privacy_class,
            input_tokens: 5,
            output_tokens: output,
            provider: self.address(),
            consumer_id: job.consumer_id.clone(),
            coordinator: self.coordinator,
            started_at: t,
            completed_at: t,
        };
        let sig = self
            .key
            .sign_receipt(&self.domain, &receipt)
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

    async fn serve(&mut self, text: &str) -> (Job, Receipt) {
        let job = self.next_job().await;
        self.chunk(&job, text, None).await;
        let receipt = self.done(&job, text.len() as u64).await;
        (job, receipt)
    }
}

fn batch_body(n: usize) -> Value {
    let requests: Vec<Value> = (0..n)
        .map(|i| {
            json!({
                "custom_id": format!("r-{i}"),
                "body": {"messages": [{"role": "user", "content": format!("item {i}")}], "max_tokens": 16},
            })
        })
        .collect();
    json!({ "model": MODEL, "requests": requests })
}

fn canary_config() -> CanaryConfig {
    CanaryConfig {
        specs: vec![CanarySpec {
            id: "canary-1".into(),
            model: ModelId::new(MODEL).unwrap(),
            messages: vec![CanaryMessage {
                role: "user".into(),
                content: "the secret canary prompt".into(),
            }],
            seed: 9,
            max_tokens: 8,
            expected_text: "four".into(),
            expected_logprobs: vec![TokenLogprob {
                token: "four".into(),
                logprob: -0.1,
                top_logprobs: Vec::new(),
            }],
            require_logprobs: true,
            max_logprob_l1_delta: 0.3,
            min_token_match_ratio: 0.9,
        }],
        interval: Duration::from_secs(3600),
        quarantine: Duration::from_secs(3600),
        top_logprobs: 2,
        ..CanaryConfig::default()
    }
}

fn logprob(token: &str, lp: f64) -> Vec<TokenLogprob> {
    vec![TokenLogprob {
        token: token.into(),
        logprob: lp,
        top_logprobs: Vec::new(),
    }]
}

#[tokio::test]
async fn a_batch_is_submitted_run_settled_and_read_back_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let h = start(&dir.path().join("l.sqlite")).await;
    let mut p = connect(h.addr, key(1), 4).await;

    let (status, b) = h.post(ALICE, "/v1/batches", batch_body(3)).await;
    assert_eq!(status, 200, "{b}");
    let id = b["id"].as_str().unwrap().to_owned();
    assert!(h.reserved(ALICE) > 0);

    // Another consumer cannot see, read or cancel the batch.
    assert_eq!(h.get(Some(BOB), &format!("/v1/batches/{id}")).await.0, 404);
    assert_eq!(
        h.get(Some(BOB), &format!("/v1/batches/{id}/output"))
            .await
            .0,
        404
    );
    let (status, e) = h
        .post(BOB, &format!("/v1/batches/{id}/cancel"), json!({}))
        .await;
    assert_eq!(status, 404);
    assert_eq!(e["error"]["code"], "batch_not_found");
    assert_eq!(h.get(None, &format!("/v1/batches/{id}")).await.0, 401);

    let mut receipts = Vec::new();
    for _ in 0..3 {
        let (job, receipt) = p.serve("batched").await;
        assert_eq!(job.consumer_id, "alice");
        receipts.push(receipt);
    }
    let done = h.wait_status(&id, "completed").await;
    assert_eq!(done["request_counts"]["completed"], 3);
    assert_eq!(h.reserved(ALICE), 0);

    let (status, out) = h
        .get(Some(ALICE), &format!("/v1/batches/{id}/output"))
        .await;
    assert_eq!(status, 200);
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    for line in &lines {
        let hash = line["receipt_job_hash"].as_str().unwrap();
        let (status, body) = h.get_json(None, &format!("/v1/receipts/{hash}")).await;
        assert_eq!(status, 200);
        let receipt: Receipt = serde_json::from_value(body["receipt"].clone()).unwrap();
        let hex =
            |k: &str| flotilla_protocol::types::parse_hex_vec(body[k].as_str().unwrap()).unwrap();
        verify_dual_signed_receipt(
            &h.state.domain(),
            &receipt,
            &hex("provider_signature"),
            &hex("coordinator_signature"),
        )
        .unwrap();
        assert!(receipts.contains(&receipt));
        let job_hash: Bytes32 = parse_hex_fixed(hash).unwrap();
        assert_eq!(receipt.job_hash, job_hash);
        assert_eq!(
            line["response"]["choices"][0]["message"]["content"],
            "batched"
        );
    }
}

#[tokio::test]
async fn cancelling_a_queued_batch_over_http_releases_its_credit() {
    let dir = tempfile::tempdir().unwrap();
    let h = start(&dir.path().join("l.sqlite")).await;
    let (_, b) = h.post(ALICE, "/v1/batches", batch_body(5)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    assert!(h.reserved(ALICE) > 0);
    let (status, c) = h
        .post(ALICE, &format!("/v1/batches/{id}/cancel"), json!({}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(c["status"], "cancelled");
    assert_eq!(h.reserved(ALICE), 0);
    let mut p = connect(h.addr, key(1), 4).await;
    p.expect_silence(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn a_queued_batch_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("l.sqlite");
    let id = {
        let h = start(&path).await;
        let (_, b) = h.post(ALICE, "/v1/batches", batch_body(1)).await;
        b["id"].as_str().unwrap().to_owned()
    };
    let h = start(&path).await;
    let (status, b) = h.get_json(Some(ALICE), &format!("/v1/batches/{id}")).await;
    assert_eq!(status, 200);
    assert_eq!(b["request_counts"]["queued"], 1);
    let mut p = connect(h.addr, key(1), 4).await;
    p.serve("after restart").await;
    h.wait_status(&id, "completed").await;
    assert_eq!(h.reserved(ALICE), 0);
}

#[tokio::test]
async fn canaries_check_live_providers_and_a_failure_forfeits_and_quarantines() {
    let dir = tempfile::tempdir().unwrap();
    let h = start(&dir.path().join("l.sqlite")).await;
    let mut honest = connect(h.addr, key(1), 4).await;

    // A paid interactive job gives the provider holdback.
    let chat = tokio::spawn({
        let http = h.http.clone();
        let url = h.url("/v1/chat/completions");
        async move {
            http.post(url)
                .bearer_auth(BOB)
                .json(&json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    });
    honest.serve("paid").await;
    assert_eq!(chat.await.unwrap(), 200);
    let held = h
        .state
        .ledger()
        .get_provider_balance(&honest.address())
        .unwrap()
        .unwrap()
        .holdback_micro_usd;
    assert!(held > 0);

    // The first check: the provider answers honestly.
    let round = tokio::spawn({
        let s = h.state.clone();
        async move { run_canary_once(&s, &canary_config()).await }
    });
    let job = honest.next_job().await;
    // The canary carries a fresh opaque consumer id, like an ordinary job.
    let opaque = job
        .consumer_id
        .strip_prefix(CANARY_CONSUMER_PREFIX)
        .unwrap();
    assert_eq!(opaque.len(), 16);
    assert!(opaque.bytes().all(|b| b.is_ascii_hexdigit()));
    let prompt: Value = serde_json::from_str(&job.prompt_json).unwrap();
    assert_eq!(prompt["top_logprobs"], 2);
    honest
        .chunk(&job, "four", Some(logprob("four", -0.12)))
        .await;
    honest.done(&job, 4).await;
    let outcomes = round.await.unwrap();
    assert!(outcomes[0].verdict.is_pass());
    let (status, _) = h
        .get_json(
            None,
            &format!(
                "/v1/receipts/{}",
                flotilla_protocol::format_hex(&job.job_hash)
            ),
        )
        .await;
    assert_eq!(status, 404, "a canary receipt is never recorded");

    // The second check: the provider swaps in another model.
    let round = tokio::spawn({
        let s = h.state.clone();
        async move { run_canary_once(&s, &canary_config()).await }
    });
    let job = honest.next_job().await;
    honest
        .chunk(&job, "five", Some(logprob("five", -0.01)))
        .await;
    honest.done(&job, 4).await;
    let outcomes = round.await.unwrap();
    assert!(outcomes[0].penalised);
    assert_eq!(outcomes[0].forfeited_micro_usd, held);
    let bal = h
        .state
        .ledger()
        .get_provider_balance(&honest.address())
        .unwrap()
        .unwrap();
    assert_eq!((bal.holdback_micro_usd, bal.forfeited_micro_usd), (0, held));

    let (status, list) = h.get_json(None, "/v1/canaries").await;
    assert_eq!(status, 200);
    let data = list["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["passed"], false);
    assert_eq!(data[0]["verdict"], "logprob_drift");
    assert_eq!(data[1]["passed"], true);
    assert!(!list.to_string().contains("secret"));

    // The quarantined provider gets no more work.
    let (status, e) = h
        .post(
            ALICE,
            "/v1/chat/completions",
            json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}),
        )
        .await;
    assert_eq!(status, 503);
    assert_eq!(e["error"]["code"], "no_eligible_capacity");
}

#[tokio::test]
async fn a_canary_job_failure_is_published_without_a_penalty() {
    let dir = tempfile::tempdir().unwrap();
    let h = start(&dir.path().join("l.sqlite")).await;
    let mut p = connect(h.addr, key(1), 4).await;
    let round = tokio::spawn({
        let s = h.state.clone();
        async move { run_canary_once(&s, &canary_config()).await }
    });
    let job = p.next_job().await;
    p.fail(&job, JobFailedReason::AtCapacity).await;
    let outcomes = round.await.unwrap();
    assert!(!outcomes[0].penalised);
    assert!(!h.state.hub().is_cooling_down(&p.address()));
    let (_, list) = h.get_json(None, "/v1/canaries?limit=1").await;
    assert_eq!(list["data"][0]["verdict"], "dispatch_failed");
}
