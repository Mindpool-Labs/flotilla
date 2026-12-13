//! In-process tests of the batch lane, the canary spot-checker and the holdback lots. The
//! handlers are called directly and providers are attached to the hub without a socket.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use flotilla_protocol::canary::{CanaryMessage, CanarySpec, TokenLogprob, TopLogprob};
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::{
    parse_hex_fixed, verify_dual_signed_receipt, Address, Bytes32, CapabilityProfile,
    JobFailedReason, ModelId, ModelSpec, PrivacyClass, Receipt, SigningKey, WireMessage,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::api::chat_completions;
use crate::batches::{
    batch_output, cancel_batch, create_batch, get_batch, spawn_batch_worker, BatchWorkerConfig,
};
use crate::canary::{
    check_provider, list_canaries, run_canary_once, CanaryConfig, CanaryQuery,
    CANARY_CONSUMER_PREFIX,
};
use crate::ledger_store::LedgerStore;
use crate::{unix_now, CoordinatorConfig, CoordinatorState};

const MODEL: &str = "m-1";
const ALICE: &str = "sk-alice";
const BOB: &str = "sk-bob";
const POOR: &str = "sk-poor";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x30;
    b[31] = n;
    SigningKey::from_bytes(&b).unwrap()
}

fn state(tune: impl FnOnce(&mut CoordinatorConfig)) -> CoordinatorState {
    let ledger = LedgerStore::open_in_memory().unwrap();
    ledger
        .seed_api_key(ALICE, "alice", PrivacyClass::P0, CREDIT)
        .unwrap();
    ledger
        .seed_api_key(BOB, "bob", PrivacyClass::P0, CREDIT)
        .unwrap();
    ledger
        .seed_api_key(POOR, "poor", PrivacyClass::P0, 10)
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
    CoordinatorState::new(config, SigningKey::from_bytes(&[0x43; 32]).unwrap(), ledger).unwrap()
}

fn profile(max_concurrency: u32) -> CapabilityProfile {
    CapabilityProfile {
        max_concurrency,
        vram_mb: 16_384,
        est_prefill_tps: 500.0,
        est_decode_tps: 50.0,
    }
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
    stream: bool,
}

struct FakeProvider {
    state: CoordinatorState,
    key: SigningKey,
    session_id: Bytes32,
    rx: mpsc::Receiver<WireMessage>,
}

impl FakeProvider {
    fn attach(state: &CoordinatorState, key: SigningKey, max_concurrency: u32) -> Self {
        let (session_id, rx) = state.hub().attach_test_session(
            key.address(),
            PrivacyClass::P0,
            profile(max_concurrency),
            vec![ModelSpec {
                model_id: ModelId::new(MODEL).unwrap(),
                context_window: 8192,
            }],
        );
        Self {
            state: state.clone(),
            key,
            session_id,
            rx,
        }
    }

    fn address(&self) -> Address {
        self.key.address()
    }

    fn feed(&self, msg: &WireMessage) -> bool {
        self.state
            .hub()
            .feed_test_frame(self.address(), self.session_id, msg)
    }

    async fn next_job(&mut self) -> Job {
        match tokio::time::timeout(WAIT, self.rx.recv()).await {
            Ok(Some(WireMessage::JobDispatch {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
                prompt_json,
                stream,
                ..
            })) => Job {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
                prompt_json,
                stream,
            },
            other => panic!("expected a dispatch, got {other:?}"),
        }
    }

    async fn expect_silence(&mut self, for_: Duration) {
        if let Ok(msg) = tokio::time::timeout(for_, self.rx.recv()).await {
            panic!("expected no message, got {msg:?}");
        }
    }

    fn chunk(&self, job: &Job, seq: u64, text: &str, last: bool, lp: Option<Vec<TokenLogprob>>) {
        assert!(self.feed(&WireMessage::JobChunk {
            job_id: job.job_id.clone(),
            seq,
            delta_content: text.into(),
            finish_reason: last.then(|| "stop".to_owned()),
            last,
            logprobs: lp,
            sealed_chunk: None,
        }));
    }

    fn done(&self, job: &Job, input: u64, output: u64) -> Receipt {
        let t = unix_now();
        let receipt = Receipt {
            epoch: job.epoch,
            job_hash: job.job_hash,
            model_id: job.model.clone(),
            privacy_class: job.privacy_class,
            input_tokens: input,
            output_tokens: output,
            provider: self.address(),
            consumer_id: job.consumer_id.clone(),
            coordinator: self.state.coordinator_address(),
            started_at: t,
            completed_at: t,
        };
        let sig = self
            .key
            .sign_receipt(&self.state.domain(), &receipt)
            .unwrap()
            .to_bytes()
            .to_vec();
        assert!(self.feed(&WireMessage::JobDone {
            job_id: job.job_id.clone(),
            receipt: receipt.clone(),
            provider_signature: sig,
        }));
        receipt
    }

    fn fail(&self, job: &Job, reason: JobFailedReason) {
        assert!(self.feed(&WireMessage::JobFailed {
            job_id: job.job_id.clone(),
            reason,
        }));
    }

    /// Answers the next job with `text` in one chunk and a receipt of one token per byte.
    async fn serve(&mut self, text: &str) -> (Job, Receipt) {
        let job = self.next_job().await;
        self.chunk(&job, 0, text, true, None);
        let receipt = self.done(&job, 5, text.len() as u64);
        (job, receipt)
    }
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

async fn json_of(r: Response) -> (StatusCode, Value) {
    let status = r.status();
    let text = read(r).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn reply<T: IntoResponse, E: IntoResponse>(r: Result<T, E>) -> Response {
    match r {
        Ok(v) => v.into_response(),
        Err(e) => e.into_response(),
    }
}

async fn submit(state: &CoordinatorState, token: &str, body: Value) -> (StatusCode, Value) {
    json_of(reply(
        create_batch(
            State(state.clone()),
            auth(token),
            Bytes::from(body.to_string()),
        )
        .await,
    ))
    .await
}

async fn status_of(state: &CoordinatorState, token: &str, id: &str) -> (StatusCode, Value) {
    json_of(reply(
        get_batch(State(state.clone()), auth(token), Path(id.to_owned())).await,
    ))
    .await
}

async fn output_of(state: &CoordinatorState, token: &str, id: &str) -> (StatusCode, String) {
    let r = reply(batch_output(State(state.clone()), auth(token), Path(id.to_owned())).await);
    let status = r.status();
    (status, read(r).await)
}

async fn cancel(state: &CoordinatorState, token: &str, id: &str) -> (StatusCode, Value) {
    json_of(reply(
        cancel_batch(State(state.clone()), auth(token), Path(id.to_owned())).await,
    ))
    .await
}

async fn wait_status(state: &CoordinatorState, id: &str, want: &str) -> Value {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (_, b) = status_of(state, ALICE, id).await;
        if b["status"] == want {
            return b;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "batch never reached {want}: {b}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn reserved(state: &CoordinatorState, token: &str) -> i64 {
    state
        .ledger()
        .lookup_api_key(token)
        .unwrap()
        .unwrap()
        .reserved_micro_usd
}

fn balance(state: &CoordinatorState, token: &str) -> i64 {
    state
        .ledger()
        .lookup_api_key(token)
        .unwrap()
        .unwrap()
        .credit_balance_micro_usd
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

fn worker() -> BatchWorkerConfig {
    BatchWorkerConfig {
        concurrency: 4,
        interactive_headroom: 1,
        max_attempts: 3,
        poll_interval: Duration::from_millis(20),
        lease: Duration::from_secs(900),
    }
}

fn job_hash_hex(line: &Value) -> Bytes32 {
    parse_hex_fixed(line["receipt_job_hash"].as_str().unwrap()).unwrap()
}

// ---- batches ----

#[tokio::test]
async fn a_batch_runs_to_completion_with_dual_signed_receipts() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let (status, b) = submit(&s, ALICE, batch_body(2)).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let id = b["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("batch_"));
    assert_eq!(b["status"], "in_progress");
    assert_eq!(b["request_counts"]["total"], 2);
    let reserved_up_front = b["reserved_micro_usd"].as_u64().unwrap();
    assert!(reserved_up_front > 0);
    assert_eq!(reserved(&s, ALICE), reserved_up_front as i64);

    let worker = spawn_batch_worker(s.clone(), worker());
    let mut receipts = Vec::new();
    for _ in 0..2 {
        let (job, receipt) = p.serve("hello").await;
        assert_eq!(job.consumer_id, "alice");
        assert!(!job.stream);
        let prompt: Value = serde_json::from_str(&job.prompt_json).unwrap();
        assert_eq!(prompt["max_tokens"], 16);
        receipts.push(receipt);
    }
    let done = wait_status(&s, &id, "completed").await;
    assert_eq!(done["request_counts"]["completed"], 2);
    assert_eq!(done["reserved_micro_usd"], 0);
    assert_eq!(reserved(&s, ALICE), 0);

    let (status, out) = output_of(&s, ALICE, &id).await;
    assert_eq!(status, StatusCode::OK);
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let mut spent = 0;
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(line["custom_id"], format!("r-{i}"));
        assert_eq!(line["error"], Value::Null);
        assert_eq!(
            line["response"]["choices"][0]["message"]["content"],
            "hello"
        );
        assert_eq!(line["response"]["object"], "chat.completion");
        let stored = s
            .ledger()
            .get_receipt_by_job_hash(&job_hash_hex(line))
            .unwrap()
            .unwrap();
        verify_dual_signed_receipt(
            &s.domain(),
            &stored.receipt,
            &stored.provider_signature,
            &stored.coordinator_signature,
        )
        .unwrap();
        assert_eq!(stored.receipt.consumer_id, "alice");
        assert!(receipts.contains(&stored.receipt));
        spent += stored.split.amount as i64;
    }
    assert_eq!(balance(&s, ALICE), CREDIT - spent);
    let lots = s.ledger().list_holdback_lots(&p.address()).unwrap();
    assert_eq!(lots.len(), 2);
    worker.abort();
}

#[tokio::test]
async fn batch_reads_and_cancel_are_owner_only() {
    let s = state(|_| {});
    let (_, b) = submit(&s, ALICE, batch_body(3)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let held = reserved(&s, ALICE);

    for (status, body) in [status_of(&s, BOB, &id).await, cancel(&s, BOB, &id).await] {
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "batch_not_found");
    }
    let (status, _) = output_of(&s, BOB, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A batch that does not exist reads the same way.
    let (status, missing) = status_of(&s, BOB, "batch_0123abcd").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing["error"]["code"], "batch_not_found");
    let (status, _) = status_of(&s, ALICE, "not-a-batch").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_eq!(reserved(&s, ALICE), held);
    let (_, still) = status_of(&s, ALICE, &id).await;
    assert_eq!(still["status"], "in_progress");
    let (status, _) = status_of(&s, "sk-nobody", &id).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cancel_releases_every_queued_reservation_once() {
    let s = state(|_| {});
    let (_, b) = submit(&s, ALICE, batch_body(3)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    assert!(reserved(&s, ALICE) > 0);
    let (status, c) = cancel(&s, ALICE, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(c["status"], "cancelled");
    assert_eq!(c["request_counts"]["cancelled"], 3);
    assert_eq!(c["reserved_micro_usd"], 0);
    assert_eq!(reserved(&s, ALICE), 0);
    let (status, again) = cancel(&s, ALICE, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["status"], "cancelled");
    assert_eq!(reserved(&s, ALICE), 0);
    assert_eq!(balance(&s, ALICE), CREDIT);

    let (_, out) = output_of(&s, ALICE, &id).await;
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(lines
        .iter()
        .all(|l| l["status"] == "cancelled" && l["error"]["code"] == "cancelled"));

    // A provider that comes online later gets nothing from a cancelled batch.
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let worker = spawn_batch_worker(s.clone(), worker());
    p.expect_silence(Duration::from_millis(150)).await;
    worker.abort();
}

#[tokio::test]
async fn a_batch_never_runs_below_its_privacy_class() {
    let s = state(|_| {});
    let _p = FakeProvider::attach(&s, key(1), 4);
    let mut body = batch_body(1);
    body["flotilla_privacy_class"] = json!("p1");
    let (status, e) = submit(&s, ALICE, body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(e["error"]["code"], "no_eligible_capacity");
    assert_eq!(e["error"]["eligible_classes"], json!(["p0"]));
    assert_eq!(reserved(&s, ALICE), 0);

    let mut body = batch_body(1);
    body["requests"][0]["body"]["flotilla_privacy_class"] = json!("p0");
    body["flotilla_privacy_class"] = json!("p1");
    let (status, e) = submit(&s, ALICE, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(e["error"]["code"], "privacy_class_mismatch");
}

#[tokio::test]
async fn a_batch_beyond_the_credit_is_refused() {
    let s = state(|_| {});
    let (status, e) = submit(&s, POOR, batch_body(2)).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(e["error"]["code"], "insufficient_credit");
    assert_eq!(reserved(&s, POOR), 0);
    let mut unpriced = batch_body(1);
    unpriced["model"] = json!("m-unpriced");
    let (status, e) = submit(&s, ALICE, unpriced).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(e["error"]["code"], "model_not_found");
}

#[tokio::test]
async fn batch_items_yield_to_interactive_headroom() {
    let s = state(|_| {});
    // One slot and a headroom of one: no batch item may take it.
    let mut p = FakeProvider::attach(&s, key(1), 1);
    let (_, b) = submit(&s, ALICE, batch_body(1)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let worker = spawn_batch_worker(s.clone(), worker());
    p.expect_silence(Duration::from_millis(200)).await;
    let (_, still) = status_of(&s, ALICE, &id).await;
    assert_eq!(still["request_counts"]["queued"], 1);

    // Interactive traffic still runs on that slot.
    let chat = tokio::spawn({
        let s = s.clone();
        async move {
            reply(
                chat_completions(
                    State(s.clone()),
                    auth(ALICE),
                    Bytes::from(
                        json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]})
                            .to_string(),
                    ),
                )
                .await,
            )
        }
    });
    let (job, _) = p.serve("ok").await;
    assert_eq!(job.consumer_id, "alice");
    assert_eq!(chat.await.unwrap().status(), StatusCode::OK);
    p.expect_silence(Duration::from_millis(100)).await;

    // A second session with room lets the item run there.
    let mut q = FakeProvider::attach(&s, key(2), 4);
    q.serve("late").await;
    wait_status(&s, &id, "completed").await;
    worker.abort();
}

#[tokio::test]
async fn a_retryable_failure_queues_the_item_again() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let (_, b) = submit(&s, ALICE, batch_body(1)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let worker = spawn_batch_worker(s.clone(), worker());
    let job = p.next_job().await;
    p.fail(&job, JobFailedReason::AtCapacity);
    let (again, _) = p.serve("second time").await;
    assert_ne!(again.job_hash, job.job_hash);
    let done = wait_status(&s, &id, "completed").await;
    assert_eq!(done["request_counts"]["completed"], 1);
    let (_, out) = output_of(&s, ALICE, &id).await;
    let line: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        line["response"]["choices"][0]["message"]["content"],
        "second time"
    );
    assert_eq!(reserved(&s, ALICE), 0);
    worker.abort();
}

#[tokio::test]
async fn retries_stop_at_the_attempt_cap_and_release_the_reservation() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let (_, b) = submit(&s, ALICE, batch_body(1)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let worker = spawn_batch_worker(
        s.clone(),
        BatchWorkerConfig {
            max_attempts: 2,
            ..worker()
        },
    );
    for _ in 0..2 {
        let job = p.next_job().await;
        p.fail(&job, JobFailedReason::EngineUnavailable);
    }
    let done = wait_status(&s, &id, "completed").await;
    assert_eq!(done["request_counts"]["failed"], 1);
    assert_eq!(reserved(&s, ALICE), 0);
    assert_eq!(balance(&s, ALICE), CREDIT);
    p.expect_silence(Duration::from_millis(100)).await;
    worker.abort();
}

#[tokio::test]
async fn a_terminal_failure_fails_the_item_at_once() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let (_, b) = submit(&s, ALICE, batch_body(1)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let worker = spawn_batch_worker(s.clone(), worker());
    let job = p.next_job().await;
    p.fail(&job, JobFailedReason::RunFailed);
    wait_status(&s, &id, "completed").await;
    let (_, out) = output_of(&s, ALICE, &id).await;
    let line: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(line["status"], "failed");
    assert_eq!(line["error"]["code"], "provider_failed");
    assert_eq!(line["response"], Value::Null);
    assert_eq!(reserved(&s, ALICE), 0);
    worker.abort();
}

#[tokio::test]
async fn an_inflated_batch_receipt_is_refused_and_the_item_fails() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let (_, b) = submit(&s, ALICE, batch_body(1)).await;
    let id = b["id"].as_str().unwrap().to_owned();
    let worker = spawn_batch_worker(s.clone(), worker());
    let job = p.next_job().await;
    p.chunk(&job, 0, "hi", true, None);
    p.done(&job, 5, 500);
    wait_status(&s, &id, "completed").await;
    let (_, out) = output_of(&s, ALICE, &id).await;
    let line: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(line["error"]["code"], "settlement_failed");
    assert!(s
        .ledger()
        .get_receipt_by_job_hash(&job.job_hash)
        .unwrap()
        .is_none());
    assert_eq!(reserved(&s, ALICE), 0);
    assert_eq!(balance(&s, ALICE), CREDIT);
    worker.abort();
}

// ---- canaries ----

fn canary(expected: &str) -> CanarySpec {
    CanarySpec {
        id: "canary-1".into(),
        model: ModelId::new(MODEL).unwrap(),
        messages: vec![CanaryMessage {
            role: "user".into(),
            content: "the secret canary prompt".into(),
        }],
        seed: 42,
        max_tokens: 8,
        expected_text: expected.into(),
        expected_logprobs: vec![TokenLogprob {
            token: "four".into(),
            logprob: -0.1,
            top_logprobs: Vec::new(),
        }],
        require_logprobs: true,
        max_logprob_l1_delta: 0.3,
        min_token_match_ratio: 0.9,
    }
}

fn canary_config() -> CanaryConfig {
    CanaryConfig {
        specs: vec![canary("four")],
        interval: Duration::from_secs(3600),
        quarantine: Duration::from_secs(3600),
        top_logprobs: 3,
        ..CanaryConfig::default()
    }
}

fn lp(token: &str, logprob: f64) -> Vec<TokenLogprob> {
    vec![TokenLogprob {
        token: token.into(),
        logprob,
        top_logprobs: vec![TopLogprob {
            token: token.into(),
            logprob,
        }],
    }]
}

/// Runs one paid interactive job so the provider has holdback to lose.
async fn earn_holdback(s: &CoordinatorState, p: &mut FakeProvider) -> u64 {
    let chat = tokio::spawn({
        let s = s.clone();
        async move {
            reply(
                chat_completions(
                    State(s.clone()),
                    auth(BOB),
                    Bytes::from(
                        json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]})
                            .to_string(),
                    ),
                )
                .await,
            )
        }
    });
    p.serve("paid output").await;
    assert_eq!(chat.await.unwrap().status(), StatusCode::OK);
    let held = s
        .ledger()
        .get_provider_balance(&p.address())
        .unwrap()
        .unwrap()
        .holdback_micro_usd;
    assert!(held > 0);
    held
}

async fn canaries(s: &CoordinatorState) -> Value {
    let q: CanaryQuery = serde_json::from_value(json!({})).unwrap();
    json_of(reply(list_canaries(State(s.clone()), Query(q)).await))
        .await
        .1
}

#[tokio::test]
async fn a_passing_canary_is_recorded_and_never_billed() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let before = (balance(&s, ALICE), balance(&s, BOB));
    let config = canary_config();
    let check = tokio::spawn({
        let s = s.clone();
        async move { run_canary_once(&s, &config).await }
    });
    let job = p.next_job().await;
    assert_opaque_consumer(&job.consumer_id);
    let prompt: Value = serde_json::from_str(&job.prompt_json).unwrap();
    assert_eq!(prompt["seed"], 42);
    assert_eq!(prompt["temperature"], 0.0);
    assert_eq!(prompt["logprobs"], true);
    assert_eq!(prompt["top_logprobs"], 3);
    p.chunk(&job, 0, "fo", false, Some(lp("four", -0.15)));
    p.chunk(&job, 1, "ur", true, None);
    p.done(&job, 5, 4);
    let outcomes = check.await.unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].verdict.is_pass(), "{:?}", outcomes[0].verdict);
    assert!(!outcomes[0].penalised);

    assert_eq!((balance(&s, ALICE), balance(&s, BOB)), before);
    assert!(s
        .ledger()
        .get_receipt_by_job_hash(&job.job_hash)
        .unwrap()
        .is_none());
    let bal = s
        .ledger()
        .get_provider_balance(&p.address())
        .unwrap()
        .unwrap();
    assert_eq!(bal.holdback_micro_usd, held);
    assert!(!s.hub().is_cooling_down(&p.address()));

    let list = canaries(&s).await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"][0]["passed"], true);
    assert_eq!(list["data"][0]["verdict"], "pass");
    assert!(!list.to_string().contains("secret"));
}

#[tokio::test]
async fn a_failed_canary_forfeits_the_holdback_and_quarantines_the_provider() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let config = canary_config();
    let check = tokio::spawn({
        let s = s.clone();
        let addr = p.address();
        async move { check_provider(&s, &config, addr, &config.specs[0]).await }
    });
    let job = p.next_job().await;
    // A cheaper model answers with another token and drifts outside tolerance.
    p.chunk(&job, 0, "five", true, Some(lp("five", -0.01)));
    p.done(&job, 5, 4);
    let outcome = check.await.unwrap().unwrap();
    assert!(!outcome.verdict.is_pass());
    assert!(outcome.penalised);
    assert_eq!(outcome.forfeited_micro_usd, held);

    let bal = s
        .ledger()
        .get_provider_balance(&p.address())
        .unwrap()
        .unwrap();
    assert_eq!(bal.holdback_micro_usd, 0);
    assert_eq!(bal.forfeited_micro_usd, held);
    assert!(s.hub().is_cooling_down(&p.address()));
    let list = canaries(&s).await;
    assert_eq!(list["data"][0]["passed"], false);
    assert_eq!(list["data"][0]["verdict"], "logprob_drift");
    assert_eq!(list["data"][0]["forfeited_micro_usd"], held);

    // The quarantined provider gets no interactive work.
    let r = reply(
        chat_completions(
            State(s.clone()),
            auth(ALICE),
            Bytes::from(
                json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]})
                    .to_string(),
            ),
        )
        .await,
    );
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    // A quarantined provider is skipped by the next round.
    assert!(run_canary_once(&s, &canary_config()).await.is_empty());
}

#[tokio::test]
async fn missing_logprobs_fail_a_canary_that_requires_them() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let config = canary_config();
    let check = tokio::spawn({
        let s = s.clone();
        let addr = p.address();
        async move { check_provider(&s, &config, addr, &config.specs[0]).await }
    });
    let job = p.next_job().await;
    p.chunk(&job, 0, "four", true, None);
    p.done(&job, 5, 4);
    let outcome = check.await.unwrap().unwrap();
    assert_eq!(
        outcome.verdict,
        flotilla_protocol::canary::CanaryVerdict::MissingLogprobs
    );
    assert!(outcome.penalised);
    assert!(s.hub().is_cooling_down(&p.address()));
}

#[tokio::test]
async fn a_job_failure_on_a_canary_is_recorded_without_a_penalty() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let config = canary_config();
    let check = tokio::spawn({
        let s = s.clone();
        let addr = p.address();
        async move { check_provider(&s, &config, addr, &config.specs[0]).await }
    });
    let job = p.next_job().await;
    p.fail(&job, JobFailedReason::OutOfMemory);
    let outcome = check.await.unwrap().unwrap();
    assert!(matches!(
        &outcome.verdict,
        flotilla_protocol::canary::CanaryVerdict::DispatchFailed { reason } if reason == "out_of_memory"
    ));
    assert!(!outcome.penalised);
    let bal = s
        .ledger()
        .get_provider_balance(&p.address())
        .unwrap()
        .unwrap();
    assert_eq!(bal.holdback_micro_usd, held);
    assert!(!s.hub().is_cooling_down(&p.address()));
    assert_eq!(canaries(&s).await["data"][0]["passed"], false);
}

fn assert_opaque_consumer(id: &str) {
    let hex = id
        .strip_prefix(CANARY_CONSUMER_PREFIX)
        .unwrap_or_else(|| panic!("{id}"));
    assert_eq!(hex.len(), 16, "{id}");
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
}

fn dispatch_failed(outcome: &crate::canary::CanaryOutcome) -> &str {
    match &outcome.verdict {
        flotilla_protocol::canary::CanaryVerdict::DispatchFailed { reason } => reason,
        other => panic!("expected dispatch_failed, got {other:?}"),
    }
}

fn holdback(s: &CoordinatorState, p: &FakeProvider) -> (u64, u64) {
    let bal = s
        .ledger()
        .get_provider_balance(&p.address())
        .unwrap()
        .unwrap();
    (bal.holdback_micro_usd, bal.forfeited_micro_usd)
}

async fn check_once(
    s: &CoordinatorState,
    p: &FakeProvider,
    config: &CanaryConfig,
) -> tokio::task::JoinHandle<crate::canary::CanaryOutcome> {
    let s = s.clone();
    let addr = p.address();
    let config = config.clone();
    tokio::spawn(async move {
        check_provider(&s, &config, addr, &config.specs[0])
            .await
            .unwrap()
    })
}

#[tokio::test]
async fn a_silent_canary_times_out_and_is_penalised() {
    let s = state(|c| c.prefill_timeout = Duration::from_millis(50));
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let check = check_once(&s, &p, &canary_config()).await;
    let _job = p.next_job().await;
    let outcome = check.await.unwrap();
    assert_eq!(dispatch_failed(&outcome), "timeout");
    assert!(outcome.penalised);
    assert_eq!(outcome.forfeited_micro_usd, held);
    assert_eq!(holdback(&s, &p), (0, held));
    assert!(s.hub().is_cooling_down(&p.address()));
    assert_eq!(s.hub().jobs_in_flight(), 0);
}

#[tokio::test]
async fn empty_canary_chunks_do_not_hold_off_the_timeout() {
    let s = state(|c| {
        c.prefill_timeout = Duration::from_millis(80);
        c.inter_chunk_timeout = Duration::from_millis(80);
    });
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let check = check_once(&s, &p, &canary_config()).await;
    let job = p.next_job().await;
    // One empty chunk every 20 ms, well inside the silence timeout, for far longer than it.
    let started = tokio::time::Instant::now();
    let mut seq = 0;
    while !check.is_finished() && started.elapsed() < Duration::from_secs(2) {
        p.chunk(&job, seq, "", false, None);
        seq += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let outcome = tokio::time::timeout(WAIT, check).await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(dispatch_failed(&outcome), "timeout");
    assert!(outcome.penalised);
}

#[tokio::test]
async fn a_canary_that_keeps_streaming_ends_at_its_absolute_deadline() {
    let s = state(|c| {
        c.prefill_timeout = Duration::from_millis(200);
        c.inter_chunk_timeout = Duration::from_millis(200);
    });
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let config = CanaryConfig {
        job_timeout: Duration::from_millis(150),
        ..canary_config()
    };
    let check = check_once(&s, &p, &config).await;
    let job = p.next_job().await;
    // Real progress, but never an end.
    let started = tokio::time::Instant::now();
    let mut seq = 0;
    while !check.is_finished() && started.elapsed() < Duration::from_secs(2) {
        p.chunk(&job, seq, "x", false, None);
        seq += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let outcome = tokio::time::timeout(WAIT, check).await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(dispatch_failed(&outcome), "timeout");
    assert!(outcome.penalised);
}

#[tokio::test]
async fn a_terminal_failure_on_a_canary_is_penalised() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let check = check_once(&s, &p, &canary_config()).await;
    let job = p.next_job().await;
    p.fail(&job, JobFailedReason::RunFailed);
    let outcome = check.await.unwrap();
    assert_eq!(dispatch_failed(&outcome), "run_failed");
    assert!(outcome.penalised);
    assert_eq!(outcome.forfeited_micro_usd, held);
    assert_eq!(holdback(&s, &p), (0, held));
    assert!(s.hub().is_cooling_down(&p.address()));
}

#[tokio::test]
async fn retryable_canary_refusals_are_penalised_at_the_threshold() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let config = CanaryConfig {
        refusal_threshold: 3,
        ..canary_config()
    };

    // Two refusals, a pass that ends the run, then three refusals in a row.
    for reason in [
        JobFailedReason::AtCapacity,
        JobFailedReason::EngineUnavailable,
    ] {
        let check = check_once(&s, &p, &config).await;
        let job = p.next_job().await;
        p.fail(&job, reason);
        let outcome = check.await.unwrap();
        assert!(!outcome.penalised);
        assert_eq!(holdback(&s, &p), (held, 0));
    }
    let check = check_once(&s, &p, &config).await;
    let job = p.next_job().await;
    p.chunk(&job, 0, "four", true, Some(lp("four", -0.1)));
    p.done(&job, 5, 4);
    assert!(check.await.unwrap().verdict.is_pass());

    for n in 1..=3 {
        let check = check_once(&s, &p, &config).await;
        let job = p.next_job().await;
        p.fail(&job, JobFailedReason::AtCapacity);
        let outcome = check.await.unwrap();
        if n < 3 {
            assert_eq!(dispatch_failed(&outcome), "at_capacity");
            assert!(!outcome.penalised);
            assert!(!s.hub().is_cooling_down(&p.address()));
        } else {
            assert_eq!(dispatch_failed(&outcome), "repeated_refusal");
            assert!(outcome.penalised);
            assert_eq!(outcome.forfeited_micro_usd, held);
        }
    }
    assert_eq!(holdback(&s, &p), (0, held));
    assert!(s.hub().is_cooling_down(&p.address()));
}

#[tokio::test]
async fn a_canary_job_looks_like_an_ordinary_job_on_the_wire() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let check = check_once(&s, &p, &canary_config()).await;
        let job = p.next_job().await;
        assert_opaque_consumer(&job.consumer_id);
        seen.push(job.consumer_id.clone());
        p.chunk(&job, 0, "four", true, Some(lp("four", -0.1)));
        p.done(&job, 5, 4);
        check.await.unwrap();
    }
    assert_ne!(seen[0], seen[1]);

    // An ordinary request can carry the same sampling fields, and they reach the provider.
    let chat = tokio::spawn({
        let s = s.clone();
        async move {
            reply(
                chat_completions(
                    State(s.clone()),
                    auth(ALICE),
                    Bytes::from(
                        json!({
                            "model": MODEL,
                            "messages": [{"role": "user", "content": "hi"}],
                            "temperature": 0.0,
                            "seed": 42,
                            "max_tokens": 8,
                            "logprobs": true,
                            "top_logprobs": 3,
                        })
                        .to_string(),
                    ),
                )
                .await,
            )
        }
    });
    let (job, _) = p.serve("ok").await;
    let prompt: Value = serde_json::from_str(&job.prompt_json).unwrap();
    assert_eq!(prompt["seed"], 42);
    assert_eq!(prompt["logprobs"], true);
    assert_eq!(prompt["top_logprobs"], 3);
    assert_eq!(chat.await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn empty_chunks_do_not_hold_off_an_interactive_timeout() {
    let s = state(|c| {
        c.prefill_timeout = Duration::from_millis(80);
        c.inter_chunk_timeout = Duration::from_millis(80);
        c.max_attempts = 1;
    });
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let chat = tokio::spawn({
        let s = s.clone();
        async move {
            reply(
                chat_completions(
                    State(s.clone()),
                    auth(ALICE),
                    Bytes::from(
                        json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]})
                            .to_string(),
                    ),
                )
                .await,
            )
        }
    });
    let job = p.next_job().await;
    let started = tokio::time::Instant::now();
    let mut seq = 0;
    while !chat.is_finished() && started.elapsed() < Duration::from_secs(2) {
        p.chunk(&job, seq, "", false, None);
        seq += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = tokio::time::timeout(WAIT, chat).await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    let (status, body) = json_of(r).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["error"]["code"], "provider_timeout");
}

#[tokio::test]
async fn a_round_skips_providers_without_a_canary_model() {
    let s = state(|_| {});
    let _p = FakeProvider::attach(&s, key(1), 4);
    let mut config = canary_config();
    config.specs[0].model = ModelId::new("m-other").unwrap();
    assert!(run_canary_once(&s, &config).await.is_empty());
    assert!(canaries(&s).await["data"].as_array().unwrap().is_empty());
    // No session of an unknown provider takes a canary, and nothing is recorded.
    assert!(
        check_provider(&s, &canary_config(), key(9).address(), &canary("four"))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn the_canary_list_filters_by_provider_and_checks_its_query() {
    let s = state(|_| {});
    let q: CanaryQuery = serde_json::from_value(json!({"provider": "0x12"})).unwrap();
    let r = reply(list_canaries(State(s.clone()), Query(q)).await);
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let q: CanaryQuery = serde_json::from_value(
        json!({"provider": flotilla_protocol::format_hex(&key(1).address()), "limit": 5}),
    )
    .unwrap();
    let (status, body) = json_of(reply(list_canaries(State(s.clone()), Query(q)).await)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["object"], "list");
}

// ---- holdback through the API path ----

#[tokio::test]
async fn an_interactive_job_records_a_holdback_lot_with_the_configured_window() {
    let s = state(|c| c.holdback_window_secs = 120);
    let mut p = FakeProvider::attach(&s, key(1), 4);
    let held = earn_holdback(&s, &mut p).await;
    let lots = s.ledger().list_holdback_lots(&p.address()).unwrap();
    assert_eq!(lots.len(), 1);
    assert_eq!(lots[0].amount_micro_usd, held);
    // The window runs from the receipt's signed completion time.
    let stored = s
        .ledger()
        .get_receipt_by_job_hash(&lots[0].job_hash)
        .unwrap()
        .unwrap();
    assert_eq!(lots[0].unlocks_at, stored.receipt.completed_at + 120);
    let released = s
        .ledger()
        .release_matured_holdbacks(lots[0].unlocks_at)
        .unwrap();
    assert_eq!(released.released_micro_usd, held);
}
