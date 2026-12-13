//! In-process tests of the HTTP handlers and the job driver. The handlers are called directly
//! and providers are attached to the hub without a socket, so these tests need no network.
//! The loopback tests in `tests/loopback.rs` cover the same paths over real connections.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::{
    format_hex, verify_dual_signed_receipt, Address, Bytes32, CapabilityProfile, JobFailedReason,
    ModelId, ModelSpec, PrivacyClass, Receipt, SigningKey, WireMessage,
};
use futures_util::StreamExt as _;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::api::{chat_completions, epoch, healthz, models, receipt, JOB_HASH_HEADER};
use crate::ledger_store::LedgerStore;
use crate::{unix_now, CoordinatorConfig, CoordinatorState};

const MODEL: &str = "m-1";
const TOKEN: &str = "sk-alice";
const CREDIT: i64 = 10_000_000;
const WAIT: Duration = Duration::from_secs(5);

fn key(n: u8) -> SigningKey {
    let mut b = [0u8; 32];
    b[0] = 0x20;
    b[31] = n;
    SigningKey::from_bytes(&b).unwrap()
}

fn state(tune: impl FnOnce(&mut CoordinatorConfig)) -> CoordinatorState {
    let ledger = LedgerStore::open_in_memory().unwrap();
    ledger
        .seed_api_key(TOKEN, "alice", PrivacyClass::P0, CREDIT)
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
    CoordinatorState::new(config, SigningKey::from_bytes(&[0x42; 32]).unwrap(), ledger).unwrap()
}

fn profile(prefill: f64, decode: f64) -> CapabilityProfile {
    CapabilityProfile {
        max_concurrency: 4,
        vram_mb: 16_384,
        est_prefill_tps: prefill,
        est_decode_tps: decode,
    }
}

struct Job {
    job_id: String,
    epoch: u64,
    consumer_id: String,
    job_hash: Bytes32,
    model: ModelId,
    privacy_class: PrivacyClass,
}

struct FakeProvider {
    state: CoordinatorState,
    key: SigningKey,
    session_id: Bytes32,
    rx: mpsc::Receiver<WireMessage>,
}

impl FakeProvider {
    fn attach(
        state: &CoordinatorState,
        key: SigningKey,
        class: PrivacyClass,
        p: CapabilityProfile,
    ) -> Self {
        let (session_id, rx) = state.hub().attach_test_session(
            key.address(),
            class,
            p,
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

    async fn next(&mut self) -> Option<WireMessage> {
        tokio::time::timeout(WAIT, self.rx.recv())
            .await
            .ok()
            .flatten()
    }

    async fn next_job(&mut self) -> Job {
        match self.next().await {
            Some(WireMessage::JobDispatch {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
                ..
            }) => Job {
                job_id,
                epoch,
                consumer_id,
                job_hash,
                model,
                privacy_class,
            },
            other => panic!("expected a dispatch, got {other:?}"),
        }
    }

    async fn expect_cancel(&mut self, job: &Job) {
        match self.next().await {
            Some(WireMessage::JobCancel { job_id }) => assert_eq!(job_id, job.job_id),
            other => panic!("expected a cancel, got {other:?}"),
        }
    }

    fn assert_idle(&mut self) {
        assert!(self.rx.try_recv().is_err(), "the provider got a message");
    }

    fn chunk(&self, job: &Job, seq: u64, text: &str, last: bool) {
        assert!(self.feed(&WireMessage::JobChunk {
            job_id: job.job_id.clone(),
            seq,
            delta_content: text.into(),
            finish_reason: last.then(|| "stop".to_owned()),
            last,
            logprobs: None,
            sealed_chunk: None,
        }));
    }

    fn receipt(&self, job: &Job, input: u64, output: u64) -> Receipt {
        let t = unix_now();
        Receipt {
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
        }
    }

    fn done(&self, job: &Job, input: u64, output: u64) -> Receipt {
        let receipt = self.receipt(job, input, output);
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

    async fn serve(&mut self, parts: &[&str]) -> Receipt {
        let job = self.next_job().await;
        for (i, p) in parts.iter().enumerate() {
            self.chunk(&job, i as u64, p, i + 1 == parts.len());
        }
        self.done(&job, 5, parts.len() as u64)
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

fn body(stream: bool) -> Value {
    json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": "Say hello."}],
        "stream": stream,
        "max_tokens": 32,
    })
}

async fn chat(state: &CoordinatorState, token: &str, body: Value) -> Response {
    match chat_completions(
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

async fn read(r: Response) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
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

fn streamed_text(events: &[String]) -> String {
    events
        .iter()
        .filter(|e| *e != "[DONE]")
        .filter_map(|e| {
            serde_json::from_str::<Value>(e).unwrap()["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

fn job_hash_of(r: &Response) -> String {
    r.headers()[JOB_HASH_HEADER].to_str().unwrap().to_owned()
}

async fn get_receipt(state: &CoordinatorState, job_hash: &str) -> (StatusCode, Value) {
    let r = match receipt(State(state.clone()), Path(job_hash.to_owned())).await {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    };
    let status = r.status();
    (status, serde_json::from_str(&read(r).await).unwrap())
}

async fn wait_for_receipt(state: &CoordinatorState, job_hash: &str) -> Value {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (status, body) = get_receipt(state, job_hash).await;
        if status == StatusCode::OK {
            return body;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no receipt recorded"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn verify(state: &CoordinatorState, body: &Value) -> Receipt {
    let receipt: Receipt = serde_json::from_value(body["receipt"].clone()).unwrap();
    let hex = |k: &str| flotilla_protocol::types::parse_hex_vec(body[k].as_str().unwrap()).unwrap();
    verify_dual_signed_receipt(
        &state.domain(),
        &receipt,
        &hex("provider_signature"),
        &hex("coordinator_signature"),
    )
    .unwrap();
    receipt
}

fn balance(state: &CoordinatorState) -> i64 {
    balance_of(state, TOKEN)
}

fn balance_of(state: &CoordinatorState, token: &str) -> i64 {
    state
        .ledger()
        .lookup_api_key(token)
        .unwrap()
        .unwrap()
        .credit_balance_micro_usd
}

fn reserved_of(state: &CoordinatorState, token: &str) -> i64 {
    state
        .ledger()
        .lookup_api_key(token)
        .unwrap()
        .unwrap()
        .reserved_micro_usd
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_unreserved(state: &CoordinatorState, token: &str) {
    wait_until("the reservation is released", || {
        reserved_of(state, token) == 0
    })
    .await;
}

#[tokio::test]
async fn streams_and_records_a_dual_signed_receipt() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move { p.serve(&["Hel", "lo", "!"]).await });

    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let job_hash = job_hash_of(&r);
    let events = sse_data(&read(r).await);
    let sent = serve.await.unwrap();

    assert_eq!(streamed_text(&events), "Hello!");
    assert_eq!(events.last().unwrap(), "[DONE]");
    let first: Value = serde_json::from_str(&events[0]).unwrap();
    assert_eq!(first["choices"][0]["delta"]["role"], "assistant");
    let finish: Value = serde_json::from_str(&events[events.len() - 2]).unwrap();
    assert_eq!(finish["choices"][0]["finish_reason"], "stop");

    let (status, rbody) = get_receipt(&s, &job_hash).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verify(&s, &rbody), sent);
    assert_eq!(format_hex(&sent.job_hash), job_hash);
    assert_eq!(rbody["split"]["amount_micro_usd"], 11);
    assert_eq!(rbody["domain"]["chain_id"], 137);
    assert_eq!(balance(&s), CREDIT - 11);
    assert_eq!(reserved_of(&s, TOKEN), 0);
}

#[tokio::test]
async fn answers_non_streaming_requests_with_one_body() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move { p.serve(&["Hello", ", world"]).await });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    serve.await.unwrap();
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(v["choices"][0]["message"]["content"], "Hello, world");
    assert_eq!(v["usage"]["completion_tokens"], 2);
    assert_eq!(v["flotilla"]["receipt_recorded"], true);
}

#[tokio::test]
async fn a_p1_request_is_never_placed_on_p0_capacity() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let mut b = body(true);
    b["flotilla_privacy_class"] = json!("p1");
    let r = chat(&s, TOKEN, b).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["error"]["code"], "no_eligible_capacity");
    assert_eq!(v["error"]["eligible_classes"], json!(["p0"]));
    p.assert_idle();
}

#[tokio::test]
async fn retries_a_retryable_failure_on_the_next_provider() {
    let s = state(|_| {});
    let mut fast = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(5000.0, 500.0));
    let mut slow = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(50.0, 5.0));
    let fast_addr = fast.address();
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.fail(&job, JobFailedReason::AtCapacity);
        fast
    });
    let slow_task = tokio::spawn(async move { slow.serve(&["one ", "clean ", "stream"]).await });
    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let events = sse_data(&read(r).await);
    assert_eq!(streamed_text(&events), "one clean stream");
    let mut fast = fast_task.await.unwrap();
    slow_task.await.unwrap();
    fast.assert_idle();
    assert!(!s.hub().is_cooling_down(&fast_addr));
}

#[tokio::test]
async fn retries_a_lost_session_before_the_first_chunk() {
    let s = state(|_| {});
    let mut fast = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(5000.0, 500.0));
    let mut slow = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(50.0, 5.0));
    let fast_task = tokio::spawn(async move {
        let _job = fast.next_job().await;
        fast.state
            .hub()
            .detach_test_session(fast.address(), fast.session_id);
    });
    let slow_task = tokio::spawn(async move { slow.serve(&["ok"]).await });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    fast_task.await.unwrap();
    slow_task.await.unwrap();
}

#[tokio::test]
async fn never_retries_after_the_first_chunk() {
    let s = state(|_| {});
    let mut fast = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(5000.0, 500.0));
    let mut slow = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(50.0, 5.0));
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.chunk(&job, 0, "part", false);
        fast.fail(&job, JobFailedReason::OutOfMemory);
    });
    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let events = sse_data(&read(r).await);
    fast_task.await.unwrap();
    assert_eq!(streamed_text(&events[..events.len() - 1]), "part");
    let last: Value = serde_json::from_str(events.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "provider_failed");
    slow.assert_idle();
}

#[tokio::test]
async fn does_not_retry_a_terminal_failure() {
    let s = state(|_| {});
    let mut fast = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(5000.0, 500.0));
    let mut slow = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(50.0, 5.0));
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.fail(&job, JobFailedReason::RunFailed);
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    fast_task.await.unwrap();
    slow.assert_idle();
}

#[tokio::test]
async fn gives_up_after_three_attempts() {
    let s = state(|_| {});
    let mut providers: Vec<FakeProvider> = (1..=4)
        .map(|n| FakeProvider::attach(&s, key(n), PrivacyClass::P0, profile(500.0, 50.0)))
        .collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let tasks: Vec<_> = providers
        .drain(..)
        .map(|mut p| {
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(Some(WireMessage::JobDispatch { job_id, .. })) =
                    tokio::time::timeout(Duration::from_millis(1500), p.rx.recv()).await
                {
                    tx.send(()).unwrap();
                    assert!(p.feed(&WireMessage::JobFailed {
                        job_id,
                        reason: JobFailedReason::EngineUnavailable,
                    }));
                }
                p
            })
        })
        .collect();
    drop(tx);
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["error"]["code"], "provider_unavailable");
    for t in tasks {
        t.await.unwrap();
    }
    let mut dispatches = 0;
    while rx.recv().await.is_some() {
        dispatches += 1;
    }
    assert_eq!(dispatches, 3);
}

#[tokio::test]
async fn a_consumer_drop_sends_cancel_and_records_the_partial_receipt() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let (got_cancel, cancelled) = tokio::sync::oneshot::channel();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "partial", false);
        p.expect_cancel(&job).await;
        got_cancel.send(()).unwrap();
        p.chunk(&job, 1, "", true);
        p.done(&job, 5, 1)
    });

    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let job_hash = job_hash_of(&r);
    let mut stream = r.into_body().into_data_stream();
    let first = stream.next().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("partial"));
    drop(stream);

    tokio::time::timeout(WAIT, cancelled)
        .await
        .unwrap()
        .unwrap();
    let sent = serve.await.unwrap();
    let rbody = wait_for_receipt(&s, &job_hash).await;
    assert_eq!(verify(&s, &rbody), sent);
    assert_eq!(balance(&s), CREDIT - 7);
}

#[tokio::test]
async fn a_dropped_non_streaming_request_cancels_too() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let s2 = s.clone();
    let request = tokio::spawn(async move { chat(&s2, TOKEN, body(false)).await });
    let job = p.next_job().await;
    p.chunk(&job, 0, "x", false);
    request.abort();
    p.expect_cancel(&job).await;
    p.fail(&job, JobFailedReason::Cancelled);
}

#[tokio::test]
async fn an_inter_chunk_hang_cancels_and_cools_down() {
    let s = state(|c| c.inter_chunk_timeout = Duration::from_millis(200));
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "start", false);
        p.expect_cancel(&job).await;
        // Late frames after the coordinator gave up are ignored.
        p.chunk(&job, 1, "", true);
        p.done(&job, 1, 1);
    });
    let r = chat(&s, TOKEN, body(true)).await;
    let events = sse_data(&read(r).await);
    serve.await.unwrap();
    let last: Value = serde_json::from_str(events.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "provider_timeout");
    assert!(s.hub().is_cooling_down(&addr));
    assert_eq!(s.hub().jobs_in_flight(), 0);
    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_prefill_hang_answers_504() {
    let s = state(|c| c.prefill_timeout = Duration::from_millis(200));
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.expect_cancel(&job).await;
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::GATEWAY_TIMEOUT);
    serve.await.unwrap();
}

#[tokio::test]
async fn chunks_keep_a_job_alive() {
    let s = state(|c| c.inter_chunk_timeout = Duration::from_millis(300));
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        for i in 0..5u64 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            p.chunk(&job, i, "x", i == 4);
        }
        p.done(&job, 5, 5);
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "xxxxx");
    serve.await.unwrap();
}

#[tokio::test]
async fn a_second_terminal_cools_the_provider_and_the_first_stands() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "hi", true);
        p.done(&job, 5, 1);
        p.fail(&job, JobFailedReason::RunFailed);
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let job_hash = job_hash_of(&r);
    serve.await.unwrap();
    assert!(s.hub().is_cooling_down(&addr));
    let (status, _) = get_receipt(&s, &job_hash).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_inflated_receipt_fails_the_request_with_502() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let addr = p.address();
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "tiny", true);
        p.done(&job, 5, 30);
        format_hex(&job.job_hash)
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    let job_hash = serve.await.unwrap();
    assert_eq!(v["error"]["code"], "settlement_failed");
    assert!(v.get("usage").is_none());
    assert_eq!(get_receipt(&s, &job_hash).await.0, StatusCode::NOT_FOUND);
    assert_eq!(balance(&s), CREDIT);
    wait_unreserved(&s, TOKEN).await;
    assert!(s.hub().is_cooling_down(&addr));
}

#[tokio::test]
async fn a_refused_receipt_ends_the_stream_with_an_error_not_done() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "tiny", true);
        p.done(&job, 5, 30);
    });
    let mut b = body(true);
    b["stream_options"] = json!({"include_usage": true});
    let r = chat(&s, TOKEN, b).await;
    assert_eq!(r.status(), StatusCode::OK);
    let events = sse_data(&read(r).await);
    serve.await.unwrap();
    assert_eq!(streamed_text(&events[..events.len() - 1]), "tiny");
    assert!(events.iter().all(|e| e != "[DONE]"));
    let last: Value = serde_json::from_str(events.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "settlement_failed");
    assert!(events.iter().all(|e| !e.contains("\"usage\"")));
    assert_eq!(balance(&s), CREDIT);
    wait_unreserved(&s, TOKEN).await;
}

#[tokio::test]
async fn a_receipt_for_another_job_hash_fails_the_request() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let mut job = p.next_job().await;
        p.chunk(&job, 0, "x", true);
        job.job_hash = [0xee; 32];
        p.done(&job, 1, 1);
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    serve.await.unwrap();
    assert_eq!(
        get_receipt(&s, &format_hex(&[0xee; 32])).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_response_above_the_size_cap_is_cancelled_with_502() {
    let s = state(|c| c.max_response_bytes = 8);
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "12345", false);
        p.chunk(&job, 1, "6789", false);
        p.expect_cancel(&job).await;
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["error"]["code"], "response_too_large");
    serve.await.unwrap();
    assert_eq!(balance(&s), CREDIT);
    wait_unreserved(&s, TOKEN).await;
}

#[tokio::test]
async fn a_streamed_response_above_the_size_cap_ends_with_an_error() {
    let s = state(|c| c.max_response_bytes = 8);
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.chunk(&job, 0, "12345", false);
        p.chunk(&job, 1, "6789", false);
        p.expect_cancel(&job).await;
    });
    let r = chat(&s, TOKEN, body(true)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let events = sse_data(&read(r).await);
    serve.await.unwrap();
    assert!(events.iter().all(|e| e != "[DONE]"));
    let last: Value = serde_json::from_str(events.last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "response_too_large");
}

#[tokio::test]
async fn concurrent_jobs_cannot_overdraw_a_key() {
    let s = state(|_| {});
    // One job reserves 114 micro-USD: (10 + 8 + 32) prompt tokens at 1 USD/M and 32
    // completion tokens at 2 USD/M.
    s.ledger()
        .seed_api_key("sk-small", "dave", PrivacyClass::P0, 150)
        .unwrap();
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let s1 = s.clone();
    let first = tokio::spawn(async move { chat(&s1, "sk-small", body(false)).await });
    let job = p.next_job().await;
    assert_eq!(reserved_of(&s, "sk-small"), 114);

    let r = chat(&s, "sk-small", body(false)).await;
    assert_eq!(r.status(), StatusCode::PAYMENT_REQUIRED);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["error"]["code"], "insufficient_credit");
    p.assert_idle();

    p.chunk(&job, 0, "ok", true);
    p.done(&job, 5, 1);
    assert_eq!(first.await.unwrap().status(), StatusCode::OK);
    // 5 prompt tokens and 1 completion token cost 7 micro-USD.
    assert_eq!(balance_of(&s, "sk-small"), 143);
    assert_eq!(reserved_of(&s, "sk-small"), 0);

    let serve = tokio::spawn(async move { p.serve(&["again"]).await });
    assert_eq!(
        chat(&s, "sk-small", body(false)).await.status(),
        StatusCode::OK
    );
    serve.await.unwrap();
}

#[test]
fn a_reservation_dropped_while_the_ledger_task_waits_gives_its_credit_back() {
    use futures_util::FutureExt as _;

    // One blocking thread, so the ledger tasks run one after another in the order queued.
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let s = state(|_| {});
        let key_hash = crate::ledger_store::KeyHash::of_token(TOKEN);
        // Hold the only blocking thread, so the reservation task waits in the queue.
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = gate.recv();
        });
        let mut acquire = Box::pin(crate::api::Reservation::acquire_for(&s, &key_hash, 1_000));
        // One poll queues the reservation task. Then the request goes away.
        assert!(acquire.as_mut().now_or_never().is_none());
        drop(acquire);
        open.send(()).unwrap();
        blocker.await.unwrap();
        // This task runs after the reservation task, which has then reserved and released.
        tokio::task::spawn_blocking(|| {}).await.unwrap();
        assert_eq!(reserved_of(&s, TOKEN), 0);
        assert_eq!(balance(&s), CREDIT);
    });
}

#[tokio::test]
async fn a_failed_job_releases_its_whole_reservation() {
    let s = state(|_| {});
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let serve = tokio::spawn(async move {
        let job = p.next_job().await;
        p.fail(&job, JobFailedReason::RunFailed);
    });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    serve.await.unwrap();
    wait_unreserved(&s, TOKEN).await;
    assert_eq!(balance(&s), CREDIT);
}

#[tokio::test]
async fn a_request_without_max_tokens_reserves_the_byte_bound() {
    let s = state(|c| c.max_response_bytes = 1000);
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let s1 = s.clone();
    let mut b = body(false);
    b.as_object_mut().unwrap().remove("max_tokens");
    let request = tokio::spawn(async move { chat(&s1, TOKEN, b).await });
    let job = p.next_job().await;
    // 50 prompt tokens at 1 USD/M and 1000 + 4 completion tokens at 2 USD/M.
    assert_eq!(reserved_of(&s, TOKEN), 50 + 2008);
    p.chunk(&job, 0, "ok", true);
    p.done(&job, 5, 1);
    assert_eq!(request.await.unwrap().status(), StatusCode::OK);
    assert_eq!(reserved_of(&s, TOKEN), 0);
}

#[tokio::test]
async fn the_cancel_grace_is_not_extended_by_later_chunks() {
    let s = state(|c| c.cancel_grace = Duration::from_millis(300));
    let mut p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let addr = p.address();
    let r = {
        let s1 = s.clone();
        let request = tokio::spawn(async move { chat(&s1, TOKEN, body(true)).await });
        let job = p.next_job().await;
        p.chunk(&job, 0, "partial", false);
        let r = request.await.unwrap();
        (r, job)
    };
    let (r, job) = r;
    let mut stream = r.into_body().into_data_stream();
    stream.next().await.unwrap().unwrap();
    drop(stream);
    p.expect_cancel(&job).await;
    let cancelled_at = tokio::time::Instant::now();
    // The provider keeps streaming after the cancel and never ends the job.
    for seq in 1..=15u64 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.chunk(&job, seq, "", false);
        if s.hub().jobs_in_flight() == 0 {
            break;
        }
    }
    assert_eq!(s.hub().jobs_in_flight(), 0, "the grace period was extended");
    assert!(cancelled_at.elapsed() < Duration::from_millis(1200));
    assert!(s.hub().is_cooling_down(&addr));
    wait_unreserved(&s, TOKEN).await;
}

#[tokio::test]
async fn an_empty_chunk_before_a_retryable_failure_still_retries() {
    let s = state(|_| {});
    let mut fast = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(5000.0, 500.0));
    let mut slow = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(50.0, 5.0));
    let fast_task = tokio::spawn(async move {
        let job = fast.next_job().await;
        fast.chunk(&job, 0, "", false);
        fast.fail(&job, JobFailedReason::AtCapacity);
    });
    let slow_task = tokio::spawn(async move { slow.serve(&["moved"]).await });
    let r = chat(&s, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = serde_json::from_str(&read(r).await).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "moved");
    fast_task.await.unwrap();
    slow_task.await.unwrap();
}

#[tokio::test]
async fn health_and_models_report_live_capacity() {
    let s = state(|_| {});
    let v = healthz(State(s.clone())).await.0;
    assert_eq!(
        v,
        json!({"status": "ok", "providers_online": 0, "models": []})
    );
    let v = models(State(s.clone())).await.0;
    assert_eq!(v["data"][0]["flotilla_privacy_classes"], json!([]));
    // A session that claims P1 is accepted at P0 only.
    let _high = FakeProvider::attach(&s, key(1), PrivacyClass::P1, profile(500.0, 50.0));
    let v = healthz(State(s.clone())).await.0;
    assert_eq!(v["providers_online"], 1);
    assert_eq!(v["models"], json!([MODEL]));
    let v = models(State(s.clone())).await.0;
    assert_eq!(v["data"][0]["flotilla_privacy_classes"], json!(["p0"]));
}

#[tokio::test]
async fn refuses_bad_keys_and_unpriced_models() {
    let s = state(|_| {});
    s.ledger()
        .seed_api_key("sk-broke", "bob", PrivacyClass::P0, 0)
        .unwrap();
    let _p = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    assert_eq!(
        chat(&s, "sk-nope", body(false)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        chat(&s, "sk-broke", body(false)).await.status(),
        StatusCode::PAYMENT_REQUIRED
    );
    let mut b = body(false);
    b["model"] = json!("unpriced");
    assert_eq!(chat(&s, TOKEN, b).await.status(), StatusCode::NOT_FOUND);
    let r = match chat_completions(State(s.clone()), HeaderMap::new(), Bytes::new()).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_p1_key_default_is_never_served_in_plaintext() {
    let s = state(|_| {});
    s.ledger()
        .seed_api_key("sk-p1", "carol", PrivacyClass::P1, CREDIT)
        .unwrap();
    let mut p0 = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    // A provider that claims P1 is still held to P0.
    let mut p1 = FakeProvider::attach(&s, key(2), PrivacyClass::P1, profile(500.0, 50.0));
    for b in [body(false), body(true)] {
        let r = chat(&s, "sk-p1", b).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r.headers().get("x-flotilla-privacy-class").is_none());
        let v: Value = serde_json::from_str(&read(r).await).unwrap();
        assert_eq!(v["error"]["eligible_classes"], json!(["p0"]));
    }
    p0.assert_idle();
    p1.assert_idle();
    assert_eq!(reserved_of(&s, "sk-p1"), 0);
}

#[tokio::test]
async fn the_receipt_endpoint_checks_its_argument() {
    let s = state(|_| {});
    assert_eq!(get_receipt(&s, "0x12").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        get_receipt(&s, &format_hex(&[0u8; 32])).await.0,
        StatusCode::NOT_FOUND
    );
}

async fn get_epoch(state: &CoordinatorState, epoch_text: &str) -> (StatusCode, Value) {
    let r = match epoch(State(state.clone()), Path(epoch_text.to_owned())).await {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    };
    let status = r.status();
    (status, serde_json::from_str(&read(r).await).unwrap())
}

/// Runs one non-streaming job on `p` and returns its receipt.
async fn run_job(state: &CoordinatorState, mut p: FakeProvider) -> (Receipt, FakeProvider) {
    let serve = tokio::spawn(async move {
        let receipt = p.serve(&["Hel", "lo"]).await;
        (receipt, p)
    });
    let r = chat(state, TOKEN, body(false)).await;
    assert_eq!(r.status(), StatusCode::OK);
    serve.await.unwrap()
}

fn object_keys(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

#[tokio::test]
async fn the_epoch_endpoint_reports_the_receipt_root_and_the_cumulative_payouts() {
    use flotilla_protocol::ledger::{MerkleTree, PayoutLeaf, PayoutTree};

    let fee_address: Address = [0xfe; 20];
    let s = state(|c| {
        c.fee_address = fee_address;
        c.verifying_contract = [0x33; 20];
        // One long epoch, so both jobs land in the same one.
        c.epoch_length_secs = 1 << 40;
    });
    let a = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let (first, a) = run_job(&s, a).await;
    let (second, a) = run_job(&s, a).await;
    assert_eq!(first.epoch, second.epoch);
    let epoch_number = first.epoch;

    let (status, v) = get_epoch(&s, &epoch_number.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let mut expected_keys = vec![
        "epoch",
        "receipt_count",
        "receipt_root",
        "cumulative_payout_root",
        "cumulative_leaf_count",
        "cumulative_total",
        "fee_address",
        "coordinator",
        "chain_id",
        "verifying_contract",
    ];
    expected_keys.sort_unstable();
    assert_eq!(object_keys(&v), expected_keys);

    let mut hashes = vec![first.struct_hash(), second.struct_hash()];
    hashes.sort_unstable();
    assert_eq!(v["epoch"], epoch_number);
    assert_eq!(v["receipt_count"], 2);
    assert_eq!(
        v["receipt_root"],
        format_hex(&MerkleTree::from_leaves(&hashes).root())
    );
    // Each job: 5 prompt tokens and 2 generated tokens cost 9 micro-USD. The 10% fee rounds
    // down to 0, so the provider earns all 9 and the fee address has no leaf.
    let tree = PayoutTree::build([PayoutLeaf {
        account: a.address(),
        cumulative_amount: 18,
    }])
    .unwrap();
    assert_eq!(v["cumulative_payout_root"], format_hex(&tree.root()));
    assert_eq!(v["cumulative_leaf_count"], 1);
    assert_eq!(v["cumulative_total"], "18");
    assert_eq!(v["fee_address"], format_hex(&fee_address));
    assert_eq!(v["coordinator"], format_hex(&s.coordinator_address()));
    assert_eq!(v["chain_id"], 137);
    assert_eq!(v["verifying_contract"], format_hex(&[0x33u8; 20]));
    assert_eq!(balance(&s), CREDIT - 18);

    let summary = s.ledger().epoch_summary(epoch_number, fee_address).unwrap();
    assert_eq!(v["receipt_root"], format_hex(&summary.receipt_root));
    assert_eq!(
        v["cumulative_payout_root"],
        format_hex(&summary.cumulative_payout_root)
    );

    // A later epoch with no receipt answers 200 with the empty receipt root and the same
    // cumulative payouts.
    let (status, later) = get_epoch(&s, &(epoch_number + 1).to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(later["epoch"], epoch_number + 1);
    assert_eq!(later["receipt_count"], 0);
    assert_eq!(
        later["receipt_root"],
        format_hex(&flotilla_protocol::ledger::empty_root())
    );
    assert_eq!(later["cumulative_payout_root"], v["cumulative_payout_root"]);
    assert_eq!(later["cumulative_total"], "18");
}

#[tokio::test]
async fn the_epoch_endpoint_pays_fees_to_the_fee_address_and_merges_it_with_a_provider() {
    use flotilla_protocol::ledger::{PayoutLeaf, PayoutTree};

    // The whole amount is the fee, and the fee address is the provider itself.
    let provider = key(1);
    let fee_address = provider.address();
    let s = state(|c| {
        c.fee_bps = 5000;
        c.holdback_bps = 0;
        c.fee_address = fee_address;
        c.epoch_length_secs = 1 << 40;
    });
    let a = FakeProvider::attach(&s, provider, PrivacyClass::P0, profile(500.0, 50.0));
    let (first, a) = run_job(&s, a).await;
    run_job(&s, a).await;

    let (status, v) = get_epoch(&s, &first.epoch.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    // Each job costs 9: fee 4, credit 5. One leaf holds both parts of both jobs.
    let tree = PayoutTree::build([PayoutLeaf {
        account: fee_address,
        cumulative_amount: 18,
    }])
    .unwrap();
    assert_eq!(v["cumulative_leaf_count"], 1);
    assert_eq!(v["cumulative_total"], "18");
    assert_eq!(v["cumulative_payout_root"], format_hex(&tree.root()));

    // The same ledger with no fee address pays out the credits only.
    let credits = s.ledger().epoch_summary(first.epoch, [0u8; 20]).unwrap();
    assert_eq!(credits.cumulative_total, 10);
    // A separate fee address has its own leaf.
    let split = s.ledger().epoch_summary(first.epoch, [0xfe; 20]).unwrap();
    assert_eq!(split.cumulative_leaf_count, 2);
    assert_eq!(split.cumulative_total, 18);
}

#[tokio::test]
async fn the_epoch_endpoint_answers_an_empty_ledger_with_both_empty_roots() {
    let s = state(|_| {});
    for text in ["0", "7", "18446744073709551615"] {
        let (status, v) = get_epoch(&s, text).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(v["epoch"].to_string(), text);
        assert_eq!(v["receipt_count"], 0);
        assert_eq!(
            v["receipt_root"],
            format_hex(&flotilla_protocol::ledger::empty_root())
        );
        assert_eq!(
            v["cumulative_payout_root"],
            format_hex(&flotilla_protocol::ledger::empty_payout_root())
        );
        assert_eq!(v["cumulative_leaf_count"], 0);
        assert_eq!(v["cumulative_total"], "0");
        assert_eq!(v["fee_address"], format_hex(&[0u8; 20]));
    }
}

#[tokio::test]
async fn the_epoch_endpoint_checks_its_argument() {
    let s = state(|_| {});
    for bad in [
        "",
        "abc",
        "-1",
        "+1",
        "1.0",
        " 1",
        "0x1",
        "18446744073709551616",
    ] {
        let (status, v) = get_epoch(&s, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        assert_eq!(v["error"]["code"], "invalid_epoch");
    }
}

#[tokio::test]
async fn the_epoch_endpoint_and_the_bundle_agree() {
    use crate::bundler::{export_epoch_bundle, EpochManifest, MANIFEST_FILE, RECEIPTS_FILE};

    let fee_address: Address = [0xfe; 20];
    let s = state(|c| {
        c.fee_bps = 5000;
        c.fee_address = fee_address;
        c.epoch_length_secs = 1 << 40;
    });
    let a = FakeProvider::attach(&s, key(1), PrivacyClass::P0, profile(500.0, 50.0));
    let (first, a) = run_job(&s, a).await;
    drop(a);
    let b = FakeProvider::attach(&s, key(2), PrivacyClass::P0, profile(500.0, 50.0));
    run_job(&s, b).await;

    let dir = tempfile::tempdir().unwrap();
    let manifest = export_epoch_bundle(
        s.ledger(),
        &s.domain(),
        s.coordinator_address(),
        fee_address,
        first.epoch,
        dir.path(),
    )
    .unwrap();
    let epoch_dir = dir.path().join(first.epoch.to_string());
    let on_disk: EpochManifest =
        serde_json::from_str(&std::fs::read_to_string(epoch_dir.join(MANIFEST_FILE)).unwrap())
            .unwrap();
    assert_eq!(on_disk, manifest);
    let lines = std::fs::read_to_string(epoch_dir.join(RECEIPTS_FILE)).unwrap();
    assert_eq!(lines.lines().count(), 2);

    let (_, v) = get_epoch(&s, &first.epoch.to_string()).await;
    let manifest = serde_json::to_value(&manifest).unwrap();
    for field in object_keys(&v) {
        assert_eq!(v[field], manifest[field], "{field}");
    }
    assert_eq!(v["cumulative_leaf_count"], 3);
    assert_eq!(v["cumulative_total"], "18");
}
