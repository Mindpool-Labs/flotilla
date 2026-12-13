//! Cross-crate end-to-end tests driving a real `flotilla-coordinator`, real `flotilla-agent`
//! instances, and a loopback OpenAI-compatible mock inference server over TCP.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use flotilla_agent::{
    run_agent, AgentConfig, BackendError, BackendEvent, BackendRequest, BackendUsage,
    InferenceBackend, OpenAiHttpBackend, OwnerPolicy,
};
use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::crypto::{verify_dual_signed_receipt, SigningKey};
use flotilla_protocol::eip712::Receipt;
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::types::{format_hex, parse_hex_fixed, ModelId, PrivacyClass};
use flotilla_protocol::wire::{JobFailedReason, ModelSpec};
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct MockEngineState {
    model_id: String,
    chunks: Vec<String>,
    delay_per_chunk: Duration,
    requests_seen: Arc<AtomicUsize>,
    first_chunk_sent: Arc<Notify>,
}

async fn mock_models(State(state): State<MockEngineState>) -> Json<Value> {
    Json(json!({
        "object": "list",
        "data": [{ "id": state.model_id, "n_ctx": 8192 }]
    }))
}

async fn mock_chat(
    State(state): State<MockEngineState>,
    Json(_body): Json<Value>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    state.requests_seen.fetch_add(1, Ordering::SeqCst);
    let stream = async_stream(state);
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn async_stream(
    state: MockEngineState,
) -> impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>> {
    let (tx, rx) = mpsc::channel::<Result<Event, std::convert::Infallible>>(16);
    tokio::spawn(async move {
        let total_chunks = state.chunks.len();
        for (i, text) in state.chunks.iter().enumerate() {
            if !state.delay_per_chunk.is_zero() {
                tokio::time::sleep(state.delay_per_chunk).await;
            }
            let is_last = i + 1 == total_chunks;
            let finish = if is_last { json!("stop") } else { Value::Null };
            let payload = json!({
                "id": "mock-cmpl",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "content": text },
                    "finish_reason": finish
                }]
            });
            if tx
                .send(Ok(Event::default().data(payload.to_string())))
                .await
                .is_err()
            {
                return;
            }
            if i == 0 {
                state.first_chunk_sent.notify_waiters();
            }
        }
        let usage_payload = json!({
            "id": "mock-cmpl",
            "object": "chat.completion.chunk",
            "choices": [],
            "usage": {
                "prompt_tokens": 12,
                "completion_tokens": total_chunks as u64
            }
        });
        let _ = tx
            .send(Ok(Event::default().data(usage_payload.to_string())))
            .await;
        let _ = tx.send(Ok(Event::default().data("[DONE]"))).await;
    });
    tokio_stream_from_rx(rx)
}

fn tokio_stream_from_rx<T>(rx: mpsc::Receiver<T>) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

async fn start_mock_engine(state: MockEngineState) -> String {
    let app = Router::new()
        .route("/v1/models", get(mock_models))
        .route("/v1/chat/completions", post(mock_chat))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

struct TestCoordinator {
    base_url: String,
    ws_url: String,
    state: CoordinatorState,
    shutdown: CancellationToken,
}

async fn start_coordinator(model_id: &str) -> TestCoordinator {
    let mut cfg = CoordinatorConfig {
        chain_id: 137,
        verifying_contract: [0x42; 20],
        fee_bps: 500,
        holdback_bps: 1000,
        prices: vec![ModelPrice {
            model_id: ModelId::new(model_id).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 2_000_000,
        }],
        heartbeat_interval_secs: 5,
        prefill_timeout: Duration::from_secs(10),
        inter_chunk_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_secs(3),
        ..CoordinatorConfig::default()
    };
    cfg.default_output_tokens_estimate = 64;

    let key = SigningKey::from_bytes(&[0x11; 32]).unwrap();
    let ledger = LedgerStore::open_in_memory().unwrap();
    ledger
        .seed_api_key(
            "test-bearer-key",
            "consumer-1",
            PrivacyClass::P0,
            50_000_000,
        )
        .unwrap();
    let state = CoordinatorState::new(cfg, key, ledger).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let server_state = state.clone();
    let server_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _ = run_server(listener, server_state, server_shutdown.cancelled_owned()).await;
    });
    TestCoordinator {
        base_url: format!("http://{addr}"),
        ws_url: format!("ws://{addr}/ws/provider"),
        state,
        shutdown,
    }
}

async fn wait_for_providers(state: &CoordinatorState, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if state.hub().providers_online() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for {expected} providers, saw {}",
        state.hub().providers_online()
    );
}

#[tokio::test]
async fn e2e_streaming_non_streaming_p1_gate_and_dual_signed_receipt() {
    let model = "llama3-8b";
    let engine_url = start_mock_engine(MockEngineState {
        model_id: model.into(),
        chunks: vec!["Hello".into(), ", ".into(), "Flotilla!".into()],
        delay_per_chunk: Duration::ZERO,
        requests_seen: Arc::new(AtomicUsize::new(0)),
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    let coord = start_coordinator(model).await;
    let agent_shutdown = CancellationToken::new();
    let provider_key = Arc::new(SigningKey::from_bytes(&[0x22; 32]).unwrap());
    let provider_addr = provider_key.address();
    let backend = Arc::new(
        OpenAiHttpBackend::new(&engine_url)
            .unwrap()
            .with_usage_request(true),
    );
    let mut agent_cfg = AgentConfig::new(&coord.ws_url, OwnerPolicy::new(2).unwrap());
    agent_cfg.expected_coordinator = Some(coord.state.coordinator_address());
    agent_cfg.expected_chain_id = Some(137);
    let agent_task = tokio::spawn(run_agent(
        agent_cfg,
        provider_key,
        backend,
        agent_shutdown.clone(),
    ));

    wait_for_providers(&coord.state, 1).await;

    let http = reqwest::Client::new();

    // 1. Healthz & models reflect connected agent.
    let health: Value = http
        .get(format!("{}/healthz", coord.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["providers_online"], 1);

    let models: Value = http
        .get(format!("{}/v1/models", coord.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models["data"][0]["id"], model);

    // 2. Streaming P0 completion -> SSE chunks + [DONE] + verifiable dual-signed receipt.
    let resp = http
        .post(format!("{}/v1/chat/completions", coord.base_url))
        .bearer_auth("test-bearer-key")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "Say hi"}],
            "max_tokens": 32,
            "stream": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-flotilla-privacy-class"], "p0");
    let job_hash_hex = resp.headers()["x-flotilla-job-hash"]
        .to_str()
        .unwrap()
        .to_owned();
    let sse_body = resp.text().await.unwrap();
    assert!(sse_body.contains("Hello"));
    assert!(sse_body.contains("Flotilla!"));
    assert!(sse_body.contains("data: [DONE]"));

    let receipt_resp: Value = http
        .get(format!("{}/v1/receipts/{job_hash_hex}", coord.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let receipt: Receipt = serde_json::from_value(receipt_resp["receipt"].clone()).unwrap();
    let prov_sig =
        parse_hex_fixed::<65>(receipt_resp["provider_signature"].as_str().unwrap()).unwrap();
    let coord_sig =
        parse_hex_fixed::<65>(receipt_resp["coordinator_signature"].as_str().unwrap()).unwrap();
    verify_dual_signed_receipt(&coord.state.domain(), &receipt, &prov_sig, &coord_sig).unwrap();
    assert_eq!(receipt.provider, provider_addr);
    assert_eq!(receipt.coordinator, coord.state.coordinator_address());
    assert_eq!(receipt.privacy_class, PrivacyClass::P0);
    assert_eq!(receipt.input_tokens, 12);
    assert_eq!(receipt.output_tokens, 3);

    // 3. Non-streaming P0 completion.
    let non_stream = http
        .post(format!("{}/v1/chat/completions", coord.base_url))
        .bearer_auth("test-bearer-key")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "Hello again"}],
            "max_tokens": 32,
            "stream": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_stream.status(), 200);
    let non_stream_hash = non_stream.headers()["x-flotilla-job-hash"]
        .to_str()
        .unwrap()
        .to_owned();
    let json_body: Value = non_stream.json().await.unwrap();
    assert_eq!(
        json_body["choices"][0]["message"]["content"],
        "Hello, Flotilla!"
    );
    assert_eq!(json_body["usage"]["prompt_tokens"], 12);
    assert_eq!(json_body["usage"]["completion_tokens"], 3);

    let stored = coord
        .state
        .ledger()
        .get_receipt_by_job_hash(&parse_hex_fixed::<32>(&non_stream_hash).unwrap())
        .unwrap()
        .expect("non-streaming receipt stored");
    assert_eq!(stored.receipt.output_tokens, 3);

    // Provider balance credited across both completed jobs (12*1 + 3*2 = 18 micro-USD per job -> 36 total;
    // fee 5% = 0 per job (floor(18*500/10000)=0), holdback 10% = 1 per job -> available 17*2 = 34, holdback 2).
    let bal = coord
        .state
        .ledger()
        .get_provider_balance(&provider_addr)
        .unwrap()
        .expect("provider balance recorded");
    assert_eq!(bal.available_micro_usd + bal.holdback_micro_usd, 36);

    // 4. Strict P1 gate — never downgrades to P0.
    let p1_resp = http
        .post(format!("{}/v1/chat/completions", coord.base_url))
        .bearer_auth("test-bearer-key")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "Private prompt"}],
            "flotilla_privacy_class": "p1",
            "stream": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p1_resp.status(), 503);
    let p1_body: Value = p1_resp.json().await.unwrap();
    assert_eq!(p1_body["error"]["code"], "no_eligible_capacity");
    assert_eq!(p1_body["error"]["eligible_classes"], json!(["p0"]));

    agent_shutdown.cancel();
    coord.shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
}

struct AlwaysFailBackend {
    model: ModelId,
    reason: JobFailedReason,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl InferenceBackend for AlwaysFailBackend {
    async fn list_models(&self) -> Result<Vec<ModelSpec>, BackendError> {
        Ok(vec![ModelSpec {
            model_id: self.model.clone(),
            context_window: 8192,
        }])
    }

    async fn run_chat(
        &self,
        _req: BackendRequest,
        _tx: mpsc::Sender<BackendEvent>,
        _cancel: CancellationToken,
    ) -> Result<BackendUsage, BackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(BackendError::new(
            self.reason,
            "synthetic retryable failure",
        ))
    }
}

#[tokio::test]
async fn e2e_retryable_failure_fails_over_to_second_agent() {
    let model = "llama3-8b";
    let engine_url = start_mock_engine(MockEngineState {
        model_id: model.into(),
        chunks: vec!["Recovered".into(), "!".into()],
        delay_per_chunk: Duration::ZERO,
        requests_seen: Arc::new(AtomicUsize::new(0)),
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    let coord = start_coordinator(model).await;
    let shutdown = CancellationToken::new();

    // Agent 1 advertises ultra-fast decode so the ETA scheduler picks it first, then fails AtCapacity.
    let fail_calls = Arc::new(AtomicUsize::new(0));
    let failing_backend = Arc::new(AlwaysFailBackend {
        model: ModelId::new(model).unwrap(),
        reason: JobFailedReason::AtCapacity,
        calls: Arc::clone(&fail_calls),
    });
    let key1 = Arc::new(SigningKey::from_bytes(&[0x31; 32]).unwrap());
    let mut cfg1 = AgentConfig::new(&coord.ws_url, OwnerPolicy::new(2).unwrap());
    cfg1.est_prefill_tps = 10_000.0;
    cfg1.est_decode_tps = 10_000.0;
    let task1 = tokio::spawn(run_agent(cfg1, key1, failing_backend, shutdown.clone()));

    // Agent 2 is slower so it serves as fallback.
    let key2 = Arc::new(SigningKey::from_bytes(&[0x32; 32]).unwrap());
    let addr2 = key2.address();
    let ok_backend = Arc::new(OpenAiHttpBackend::new(&engine_url).unwrap());
    let mut cfg2 = AgentConfig::new(&coord.ws_url, OwnerPolicy::new(2).unwrap());
    cfg2.est_prefill_tps = 100.0;
    cfg2.est_decode_tps = 10.0;
    let task2 = tokio::spawn(run_agent(cfg2, key2, ok_backend, shutdown.clone()));

    wait_for_providers(&coord.state, 2).await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{}/v1/chat/completions", coord.base_url))
        .bearer_auth("test-bearer-key")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "Test failover"}],
            "max_tokens": 32,
            "stream": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let job_hash_hex = resp.headers()["x-flotilla-job-hash"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "Recovered!");
    assert_eq!(fail_calls.load(Ordering::SeqCst), 1);

    let stored = coord
        .state
        .ledger()
        .get_receipt_by_job_hash(&parse_hex_fixed::<32>(&job_hash_hex).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.receipt.provider, addr2);

    shutdown.cancel();
    coord.shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), task1).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), task2).await;
}

#[tokio::test]
async fn e2e_mid_stream_consumer_disconnect_cancels_and_records_short_receipt() {
    let model = "llama3-8b";
    let first_chunk_sent = Arc::new(Notify::new());
    let engine_url = start_mock_engine(MockEngineState {
        model_id: model.into(),
        chunks: (0..20).map(|i| format!("tok{i} ")).collect(),
        delay_per_chunk: Duration::from_millis(80),
        requests_seen: Arc::new(AtomicUsize::new(0)),
        first_chunk_sent: Arc::clone(&first_chunk_sent),
    })
    .await;

    let coord = start_coordinator(model).await;
    let shutdown = CancellationToken::new();
    let provider_key = Arc::new(SigningKey::from_bytes(&[0x44; 32]).unwrap());
    let provider_addr = provider_key.address();
    let backend = Arc::new(OpenAiHttpBackend::new(&engine_url).unwrap());
    let agent_cfg = AgentConfig::new(&coord.ws_url, OwnerPolicy::new(2).unwrap());
    let agent_task = tokio::spawn(run_agent(
        agent_cfg,
        provider_key,
        backend,
        shutdown.clone(),
    ));

    wait_for_providers(&coord.state, 1).await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{}/v1/chat/completions", coord.base_url))
        .bearer_auth("test-bearer-key")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "Count slowly"}],
            "max_tokens": 64,
            "stream": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let job_hash_hex = resp.headers()["x-flotilla-job-hash"]
        .to_str()
        .unwrap()
        .to_owned();
    let job_hash = parse_hex_fixed::<32>(&job_hash_hex).unwrap();

    // Read the first SSE chunk, then immediately drop the HTTP response stream.
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .expect("received first chunk before timeout")
        .expect("stream yielded an item")
        .expect("chunk bytes ok");
    assert!(String::from_utf8_lossy(&first).contains("tok0"));
    drop(stream);

    // Wait for coordinator to cancel the agent and persist the short dual-signed receipt.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let stored = loop {
        if let Some(rec) = coord
            .state
            .ledger()
            .get_receipt_by_job_hash(&job_hash)
            .unwrap()
        {
            break rec;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for partial receipt for {}",
            format_hex(&job_hash)
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(stored.receipt.provider, provider_addr);
    assert!(stored.receipt.output_tokens > 0);
    assert!(
        stored.receipt.output_tokens < 20,
        "expected cancelled short receipt, got {} output tokens",
        stored.receipt.output_tokens
    );

    shutdown.cancel();
    coord.shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
}
