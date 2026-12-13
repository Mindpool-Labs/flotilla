//! Cross-crate end-to-end test of the P1 operator-blind rail:
//! a real `flotilla-coordinator` with a pinned `AttestationPolicy`, a real `flotilla-agent`
//! backed by a loopback OpenAI-compatible mock engine and real ephemeral P-384 SEV-SNP + SPDM
//! attestation bundles, and an independent consumer that verifies the hardware attestation
//! chains itself before HPKE-sealing prompts and decrypting ChaCha20-Poly1305 response chunks.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use flotilla_agent::{
    run_agent, AgentConfig, OpenAiHttpBackend, OwnerPolicy, SealedChunkPlaintext,
    TestPkiAttestationSource,
};
use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::attestation::{verify_p1_attestation, AttestationBundle, P1Binding};
use flotilla_protocol::crypto::{verify_dual_signed_receipt, SigningKey};
use flotilla_protocol::eip712::Receipt;
use flotilla_protocol::ledger::ModelPrice;
use flotilla_protocol::seal::{
    seal_request, sealed_chunk_aad, sealed_request_aad, Ephemeral, ResponseKey,
};
use flotilla_protocol::types::{format_hex, parse_hex_fixed, ModelId, PrivacyClass};
use flotilla_protocol::wire::{SealedChunkWire, SealedRequestWire};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const MODEL: &str = "llama3";
const BEARER: &str = "p1-consumer-bearer-key";
const SECRET_PROMPT: &str = "TOP-SECRET-OPERATOR-BLIND-PROMPT-98765";
const SECRET_REPLY_PARTS: &[&str] = &["CONFIDENTIAL-", "OPERATOR-BLIND-", "SECRET-TOKEN-99421"];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Clone)]
struct MockEngineState {
    requests_seen: Arc<AtomicUsize>,
    saw_secret_prompt: Arc<AtomicUsize>,
}

async fn mock_models() -> Json<Value> {
    Json(json!({
        "object": "list",
        "data": [{ "id": MODEL, "n_ctx": 8192 }]
    }))
}

async fn mock_chat(
    State(state): State<MockEngineState>,
    Json(body): Json<Value>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    state.requests_seen.fetch_add(1, Ordering::SeqCst);
    if body.to_string().contains(SECRET_PROMPT) {
        state.saw_secret_prompt.fetch_add(1, Ordering::SeqCst);
    }
    let (tx, rx) = mpsc::channel::<Result<Event, std::convert::Infallible>>(16);
    tokio::spawn(async move {
        for (i, part) in SECRET_REPLY_PARTS.iter().enumerate() {
            let is_last = i + 1 == SECRET_REPLY_PARTS.len();
            let finish = if is_last { json!("stop") } else { Value::Null };
            let payload = json!({
                "id": "mock-p1",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "content": part },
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
        }
        let usage = json!({
            "id": "mock-p1",
            "object": "chat.completion.chunk",
            "choices": [],
            "usage": { "prompt_tokens": 18, "completion_tokens": 6 }
        });
        let _ = tx.send(Ok(Event::default().data(usage.to_string()))).await;
        let _ = tx.send(Ok(Event::default().data("[DONE]"))).await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_agent_and_coordinator_serve_sealed_p1_without_plaintext_exposure() {
    let now = unix_now();
    let source = Arc::new(TestPkiAttestationSource::new(now));
    let mut policy = source.policy().clone();
    policy.amd_crl_coverage = flotilla_protocol::CrlCoverage::IntermediatesOnly;
    policy.amd_crls.push(source.amd_crl(None));
    let mut revoked = policy.clone();
    revoked.amd_crls.push(source.amd_crl(Some(2)));

    let cfg = CoordinatorConfig {
        chain_id: 137,
        verifying_contract: [0x42; 20],
        fee_bps: 500,
        holdback_bps: 1000,
        prices: vec![ModelPrice {
            model_id: ModelId::new(MODEL).unwrap(),
            input_micro_usd_per_million: 1_000_000,
            output_micro_usd_per_million: 2_000_000,
        }],
        heartbeat_interval_secs: 5,
        prefill_timeout: Duration::from_secs(10),
        inter_chunk_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_secs(3),
        max_accepted_class: PrivacyClass::P1,
        attestation_policy: Some(policy.clone()),
        ..CoordinatorConfig::default()
    };

    let coord_key = SigningKey::from_bytes(&[0x11; 32]).unwrap();
    let coord_addr = coord_key.address();
    let domain = flotilla_protocol::Eip712Domain {
        chain_id: 137,
        verifying_contract: [0x42; 20],
    };
    let ledger = LedgerStore::open_in_memory().unwrap();
    ledger
        .seed_api_key(BEARER, "p1-consumer", PrivacyClass::P1, 50_000_000)
        .unwrap();
    let state = CoordinatorState::new(cfg, coord_key, ledger).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let coord_shutdown = CancellationToken::new();
    let server_state = state.clone();
    let server_shutdown = coord_shutdown.clone();
    tokio::spawn(async move {
        let _ = run_server(listener, server_state, server_shutdown.cancelled_owned()).await;
    });
    let base_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}/ws/provider");

    // Start local mock engine + real P1 flotilla-agent.
    let engine_state = MockEngineState {
        requests_seen: Arc::new(AtomicUsize::new(0)),
        saw_secret_prompt: Arc::new(AtomicUsize::new(0)),
    };
    let engine_url = start_mock_engine(engine_state.clone()).await;

    let provider_key = Arc::new(SigningKey::from_bytes(&[0x22; 32]).unwrap());
    let provider_addr = provider_key.address();
    let owner_policy = OwnerPolicy::new(2)
        .unwrap()
        .with_allowed_class(PrivacyClass::P1)
        .unwrap();
    let mut agent_cfg = AgentConfig::new(&ws_url, owner_policy);
    agent_cfg.expected_coordinator = Some(coord_addr);
    agent_cfg.expected_chain_id = Some(137);
    agent_cfg.attestation = Some(source);

    let agent_shutdown = CancellationToken::new();
    let backend = Arc::new(
        OpenAiHttpBackend::new(&engine_url)
            .unwrap()
            .with_usage_request(true),
    );
    let agent_task = tokio::spawn(run_agent(
        agent_cfg,
        provider_key,
        backend,
        agent_shutdown.clone(),
    ));

    // Wait for the P1 provider to register and appear in /v1/sealed/providers.
    let http = reqwest::Client::new();
    let providers_resp: Value = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let resp = http
                .get(format!("{base_url}/v1/sealed/providers?model={MODEL}"))
                .send()
                .await
                .unwrap();
            if resp.status() == reqwest::StatusCode::OK {
                break resp.json().await.unwrap();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for attested P1 provider"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    let entry = &providers_resp["data"][0];
    let listed_provider: [u8; 20] = parse_hex_fixed(entry["provider"].as_str().unwrap()).unwrap();
    let session_id: [u8; 32] = parse_hex_fixed(entry["session_id"].as_str().unwrap()).unwrap();
    let session_nonce: [u8; 32] =
        parse_hex_fixed(entry["session_nonce"].as_str().unwrap()).unwrap();
    let hpke_pubkey: [u8; 32] = parse_hex_fixed(entry["hpke_pubkey"].as_str().unwrap()).unwrap();
    let attestation: AttestationBundle =
        serde_json::from_value(entry["attestation"].clone()).unwrap();
    assert_eq!(listed_provider, provider_addr);

    // Consumer independently verifies AMD + NVIDIA cert chains and binding against pinned policy.
    let verified = verify_p1_attestation(
        &attestation,
        &policy,
        &P1Binding {
            xwing_pubkey_hash: Some(flotilla_protocol::sha256(
                &flotilla_protocol::parse_hex_vec(entry["xwing_pubkey"].as_str().unwrap()).unwrap(),
            )),
            provider: listed_provider,
            hpke_pubkey,
            session_id,
            session_nonce,
        },
        unix_now(),
    )
    .expect("consumer verifies hardware attestation bundle independently");
    assert_eq!(verified.gpu_evidence_hash, verified.gpu.evidence_hash);

    let model_id = ModelId::new(MODEL).unwrap();

    // 1. Non-streaming sealed P1 completion.
    let job_id_1 = "sealed-e2e-1";
    let plaintext_req = json!({
        "messages": [{ "role": "user", "content": SECRET_PROMPT }],
        "max_tokens": 64
    });
    let req_aad = sealed_request_aad(&listed_provider, &session_id, job_id_1, &model_id);
    let chunk_aad = sealed_chunk_aad(&listed_provider, &session_id, job_id_1, &model_id);
    let (sealed_req, sender_ctx) = seal_request(
        Ephemeral::from_keying_material(&[0x55; 32]),
        &hpke_pubkey,
        &req_aad,
        plaintext_req.to_string().as_bytes(),
    )
    .unwrap();
    let wire_req = SealedRequestWire::from_sealed(&sealed_req);
    let http_body = json!({
        "model": MODEL,
        "provider": format_hex(&listed_provider),
        "session_id": format_hex(&session_id),
        "job_id": job_id_1,
        "max_tokens": 64,
        "stream": false,
        "sealed_request": wire_req
    });
    let raw_req = http_body.to_string();
    assert!(
        !raw_req.contains(SECRET_PROMPT),
        "HTTP request body must never contain secret prompt plaintext"
    );

    let resp = http
        .post(format!("{base_url}/v1/sealed/chat/completions"))
        .bearer_auth(BEARER)
        .header("content-type", "application/json")
        .body(raw_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw_resp = resp.text().await.unwrap();
    for secret_part in SECRET_REPLY_PARTS {
        assert!(
            !raw_resp.contains(secret_part),
            "HTTP response body must never contain plaintext reply"
        );
    }

    let completion: Value = serde_json::from_str(&raw_resp).unwrap();
    let chunks = completion["chunks"].as_array().unwrap();
    assert!(!chunks.is_empty());

    let mut response_key: Option<ResponseKey> = None;
    let mut ctx_opt = Some(sender_ctx);
    let mut recovered = String::new();
    let mut saw_finish = None;
    for chunk_val in chunks {
        let seq = chunk_val["seq"].as_u64().unwrap();
        let last = chunk_val["last"].as_bool().unwrap();
        let wire_chunk: SealedChunkWire =
            serde_json::from_value(chunk_val["sealed_chunk"].clone()).unwrap();
        if seq == 0 {
            let salt = wire_chunk.salt.expect("chunk 0 carries response salt");
            response_key = Some(ctx_opt.take().unwrap().response_key(salt));
        } else {
            assert!(wire_chunk.salt.is_none());
        }
        let sealed_chunk = wire_chunk.to_sealed(seq, last).unwrap();
        let plain_bytes = response_key
            .as_mut()
            .unwrap()
            .open_chunk_bound(&sealed_chunk, &chunk_aad)
            .unwrap();
        let decoded: SealedChunkPlaintext = serde_json::from_slice(&plain_bytes).unwrap();
        recovered.push_str(&decoded.delta);
        if decoded.finish_reason.is_some() {
            saw_finish = decoded.finish_reason;
        }
    }
    assert_eq!(recovered, SECRET_REPLY_PARTS.concat());
    assert_eq!(saw_finish.as_deref(), Some("stop"));
    assert_eq!(engine_state.saw_secret_prompt.load(Ordering::SeqCst), 1);

    // Verify dual-signed P1 receipt persisted in SQLite and served at /v1/receipts/{job_hash}.
    let job_hash_hex = completion["job_hash"].as_str().unwrap();
    let receipt_resp: Value = http
        .get(format!("{base_url}/v1/receipts/{job_hash_hex}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let receipt: Receipt = serde_json::from_value(receipt_resp["receipt"].clone()).unwrap();
    assert_eq!(receipt.privacy_class, PrivacyClass::P1);
    assert_eq!(receipt.provider, provider_addr);
    assert_eq!(receipt.coordinator, coord_addr);
    let provider_sig = hex::decode(
        receipt_resp["provider_signature"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    let coord_sig = hex::decode(
        receipt_resp["coordinator_signature"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    verify_dual_signed_receipt(&domain, &receipt, &provider_sig, &coord_sig).unwrap();

    // 2. Sealed plaintext carrying a "model" field is rejected by the agent (PlaintextCarriesModel)
    //    and never reaches the inference engine.
    let job_id_2 = "sealed-e2e-bad-model";
    let bad_plaintext = json!({
        "model": "expensive-other-model",
        "messages": [{ "role": "user", "content": "hi" }],
        "max_tokens": 16
    });
    let req_aad_2 = sealed_request_aad(&listed_provider, &session_id, job_id_2, &model_id);
    let (bad_sealed, _) = seal_request(
        Ephemeral::from_keying_material(&[0x66; 32]),
        &hpke_pubkey,
        &req_aad_2,
        bad_plaintext.to_string().as_bytes(),
    )
    .unwrap();
    let bad_resp = http
        .post(format!("{base_url}/v1/sealed/chat/completions"))
        .bearer_auth(BEARER)
        .json(&json!({
            "model": MODEL,
            "provider": format_hex(&listed_provider),
            "session_id": format_hex(&session_id),
            "job_id": job_id_2,
            "max_tokens": 16,
            "stream": false,
            "sealed_request": SealedRequestWire::from_sealed(&bad_sealed)
        }))
        .send()
        .await
        .unwrap();
    assert!(!bad_resp.status().is_success());
    let bad_body: Value = bad_resp.json().await.unwrap();
    assert!(
        bad_body.to_string().contains("plaintext_carries_model"),
        "expected plaintext_carries_model error, got: {bad_body}"
    );
    assert_eq!(
        engine_state.requests_seen.load(Ordering::SeqCst),
        1,
        "rejected model-carrying sealed request must never reach the engine"
    );

    // 3. Plaintext /v1/chat/completions refuses P1 even while attested P1 capacity is online.
    let plain_p1 = http
        .post(format!("{base_url}/v1/chat/completions"))
        .bearer_auth(BEARER)
        .json(&json!({
            "model": MODEL,
            "messages": [{ "role": "user", "content": "hi" }],
            "flotilla_privacy_class": "p1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_p1.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    use flotilla_client::{proxy_router, ClientError, FlotillaPrivateClient};
    let chat = json!({"model":MODEL,"messages":[{"role":"user","content":SECRET_PROMPT}],"max_tokens":64,"stream":true});
    let denied = FlotillaPrivateClient::new(&base_url, BEARER.into(), revoked).unwrap();
    assert!(
        matches!(denied.create(chat.clone()).await,Err(ClientError::Attestation(e)) if e.contains("revoked"))
    );
    assert_eq!(engine_state.requests_seen.load(Ordering::SeqCst), 1);
    for pq in [true, false] {
        let mut client =
            FlotillaPrivateClient::new(&base_url, BEARER.into(), policy.clone()).unwrap();
        assert!(client.require_post_quantum);
        client.require_post_quantum = pq;
        if pq {
            client.padding_profile = flotilla_protocol::PaddingProfile::Strict;
        }
        let result = client.create(chat.clone()).await.unwrap();
        assert_eq!(
            result["choices"][0]["message"]["content"],
            SECRET_REPLY_PARTS.concat()
        );
        let url = serve_proxy(client).await;
        let response = http
            .post(url)
            .bearer_auth("local-test")
            .json(&chat)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        let sse = response.text().await.unwrap();
        assert!(sse.contains("[DONE]"), "{sse}");
        for part in SECRET_REPLY_PARTS {
            assert!(sse.contains(part))
        }
    }
    // A hostile relay forwards the real first ciphertext and strips the terminal chunk.
    let upstream = base_url.clone();
    let relay = Router::new()
        .route(
            "/v1/sealed/providers",
            get(move || async move { Json(providers_resp) }),
        )
        .route(
            "/v1/sealed/chat/completions",
            post(move |Json(body): Json<Value>| async move {
                let data = reqwest::Client::new()
                    .post(format!("{upstream}/v1/sealed/chat/completions"))
                    .bearer_auth(BEARER)
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                let first = data
                    .lines()
                    .find(|v| v.contains("flotilla.sealed.chunk"))
                    .unwrap();
                format!("{first}\n\n")
            }),
        );
    let relay_url = serve_router(relay).await;
    let client = FlotillaPrivateClient::new(&relay_url, BEARER.into(), policy).unwrap();
    assert!(matches!(
        client.create(chat.clone()).await,
        Err(ClientError::TruncatedStream)
    ));
    let response = http
        .post(serve_proxy(client).await)
        .bearer_auth("local-test")
        .json(&chat)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        response.contains("TruncatedStream") && !response.contains("[DONE]"),
        "{response}"
    );
    async fn serve_proxy(client: FlotillaPrivateClient) -> String {
        format!(
            "{}/v1/chat/completions",
            serve_router(proxy_router(client, "local-test".into())).await
        )
    }
    async fn serve_router(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }
    agent_shutdown.cancel();
    coord_shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
}
