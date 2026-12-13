//! A live end-to-end run of the whole settlement path against a local `anvil` node.
//!
//! ```text
//! consumer ──HTTP──► coordinator ◄──WebSocket── agent ──► mock engine
//!                        │ dual-signed receipts (SQLite ledger)
//!                        ▼
//!                  epoch 0 bundle ──► anchor ──► tampered root ──► watcher ──► guardian veto
//!                                          └──► honest root ──► watcher ──► 24 h ──► claim
//! ```
//!
//! The test needs the `anvil` binary from Foundry and the compiled contracts in
//! `contracts/out/` (`forge build`). It looks for `anvil` in `ANVIL_BIN`, then on `PATH`, then in
//! `$HOME/.foundry/bin`, and fails when none is found. Every chain call goes through native
//! JSON-RPC; the only subprocess is the `anvil` node itself.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use alloy::network::{EthereumWallet, TransactionBuilder as _};
use alloy::primitives::{Address as EvmAddress, Bytes, B256, U256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::SolValue as _;
use axum::extract::State;
use axum::response::sse::{Event, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use flotilla_agent::{run_agent, AgentConfig, OpenAiHttpBackend, OwnerPolicy};
use flotilla_chain::bundle::{
    epoch_dir, read_payout_proofs, DEFAULT_MAX_PROOFS_BYTES, MANIFEST_FILE, PROOFS_FILE,
    RECEIPTS_FILE,
};
use flotilla_chain::{
    find_receipt, recompute, verify_bundle, BundleError, ChainError, FlotillaSettlement,
    PricingPolicy, ReceiptLine, SettlementClient, VerifyParams, WatchConfig, WatchFinding, Watcher,
};
use flotilla_coordinator::bundler::export_epoch_bundle;
use flotilla_coordinator::ledger_store::LedgerStore;
use flotilla_coordinator::{build_router, CoordinatorConfig, CoordinatorState};
use flotilla_protocol::crypto::verify_dual_signed_receipt;
use flotilla_protocol::ledger::{leaf_hash, split_receipt, MerkleTree, ModelPrice};
use flotilla_protocol::{
    format_hex, keccak256, parse_hex_fixed, Address, Bytes32, ModelId, PrivacyClass, SigningKey,
};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

mod mock_usdc {
    #![allow(missing_docs)]
    alloy::sol! {
        #[sol(rpc)]
        contract MockUSDC {
            function mint(address to, uint256 amount) external;
            function balanceOf(address account) external view returns (uint256);
        }
    }
}
use mock_usdc::MockUSDC;

const CHAIN_ID: u64 = 31_337;
const MODEL: &str = "llama3-8b";
const FEE_BPS: u64 = 500;
const HOLDBACK_BPS: u64 = 1_000;
const FEE_ADDRESS: Address = [0xfe; 20];
const API_KEY: &str = "test-bearer-key";
const DAILY_CAP: u64 = 1_000_000_000_000;
const PROMPT_TOKENS: u64 = 12;
const CHUNKS: [&str; 3] = ["Hello", ", ", "Flotilla!"];

fn price() -> ModelPrice {
    ModelPrice {
        model_id: ModelId::new(MODEL).unwrap(),
        input_micro_usd_per_million: 1_000_000_000,
        output_micro_usd_per_million: 2_000_000_000,
    }
}

fn pricing() -> PricingPolicy {
    PricingPolicy::from_model_prices(FEE_BPS, HOLDBACK_BPS, &[price()])
}

/// One account of the run, from a fixed test scalar. The node funds it at start.
struct Account {
    scalar: Bytes32,
    signer: PrivateKeySigner,
}

impl Account {
    fn new(label: &str) -> Self {
        let scalar = keccak256(format!("anvil-e2e-{label}").as_bytes());
        Self {
            scalar,
            signer: PrivateKeySigner::from_bytes(&B256::from(scalar)).unwrap(),
        }
    }

    /// The protocol signing key for the same scalar.
    fn key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.scalar).unwrap()
    }

    fn address(&self) -> Address {
        let address = self.key().address();
        assert_eq!(address, self.signer.address().into_array());
        address
    }
}

/// A running `anvil` node. Dropping it kills and reaps the process, also on a panic.
struct Anvil {
    child: Child,
    url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn anvil_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("ANVIL_BIN") {
        return PathBuf::from(path);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("anvil");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".foundry/bin/anvil");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "anvil was not found: set ANVIL_BIN, put anvil on PATH, or install Foundry into $HOME/.foundry/bin"
    );
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_anvil() -> Anvil {
    let bin = anvil_bin();
    let port = free_port();
    let child = Command::new(&bin)
        .args([
            "--port",
            &port.to_string(),
            "--chain-id",
            &CHAIN_ID.to_string(),
            "--silent",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {}: {e}", bin.display()));
    let mut anvil = Anvil {
        child,
        url: format!("http://127.0.0.1:{port}"),
    };
    let provider = ProviderBuilder::new().connect_http(anvil.url.parse().unwrap());
    for _ in 0..400 {
        if let Some(status) = anvil.child.try_wait().unwrap() {
            panic!("anvil exited early with {status}");
        }
        if matches!(provider.get_chain_id().await, Ok(CHAIN_ID)) {
            return anvil;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("anvil did not answer on {}", anvil.url);
}

fn wallet_provider(url: &str, account: &Account) -> DynProvider {
    ProviderBuilder::new()
        .wallet(EthereumWallet::from(account.signer.clone()))
        .connect_http(url.parse().unwrap())
        .erased()
}

async fn rpc(provider: &DynProvider, method: &'static str, params: Value) {
    let _: Value = provider
        .raw_request(method.into(), params)
        .await
        .unwrap_or_else(|e| panic!("{method}: {e}"));
}

async fn fund(provider: &DynProvider, address: Address) {
    rpc(
        provider,
        "anvil_setBalance",
        json!([EvmAddress::from(address), U256::from(10u128.pow(20))]),
    )
    .await;
}

/// Mines enough blocks that every earlier block is behind the node's finalized tag.
async fn finalize(provider: &DynProvider) {
    rpc(provider, "anvil_mine", json!([U256::from(100u64)])).await;
}

fn creation_code(contract: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/out")
        .join(format!("{contract}.sol"))
        .join(format!("{contract}.json"));
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; run `forge build` in contracts/", path.display()));
    let artifact: Value = serde_json::from_slice(&bytes).unwrap();
    let text = artifact["bytecode"]["object"].as_str().unwrap();
    hex::decode(text.trim_start_matches("0x")).unwrap()
}

async fn deploy(provider: &DynProvider, code: Vec<u8>) -> Address {
    let tx = TransactionRequest::default().with_deploy_code(Bytes::from(code));
    let receipt = provider
        .send_transaction(tx)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status(), "the deployment reverted");
    receipt.contract_address.unwrap().into_array()
}

#[derive(Clone)]
struct MockEngine;

async fn engine_models(State(_): State<MockEngine>) -> Json<Value> {
    Json(json!({ "object": "list", "data": [{ "id": MODEL, "n_ctx": 8192 }] }))
}

async fn engine_chat(
    State(_): State<MockEngine>,
    Json(_body): Json<Value>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let mut events: Vec<Value> = CHUNKS
        .iter()
        .enumerate()
        .map(|(i, text)| {
            json!({
                "id": "mock",
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": { "content": text },
                    "finish_reason": if i + 1 == CHUNKS.len() { json!("stop") } else { Value::Null },
                }]
            })
        })
        .collect();
    events.push(json!({
        "id": "mock",
        "object": "chat.completion.chunk",
        "choices": [],
        "usage": { "prompt_tokens": PROMPT_TOKENS, "completion_tokens": CHUNKS.len() as u64 },
    }));
    let mut data: Vec<String> = events.iter().map(Value::to_string).collect();
    data.push("[DONE]".to_owned());
    Sse::new(futures_util::stream::iter(
        data.into_iter().map(|d| Ok(Event::default().data(d))),
    ))
}

async fn start_engine() -> String {
    let app = Router::new()
        .route("/v1/models", get(engine_models))
        .route("/v1/chat/completions", post(engine_chat))
        .with_state(MockEngine);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

struct Coordinator {
    base_url: String,
    ws_url: String,
    state: CoordinatorState,
    shutdown: CancellationToken,
}

async fn start_coordinator(
    settlement: Address,
    key: SigningKey,
    ledger_path: &Path,
) -> Coordinator {
    let config = CoordinatorConfig {
        chain_id: CHAIN_ID,
        verifying_contract: settlement,
        fee_bps: FEE_BPS,
        fee_address: FEE_ADDRESS,
        holdback_bps: HOLDBACK_BPS,
        prices: vec![price()],
        heartbeat_interval_secs: 5,
        prefill_timeout: Duration::from_secs(10),
        inter_chunk_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_secs(3),
        // One epoch spans all time, so every receipt of the run is in epoch 0.
        epoch_length_secs: u64::MAX,
        default_output_tokens_estimate: 64,
        ..CoordinatorConfig::default()
    };
    let ledger = LedgerStore::open(ledger_path).unwrap();
    ledger
        .seed_api_key(API_KEY, "consumer-1", PrivacyClass::P0, 50_000_000)
        .unwrap();
    let state = CoordinatorState::new(config, key, ledger).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let router = build_router(state.clone());
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    Coordinator {
        base_url: format!("http://{addr}"),
        ws_url: format!("ws://{addr}/ws/provider"),
        state,
        shutdown,
    }
}

async fn wait_for_provider(state: &CoordinatorState) {
    for _ in 0..250 {
        if state.hub().providers_online() >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the agent did not register");
}

async fn complete(http: &reqwest::Client, base_url: &str, prompt: &str) -> Bytes32 {
    let resp = http
        .post(format!("{base_url}/v1/chat/completions"))
        .bearer_auth(API_KEY)
        .json(&json!({
            "model": MODEL,
            "messages": [{ "role": "user", "content": prompt }],
            "max_tokens": 32,
            "stream": false,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let job_hash =
        parse_hex_fixed::<32>(resp.headers()["x-flotilla-job-hash"].to_str().unwrap()).unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], CHUNKS.concat());
    job_hash
}

fn decoded<E: alloy::sol_types::SolError>(result: Result<impl std::fmt::Debug, ChainError>) -> E {
    match result {
        Err(ChainError::Contract(e)) => e
            .as_decoded_error::<E>()
            .unwrap_or_else(|| panic!("expected {}, got {e}", E::SIGNATURE)),
        other => panic!("expected {}, got {other:?}", E::SIGNATURE),
    }
}

fn copy_epoch(from: &Path, to: &Path, epoch: u64) {
    let (src, dst) = (epoch_dir(from, epoch), epoch_dir(to, epoch));
    std::fs::create_dir_all(&dst).unwrap();
    for file in [MANIFEST_FILE, RECEIPTS_FILE, PROOFS_FILE] {
        std::fs::copy(src.join(file), dst.join(file)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_whole_settlement_path_runs_against_a_live_node() {
    // A run that hangs fails instead. Dropping the run on the timeout drops the node guard,
    // which stops the node.
    tokio::time::timeout(Duration::from_secs(300), run())
        .await
        .expect("the end-to-end run finishes within 300 seconds");
}

async fn run() {
    let anvil = start_anvil().await;
    let deployer_account = Account::new("deployer");
    let coordinator_account = Account::new("coordinator");
    let guardian_account = Account::new("guardian");
    let provider_account = Account::new("provider");
    let coordinator = coordinator_account.address();
    let guardian = guardian_account.address();
    let provider = provider_account.address();

    // 2. Fund the accounts and deploy the token and the settlement contract.
    let admin = ProviderBuilder::new()
        .connect_http(anvil.url.parse().unwrap())
        .erased();
    for account in [deployer_account.address(), coordinator, guardian, provider] {
        fund(&admin, account).await;
    }
    let deployer = wallet_provider(&anvil.url, &deployer_account);
    let usdc = deploy(&deployer, creation_code("MockUSDC")).await;
    let mut code = creation_code("FlotillaSettlement");
    code.extend(
        (
            EvmAddress::from(usdc),
            EvmAddress::from(coordinator),
            EvmAddress::from(guardian),
            U256::from(DAILY_CAP),
        )
            .abi_encode_params(),
    );
    let settlement = deploy(&deployer, code).await;

    let coordinator_client = SettlementClient::with_signer(
        &anvil.url,
        settlement,
        CHAIN_ID,
        coordinator_account.signer.clone(),
    )
    .unwrap();
    let guardian_client = SettlementClient::with_signer(
        &anvil.url,
        settlement,
        CHAIN_ID,
        guardian_account.signer.clone(),
    )
    .unwrap();
    let provider_client = SettlementClient::with_signer(
        &anvil.url,
        settlement,
        CHAIN_ID,
        provider_account.signer.clone(),
    )
    .unwrap();
    let reader = SettlementClient::read_only(&anvil.url, settlement, CHAIN_ID).unwrap();
    assert_eq!(reader.get_coordinator().await.unwrap(), coordinator);
    assert_eq!(reader.get_guardian().await.unwrap(), guardian);
    assert_eq!(
        reader.get_domain_separator().await.unwrap(),
        flotilla_protocol::Eip712Domain {
            chain_id: CHAIN_ID,
            verifying_contract: settlement,
        }
        .domain_separator()
    );

    // 3. A coordinator bound to the deployed contract, with a ledger and bundles on disk.
    let dir = tempfile::tempdir().unwrap();
    let bundles_root = dir.path().join("bundles");
    let coord = start_coordinator(
        settlement,
        coordinator_account.key(),
        &dir.path().join("ledger.sqlite3"),
    )
    .await;
    assert_eq!(coord.state.coordinator_address(), coordinator);

    // 4. An agent with the provider key, in front of a mock engine.
    let engine_url = start_engine().await;
    let mut agent_config = AgentConfig::new(&coord.ws_url, OwnerPolicy::new(2).unwrap());
    agent_config.expected_coordinator = Some(coordinator);
    agent_config.expected_chain_id = Some(CHAIN_ID);
    let agent_shutdown = CancellationToken::new();
    let backend = Arc::new(
        OpenAiHttpBackend::new(&engine_url)
            .unwrap()
            .with_usage_request(true),
    );
    let agent = tokio::spawn(run_agent(
        agent_config,
        Arc::new(provider_account.key()),
        backend,
        agent_shutdown.clone(),
    ));
    wait_for_provider(&coord.state).await;

    // 5. Two completions, each with a dual-signed receipt in the ledger.
    let http = reqwest::Client::new();
    let jobs = [
        complete(&http, &coord.base_url, "Say hi").await,
        complete(&http, &coord.base_url, "Say hi again").await,
    ];
    let mut provider_earned = 0u128;
    let mut fees = 0u128;
    for job in &jobs {
        let stored = coord
            .state
            .ledger()
            .get_receipt_by_job_hash(job)
            .unwrap()
            .expect("the receipt is recorded");
        verify_dual_signed_receipt(
            &coord.state.domain(),
            &stored.receipt,
            &stored.provider_signature,
            &stored.coordinator_signature,
        )
        .unwrap();
        assert_eq!(stored.receipt.epoch, 0);
        assert_eq!(stored.receipt.provider, provider);
        assert_eq!(stored.receipt.coordinator, coordinator);
        assert_eq!(stored.receipt.input_tokens, PROMPT_TOKENS);
        assert_eq!(stored.receipt.output_tokens, CHUNKS.len() as u64);
        let split = split_receipt(
            FEE_BPS,
            HOLDBACK_BPS,
            &price(),
            stored.receipt.input_tokens,
            stored.receipt.output_tokens,
        )
        .unwrap();
        assert_eq!(stored.split, split);
        assert!(split.fee > 0 && split.holdback > 0);
        provider_earned += u128::from(split.credit);
        fees += u128::from(split.fee);
    }

    // 6. Export epoch 0 and compare the public epoch summary with the manifest.
    let manifest = export_epoch_bundle(
        coord.state.ledger(),
        &coord.state.domain(),
        coordinator,
        FEE_ADDRESS,
        0,
        &bundles_root,
    )
    .unwrap();
    assert_eq!(manifest.receipt_count, 2);
    assert_eq!(manifest.cumulative_leaf_count, 2);
    assert_eq!(manifest.cumulative_total, provider_earned + fees);
    let summary: Value = http
        .get(format!("{}/v1/epochs/0", coord.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["receipt_root"], format_hex(&manifest.receipt_root));
    assert_eq!(summary["receipt_count"], manifest.receipt_count);
    assert_eq!(
        summary["cumulative_payout_root"],
        format_hex(&manifest.cumulative_payout_root)
    );
    assert_eq!(
        summary["cumulative_leaf_count"],
        manifest.cumulative_leaf_count
    );
    assert_eq!(
        summary["cumulative_total"],
        manifest.cumulative_total.to_string()
    );

    let mut params = VerifyParams::new(CHAIN_ID, settlement, coordinator);
    params.pricing = Some(pricing());
    params.fee_address = Some(FEE_ADDRESS);
    let rebuilt = verify_bundle(&bundles_root, 0, &params).unwrap();
    assert_eq!(rebuilt.target().receipt_root, manifest.receipt_root);
    assert_eq!(
        rebuilt.target().cumulative_payout_root,
        manifest.cumulative_payout_root
    );

    // 7. Anchor epoch 0.
    coordinator_client
        .anchor_epoch(
            0,
            manifest.receipt_root,
            manifest.receipt_count,
            "bundles/0",
        )
        .await
        .unwrap();
    let anchor = reader.get_epoch_anchor(coordinator, 0).await.unwrap();
    assert!(anchor.is_anchored());
    assert_eq!(
        (anchor.receipt_root, anchor.receipt_count),
        (manifest.receipt_root, 2)
    );
    assert!(!reader
        .get_epoch_anchor(coordinator, 1)
        .await
        .unwrap()
        .is_anchored());

    // 8. Each published receipt verifies on chain with its own SHA-256 inclusion proof.
    let lines: Vec<ReceiptLine> =
        std::fs::read_to_string(epoch_dir(&bundles_root, 0).join(RECEIPTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
    let tree = MerkleTree::from_leaf_hashes(
        lines
            .iter()
            .map(|l| leaf_hash(&l.receipt.struct_hash()))
            .collect(),
    );
    assert_eq!(tree.root(), manifest.receipt_root);
    for (index, line) in lines.iter().enumerate() {
        let index = index as u64;
        let proof = tree.proof(index).unwrap();
        let found = find_receipt(&bundles_root, 0, line.receipt.job_hash, &params).unwrap();
        assert_eq!((found.index, &found.siblings), (index, &proof.siblings));
        assert_eq!(
            reader.receipt_struct_hash(&line.receipt).await.unwrap(),
            line.receipt.struct_hash()
        );
        assert!(reader
            .verify_anchored_receipt(
                &line.receipt,
                index,
                &proof.siblings,
                &line.provider_signature,
                &line.coordinator_signature,
            )
            .await
            .unwrap());
    }
    let mut forged = lines[0].receipt.clone();
    forged.output_tokens += 1;
    let _: FlotillaSettlement::InvalidReceiptProof = decoded(
        reader
            .verify_anchored_receipt(
                &forged,
                0,
                &tree.proof(0).unwrap().siblings,
                &lines[0].provider_signature,
                &lines[0].coordinator_signature,
            )
            .await,
    );

    // 9. Back the contract fully.
    let token = MockUSDC::new(EvmAddress::from(usdc), &deployer);
    let minted = token
        .mint(
            EvmAddress::from(settlement),
            U256::from(manifest.cumulative_total),
        )
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(minted.status());

    // 10. A tampered root is found by the credential-free watcher and vetoed by the guardian.
    let honest_root = manifest.cumulative_payout_root;
    let mut tampered_root = honest_root;
    tampered_root[0] ^= 0xff;
    let total = U256::from(manifest.cumulative_total);
    coordinator_client
        .post_payout_root(0, tampered_root, manifest.cumulative_leaf_count, total)
        .await
        .unwrap();
    finalize(&admin).await;

    let watch_config = WatchConfig::new(
        CHAIN_ID,
        settlement,
        coordinator,
        pricing(),
        bundles_root.clone(),
        dir.path().join("watch.json"),
        0,
    );
    let mut watcher = Watcher::open(reader.clone(), watch_config).unwrap();
    let report = watcher.run_once().await.unwrap();
    let expected = vec![WatchFinding::PayoutRootMismatch {
        epoch: 0,
        posted_root: tampered_root,
        posted_leaf_count: manifest.cumulative_leaf_count,
        computed_root: honest_root,
        computed_leaf_count: manifest.cumulative_leaf_count,
    }];
    let pending = report.pending.as_ref().expect("a root is pending");
    assert_eq!(pending.pending.root, tampered_root);
    assert_eq!(pending.findings, expected);
    assert!(pending.findings[0].warrants_veto());
    assert!(pending.veto.eligible);
    assert!(pending.veto.seconds_remaining > 0);
    assert!(report.veto_recommended());
    assert_eq!(report.posted.len(), 1);
    assert_eq!(report.posted[0].log.root, tampered_root);
    assert_eq!(report.posted[0].findings, expected);

    // A veto for another root than the pending one is refused.
    let _: FlotillaSettlement::PendingRootMismatch =
        decoded(guardian_client.veto_pending_root_for(0, honest_root).await);
    let _: FlotillaSettlement::NotGuardian = decoded(
        provider_client
            .veto_pending_root_for(0, tampered_root)
            .await,
    );
    guardian_client
        .veto_pending_root_for(0, tampered_root)
        .await
        .unwrap();
    assert!(!reader.get_pending_root().await.unwrap().exists);

    // 11. The honest root has no finding, matures after 24 hours, and pays exactly once.
    coordinator_client
        .post_payout_root(0, honest_root, manifest.cumulative_leaf_count, total)
        .await
        .unwrap();
    finalize(&admin).await;
    let report = watcher.run_once().await.unwrap();
    let pending = report.pending.as_ref().expect("a root is pending");
    assert_eq!(pending.pending.root, honest_root);
    assert!(pending.findings.is_empty());
    assert!(!report.veto_recommended());
    assert!(!report.has_findings());
    assert_eq!(report.posted.len(), 1);
    assert_eq!(report.posted[0].log.root, honest_root);

    let proofs = read_payout_proofs(&bundles_root, 0, DEFAULT_MAX_PROOFS_BYTES).unwrap();
    let entry = proofs
        .proofs
        .iter()
        .find(|p| p.account == provider)
        .expect("the provider has a leaf")
        .clone();
    assert_eq!(entry.cumulative_amount, provider_earned);
    let claim = || {
        provider_client.claim(
            entry.index,
            provider,
            U256::from(entry.cumulative_amount),
            &entry.siblings,
        )
    };
    let _: FlotillaSettlement::NoActiveRoot = decoded(claim().await);

    rpc(&admin, "evm_increaseTime", json!([86_401u64])).await;
    rpc(&admin, "evm_mine", json!([])).await;
    claim().await.unwrap();
    assert_eq!(
        reader.usdc_balance_of(provider).await.unwrap(),
        U256::from(provider_earned)
    );
    assert_eq!(
        reader.claimed_of(provider).await.unwrap(),
        U256::from(provider_earned)
    );
    let active = reader.get_active_root().await.unwrap();
    assert!(active.has_active_root);
    assert_eq!((active.epoch, active.root), (0, honest_root));
    let _: FlotillaSettlement::NothingToClaim = decoded(claim().await);
    let balance = MockUSDC::new(EvmAddress::from(usdc), &admin)
        .balanceOf(EvmAddress::from(provider))
        .call()
        .await
        .unwrap();
    assert_eq!(balance, U256::from(provider_earned));

    // 12. An inflated amount on a valid dual-signed receipt is refused under the policy.
    let copy = tempfile::tempdir().unwrap();
    copy_epoch(&bundles_root, copy.path(), 0);
    let receipts = epoch_dir(copy.path(), 0).join(RECEIPTS_FILE);
    let text = std::fs::read_to_string(&receipts).unwrap();
    let mut rows: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let amount = rows[0]["amount_micro_usd"].as_u64().unwrap() * 2;
    let fee = amount * FEE_BPS / 10_000;
    let holdback = (amount - fee) * HOLDBACK_BPS / 10_000;
    rows[0]["amount_micro_usd"] = amount.into();
    rows[0]["fee_micro_usd"] = fee.into();
    rows[0]["holdback_micro_usd"] = holdback.into();
    rows[0]["available_micro_usd"] = (amount - fee - holdback).into();
    let rewritten: String = rows.iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(&receipts, rewritten).unwrap();
    let unpriced = VerifyParams::new(CHAIN_ID, settlement, coordinator);
    assert!(recompute(copy.path(), 0, &unpriced).is_ok());
    assert!(matches!(
        verify_bundle(copy.path(), 0, &params),
        Err(BundleError::SplitMismatch { epoch: 0, line: 1 })
    ));

    agent_shutdown.cancel();
    coord.shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
    drop(anvil);
}
