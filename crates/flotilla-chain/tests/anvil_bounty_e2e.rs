//! A live end-to-end run of the bounty lane against a local `anvil` node.
//!
//! ```text
//! sponsor ──fundCampaign──► vault ──CampaignFunded──► bounty service (deposit)
//!   publish ──► claim ──► submit ──► verify ──► finalize      (tasks A and B)
//!   epoch 0: anchor ──► post root (available parts and fees only) ──► 24 h ──► activate
//!   epoch 1: forfeit A's holdback ──► anchor (before A's deadline)
//!   epoch 2: refund the rest ──► anchor (after B's deadline: B's holdback vests) ──► post root
//!   bounty watcher: no findings ──► 24 h ──► a third party claims for the contributor and the sponsor
//! ```
//!
//! The test needs the `anvil` binary from Foundry and the compiled contracts in
//! `contracts/out/` (`forge build`). It looks for `anvil` in `ANVIL_BIN`, then on `PATH`, then in
//! `$HOME/.foundry/bin`, and fails when none is found.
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
use flotilla_bounty::api::{
    ClaimTask, FinalizeTask, PublishTask, RecordAnchor, RecordDeposit, RecordForfeit,
    RegisterCampaign, RegisterContributor, SubmitArtifact,
};
use flotilla_bounty::request::{
    campaign_subject, submit_subject, BountyRequest, ACTION_CLAIM, ACTION_REGISTER_CAMPAIGN,
    ACTION_REGISTER_CONTRIBUTOR, ACTION_SUBMIT,
};
use flotilla_bounty::{BountyConfig, BountyService, ManualClock, MockVerifier, ServiceParts};
use flotilla_chain::bundle::{read_payout_proofs, DEFAULT_MAX_PROOFS_BYTES};
use flotilla_chain::{
    check_bounty_publication, ensure_lane, find_bounty_receipt, recompute_bounty, BountyParams,
    BountyPolicy, BountyWatchConfig, BountyWatcher, ChainError, FlotillaSettlement, Lane,
    LaneError, PricingPolicy, SettlementClient, WatchConfig, WatchError, Watcher,
};
use flotilla_protocol::bounty::{campaign_hash, task_hash, ForfeitReason, TaskAuthorization};
use flotilla_protocol::ledger::{split_gross, ModelPrice};
use flotilla_protocol::settlement_core::{keccak256, sha256};
use flotilla_protocol::{Address, Bytes32, ModelId, SettlementSigningKey};
use serde_json::{json, Value};

mod token {
    #![allow(missing_docs)]
    alloy::sol! {
        #[sol(rpc)]
        contract FundingToken {
            function mint(address to, uint256 amount) external;
            function balanceOf(address account) external view returns (uint256);
        }
    }
}
use token::FundingToken;

const CHAIN_ID: u64 = 31_337;
const DAILY_CAP: u64 = 1_000_000_000_000;
const FEE_BPS: u64 = 500;
const HOLDBACK_BPS: u64 = 2_000;
const WINDOW: u64 = 3_600;
const FEE_ADDRESS: Address = [0xfe; 20];
const VERIFIER: Bytes32 = [0x7e; 32];
const FUNDED: u64 = 5_000_000;
const BOUNTY_A: u64 = 1_000_000;
const BOUNTY_B: u64 = 2_000_000;

/// One account of the run, from a fixed test scalar. The node funds it at start.
struct Account {
    scalar: Bytes32,
    signer: PrivateKeySigner,
}

impl Account {
    fn new(label: &str) -> Self {
        let scalar = keccak256(format!("anvil-bounty-e2e-{label}").as_bytes());
        Self {
            scalar,
            signer: PrivateKeySigner::from_bytes(&B256::from(scalar)).unwrap(),
        }
    }

    fn key(&self) -> SettlementSigningKey {
        SettlementSigningKey::from_bytes(&self.scalar).unwrap()
    }

    fn address(&self) -> Address {
        let address = self.key().address();
        assert_eq!(address, self.signer.address().into_array());
        address
    }

    fn client(&self, url: &str, vault: Address) -> SettlementClient {
        SettlementClient::with_signer(url, vault, CHAIN_ID, self.signer.clone()).unwrap()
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

/// Mines enough blocks that every earlier block is behind the node's finalized tag.
async fn finalize(provider: &DynProvider) {
    rpc(provider, "anvil_mine", json!([U256::from(100u64)])).await;
}

/// Moves the node's clock forward and mines a block.
async fn advance(provider: &DynProvider, secs: u64) {
    rpc(provider, "evm_increaseTime", json!([secs])).await;
    rpc(provider, "evm_mine", json!([])).await;
}

fn creation_code(source: &str, contract: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/out")
        .join(source)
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

fn decoded<E: alloy::sol_types::SolError>(result: Result<impl std::fmt::Debug, ChainError>) -> E {
    match result {
        Err(ChainError::Contract(e)) => e
            .as_decoded_error::<E>()
            .unwrap_or_else(|| panic!("expected {}, got {e}", E::SIGNATURE)),
        other => panic!("expected {}, got {other:?}", E::SIGNATURE),
    }
}

/// The bounty service of the run, driven through its library API.
struct Coordinator {
    svc: BountyService,
    clock: Arc<ManualClock>,
    sponsor: SettlementSigningKey,
    campaign: Bytes32,
}

impl Coordinator {
    fn now(&self) -> u64 {
        flotilla_bounty::Clock::now(self.clock.as_ref())
    }

    fn register_campaign(&self) {
        let cfg = self.svc.config();
        let request = BountyRequest {
            signer: self.sponsor.address(),
            action: ACTION_REGISTER_CAMPAIGN,
            subject: campaign_subject(
                &self.campaign,
                cfg.fee_bps,
                cfg.holdback_bps,
                cfg.holdback_window_secs,
                None,
                4,
            ),
            issued_at: self.now(),
        };
        self.svc
            .register_campaign(&RegisterCampaign {
                campaign_id: "c1".into(),
                sponsor: self.sponsor.address(),
                fee_bps: cfg.fee_bps,
                holdback_bps: cfg.holdback_bps,
                holdback_window_secs: cfg.holdback_window_secs,
                required_skill_gate_hash: None,
                max_concurrent_leases: 4,
                issued_at: request.issued_at,
                signature: request
                    .sign(self.svc.domain(), &self.sponsor)
                    .unwrap()
                    .to_vec(),
            })
            .unwrap();
    }

    fn register_contributor(&self, who: &SettlementSigningKey) {
        let request = BountyRequest {
            signer: who.address(),
            action: ACTION_REGISTER_CONTRIBUTOR,
            subject: [0; 32],
            issued_at: self.now(),
        };
        self.svc
            .register_contributor(&RegisterContributor {
                contributor: who.address(),
                issued_at: request.issued_at,
                signature: request.sign(self.svc.domain(), who).unwrap().to_vec(),
                skill_credentials: Vec::new(),
            })
            .unwrap();
    }

    /// Publishes, claims, submits, verifies and finalizes one task.
    fn award(&self, who: &SettlementSigningKey, task: &str, bounty: u64) -> Bytes32 {
        let svc = &self.svc;
        let authorization = TaskAuthorization {
            campaign_hash: self.campaign,
            task_hash: task_hash(&self.campaign, task),
            verifier_hash: VERIFIER,
            verifier_signer: [0; 20],
            max_gross_micro_usd: bounty,
            expires_at: self.now() + 30 * 86_400,
            sponsor: self.sponsor.address(),
        };
        let view = svc
            .publish_task(&PublishTask {
                campaign_id: "c1".into(),
                task_id: task.into(),
                title: format!("Task {task}"),
                description: "Make the verifier pass.".into(),
                license: "Apache-2.0".into(),
                bounty_micro_usd: bounty,
                sponsor_signature: authorization
                    .sign(svc.domain(), &self.sponsor)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
                authorization,
            })
            .unwrap();
        let claim = BountyRequest {
            signer: who.address(),
            action: ACTION_CLAIM,
            subject: view.task_hash,
            issued_at: self.now(),
        };
        let lease = svc
            .claim(
                &view.task_hash,
                &ClaimTask {
                    contributor: who.address(),
                    issued_at: claim.issued_at,
                    signature: claim.sign(svc.domain(), who).unwrap().to_vec(),
                },
            )
            .unwrap();
        let artifact = format!("solution for {task}");
        let artifact_hash = sha256(artifact.as_bytes());
        let submit = BountyRequest {
            signer: who.address(),
            action: ACTION_SUBMIT,
            subject: submit_subject(&view.task_hash, &artifact_hash, lease.lease_generation),
            issued_at: self.now(),
        };
        let out = svc
            .submit(
                &view.task_hash,
                &SubmitArtifact {
                    contributor: who.address(),
                    lease_generation: lease.lease_generation,
                    artifact_hash,
                    artifact: artifact.into_bytes(),
                    issued_at: submit.issued_at,
                    signature: submit.sign(svc.domain(), who).unwrap().to_vec(),
                },
            )
            .unwrap();
        assert!(out.passed);
        let receipt = svc.pending_receipt(&view.task_hash).unwrap();
        svc.finalize(
            &view.task_hash,
            &FinalizeTask {
                lease_generation: lease.lease_generation,
                contributor_signature: receipt.sign(svc.domain(), who).unwrap().to_bytes().to_vec(),
                receipt,
            },
        )
        .unwrap();
        view.task_hash
    }
}

/// Exports `epoch`, anchors it on chain exactly as `anchor --lane bounty` does, and records the
/// anchor time in the service.
async fn anchor(
    coord: &Coordinator,
    client: &SettlementClient,
    bundles: &Path,
    params: &BountyParams,
    epoch: u64,
) -> u64 {
    coord.svc.close_epoch(epoch).unwrap();
    let manifest = coord.svc.export_epoch(epoch).unwrap();
    let rebuilt = recompute_bounty(client, bundles, epoch, params)
        .await
        .unwrap();
    rebuilt.require_anchorable().unwrap();
    let target = rebuilt.target();
    assert_eq!(
        (target.receipt_root, target.leaf_count),
        (manifest.receipt_root, manifest.leaf_count)
    );
    client
        .anchor_epoch(
            epoch,
            target.receipt_root,
            target.leaf_count,
            "file://bundles",
        )
        .await
        .unwrap();
    let anchored = client
        .get_epoch_anchor(client.signer_address().unwrap(), epoch)
        .await
        .unwrap();
    coord
        .svc
        .record_anchor(
            epoch,
            &RecordAnchor {
                receipt_root: anchored.receipt_root,
                receipt_count: anchored.receipt_count,
                anchored_at: anchored.anchored_at,
            },
        )
        .unwrap();
    anchored.anchored_at
}

/// Posts the payout root of `epoch` exactly as `post-root --lane bounty` does.
async fn post_root(
    client: &SettlementClient,
    bundles: &Path,
    params: &BountyParams,
    epoch: u64,
) -> (Bytes32, u128) {
    let rebuilt = recompute_bounty(client, bundles, epoch, params)
        .await
        .unwrap();
    let payout = rebuilt.require_anchored().unwrap().clone();
    check_bounty_publication(bundles, &rebuilt, params).unwrap();
    client
        .post_payout_root(
            epoch,
            payout.root(),
            payout.leaf_count(),
            U256::from(payout.total()),
        )
        .await
        .unwrap();
    (payout.root(), payout.total())
}

fn amount_in(bundles: &Path, epoch: u64, account: &Address) -> u128 {
    read_payout_proofs(bundles, epoch, DEFAULT_MAX_PROOFS_BYTES)
        .unwrap()
        .proofs
        .iter()
        .find(|p| p.account == *account)
        .map_or(0, |p| p.cumulative_amount)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bounty_campaign_settles_end_to_end_on_anvil() {
    tokio::time::timeout(Duration::from_secs(300), run())
        .await
        .expect("the end-to-end run finishes within 300 seconds");
}

async fn run() {
    let anvil = start_anvil().await;
    let deployer_account = Account::new("deployer");
    let coordinator_account = Account::new("coordinator");
    let guardian_account = Account::new("guardian");
    let sponsor_account = Account::new("sponsor");
    let relayer_account = Account::new("relayer");
    let alice = Account::new("alice").key();
    let bob = Account::new("bob").key();
    let coordinator = coordinator_account.address();
    let sponsor = sponsor_account.address();

    // 1. Fund the accounts; deploy the funding token and the bounty vault.
    let admin = ProviderBuilder::new()
        .connect_http(anvil.url.parse().unwrap())
        .erased();
    for account in [
        &deployer_account,
        &coordinator_account,
        &guardian_account,
        &sponsor_account,
        &relayer_account,
    ] {
        rpc(
            &admin,
            "anvil_setBalance",
            json!([
                EvmAddress::from(account.address()),
                U256::from(10u128.pow(20))
            ]),
        )
        .await;
    }
    let deployer = wallet_provider(&anvil.url, &deployer_account);
    let usdc = deploy(
        &deployer,
        creation_code("FlotillaBountySettlement.t.sol", "FundingToken"),
    )
    .await;
    let mut code = creation_code("FlotillaBountySettlement.sol", "FlotillaBountySettlement");
    code.extend(
        (
            EvmAddress::from(usdc),
            EvmAddress::from(coordinator),
            EvmAddress::from(guardian_account.address()),
            U256::from(DAILY_CAP),
        )
            .abi_encode_params(),
    );
    let vault = deploy(&deployer, code).await;
    FundingToken::new(EvmAddress::from(usdc), &deployer)
        .mint(EvmAddress::from(sponsor), U256::from(FUNDED))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();

    let coordinator_client = coordinator_account.client(&anvil.url, vault);
    let sponsor_client = sponsor_account.client(&anvil.url, vault);
    let relayer = relayer_account.client(&anvil.url, vault);
    let reader = SettlementClient::read_only(&anvil.url, vault, CHAIN_ID).unwrap();
    ensure_lane(&reader, Lane::Bounty).await.unwrap();
    assert!(matches!(
        ensure_lane(&reader, Lane::Inference).await,
        Err(LaneError::Domain { .. })
    ));

    // 2. The sponsor funds the campaign; the vault derives the campaign hash from the sender.
    let outcome = sponsor_client
        .fund_campaign(keccak256(b"c1"), U256::from(FUNDED))
        .await
        .unwrap();
    let campaign = campaign_hash(&sponsor, "c1");
    assert_eq!(outcome.funded.campaign_hash, campaign);
    assert_eq!(outcome.funded.sponsor, sponsor);
    assert_eq!(outcome.funded.cumulative_funded, U256::from(FUNDED));
    assert_eq!(
        reader.get_campaign_sponsor(campaign).await.unwrap(),
        sponsor
    );
    assert_eq!(
        reader.get_campaign_funded(campaign).await.unwrap(),
        U256::from(FUNDED)
    );
    finalize(&admin).await;
    let logs = reader
        .campaign_funded_logs(0, reader.finalized_block().await.unwrap().number)
        .await
        .unwrap();
    assert_eq!(logs, vec![outcome.funded.clone()]);

    // 3. A bounty service bound to the vault, funded only from the finalized log.
    let dir = tempfile::tempdir().unwrap();
    let bundles = dir.path().join("bundles");
    let mut config = BountyConfig::new(CHAIN_ID, vault, bundles.clone());
    config.fee_bps = FEE_BPS;
    config.fee_address = FEE_ADDRESS;
    config.holdback_bps = HOLDBACK_BPS;
    config.holdback_window_secs = WINDOW;
    config.max_active_leases = 4;
    let clock = Arc::new(ManualClock::new(
        reader.latest_block().await.unwrap().timestamp,
    ));
    let svc = BountyService::open(
        config,
        &dir.path().join("ledger.sqlite3"),
        ServiceParts {
            coordinator: coordinator_account.key(),
            attestor: None,
            operator_token: "operator-token-for-the-run".into(),
            runner: Arc::new(MockVerifier::new(VERIFIER)),
            clock: clock.clone(),
        },
    )
    .unwrap();
    let coord = Coordinator {
        svc,
        clock,
        sponsor: sponsor_account.key(),
        campaign,
    };
    coord.register_campaign();
    let log = &logs[0];
    let deposit = coord
        .svc
        .record_deposit(
            &coord.campaign,
            &RecordDeposit {
                tx_hash: log.transaction_hash.unwrap(),
                log_index: log.log_index.unwrap(),
                campaign_hash: log.campaign_hash,
                sponsor: log.sponsor,
                amount_micro_usd: u64::try_from(log.amount).unwrap(),
                finalized_block: log.block_number.unwrap(),
            },
        )
        .unwrap();
    assert!(deposit.credited);
    coord.register_contributor(&alice);
    coord.register_contributor(&bob);

    let policy = BountyPolicy {
        fee_address: FEE_ADDRESS,
        fee_bps: FEE_BPS,
        holdback_bps: HOLDBACK_BPS,
        holdback_window_secs: WINDOW,
    };
    let mut params = BountyParams::new(CHAIN_ID, vault, coordinator);
    params.policy = Some(policy);

    // 4. Epoch 0: two awards, anchored; the posted root pays the available parts and fees.
    coord.clock.advance(1);
    let ta = coord.award(&alice, "task-a", BOUNTY_A);
    let tb = coord.award(&bob, "task-b", BOUNTY_B);
    let (sa, sb) = (
        split_gross(BOUNTY_A, FEE_BPS, HOLDBACK_BPS).unwrap(),
        split_gross(BOUNTY_B, FEE_BPS, HOLDBACK_BPS).unwrap(),
    );
    let anchor0 = anchor(&coord, &coordinator_client, &bundles, &params, 0).await;
    post_root(&coordinator_client, &bundles, &params, 0).await;
    assert_eq!(
        amount_in(&bundles, 0, &bob.address()),
        u128::from(sb.available)
    );
    assert_eq!(
        amount_in(&bundles, 0, &FEE_ADDRESS),
        u128::from(sa.fee + sb.fee)
    );
    let found = find_bounty_receipt(&reader, &bundles, 0, tb, &params)
        .await
        .unwrap();
    assert!(reader
        .verify_anchored_bounty_receipt(
            &found.line.receipt,
            found.index,
            &found.siblings,
            &found.line.contributor_signature,
            &found.line.coordinator_signature,
        )
        .await
        .unwrap());

    // 5. Epoch 1: alice's holdback is forfeited and anchored before its deadline.
    coord.clock.set(anchor0 + 10);
    coord
        .svc
        .forfeit(&RecordForfeit {
            task_hash: ta,
            reason: ForfeitReason::Plagiarism,
            reason_hash: keccak256(b"evidence"),
        })
        .unwrap();
    let anchor1 = anchor(&coord, &coordinator_client, &bundles, &params, 1).await;
    assert!(anchor1 < anchor0 + WINDOW);

    // 6. The epoch 0 root matures; a third party activates it.
    let _: FlotillaSettlement::NotYetClaimable = decoded(relayer.activate_pending_root().await);
    advance(&admin, 86_401).await;
    relayer.activate_pending_root().await.unwrap();

    // 7. Epoch 2: past bob's deadline, the rest of the campaign is refunded and bob's holdback
    //    vests at this epoch's anchor.
    let now = reader.latest_block().await.unwrap().timestamp;
    assert!(now >= anchor0 + WINDOW);
    coord.clock.set(now);
    let refund = coord
        .svc
        .refund(&coord.campaign)
        .unwrap()
        .expect("a balance remains");
    let refunded = FUNDED - BOUNTY_A - BOUNTY_B + sa.holdback;
    assert_eq!(refund.record.amount_micro_usd, refunded);
    anchor(&coord, &coordinator_client, &bundles, &params, 2).await;
    let (root2, total2) = post_root(&coordinator_client, &bundles, &params, 2).await;
    assert_eq!(total2, u128::from(FUNDED));
    assert_eq!(
        amount_in(&bundles, 2, &bob.address()),
        u128::from(sb.available + sb.holdback)
    );
    assert_eq!(
        amount_in(&bundles, 2, &alice.address()),
        u128::from(sa.available)
    );
    assert_eq!(amount_in(&bundles, 2, &sponsor), u128::from(refunded));

    // 8. The credential-free bounty watcher proves both posted roots; the inference watcher
    //    refuses the vault.
    finalize(&admin).await;
    let state = tempfile::tempdir().unwrap();
    let mut watcher = BountyWatcher::open(
        reader.clone(),
        BountyWatchConfig::new(
            CHAIN_ID,
            vault,
            coordinator,
            policy,
            bundles.clone(),
            state.path().join("bounty.json"),
            0,
        ),
    )
    .unwrap();
    let report = watcher.run_once().await.unwrap();
    assert!(!report.has_findings(), "{report:?}");
    assert!(!report.veto_recommended());
    assert_eq!(report.posted.len(), 2);
    assert_eq!(report.pending.as_ref().unwrap().pending.root, root2);
    let mut inference = Watcher::open(
        reader.clone(),
        WatchConfig::new(
            CHAIN_ID,
            vault,
            coordinator,
            PricingPolicy::from_model_prices(
                FEE_BPS,
                HOLDBACK_BPS,
                &[ModelPrice {
                    model_id: ModelId::new("llama3-8b").unwrap(),
                    input_micro_usd_per_million: 1,
                    output_micro_usd_per_million: 1,
                }],
            ),
            bundles.clone(),
            state.path().join("inference.json"),
            0,
        ),
    )
    .unwrap();
    assert!(matches!(
        inference.run_once().await,
        Err(WatchError::DomainMismatch { .. })
    ));

    // 9. After 24 hours a third party claims for the contributor and the sponsor.
    advance(&admin, 86_401).await;
    let proofs = read_payout_proofs(&bundles, 2, DEFAULT_MAX_PROOFS_BYTES).unwrap();
    for account in [bob.address(), sponsor] {
        let entry = proofs
            .proofs
            .iter()
            .find(|p| p.account == account)
            .expect("the account has a leaf");
        relayer
            .claim(
                entry.index,
                account,
                U256::from(entry.cumulative_amount),
                &entry.siblings,
            )
            .await
            .unwrap();
        assert_eq!(
            reader.usdc_balance_of(account).await.unwrap(),
            U256::from(entry.cumulative_amount)
        );
    }
    assert_eq!(
        reader.usdc_balance_of(bob.address()).await.unwrap(),
        U256::from(sb.available + sb.holdback)
    );
    assert_eq!(
        reader.usdc_balance_of(sponsor).await.unwrap(),
        U256::from(refunded)
    );
    assert_eq!(
        reader
            .usdc_balance_of(relayer_account.address())
            .await
            .unwrap(),
        U256::ZERO
    );
    let active = reader.get_active_root().await.unwrap();
    assert_eq!((active.epoch, active.root), (2, root2));
    let vault_balance = FundingToken::new(EvmAddress::from(usdc), &admin)
        .balanceOf(EvmAddress::from(vault))
        .call()
        .await
        .unwrap();
    assert_eq!(
        vault_balance,
        U256::from(FUNDED - (sb.available + sb.holdback) - refunded)
    );
    drop(anvil);
}
