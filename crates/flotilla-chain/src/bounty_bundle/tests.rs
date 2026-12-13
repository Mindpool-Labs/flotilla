//! Bounty bundles written by the bounty service, replayed by the independent verifier.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use flotilla_bounty::api::{
    ClaimTask, FinalizeTask, PublishTask, RecordAnchor, RecordDeposit, RecordForfeit,
    RegisterCampaign, RegisterContributor, SubmitArtifact,
};
use flotilla_bounty::request::{
    campaign_subject, submit_subject, BountyRequest, ACTION_CLAIM, ACTION_REGISTER_CAMPAIGN,
    ACTION_REGISTER_CONTRIBUTOR, ACTION_SUBMIT,
};
use flotilla_bounty::{
    BountyConfig, BountyService, Clock as _, ManualClock, MockVerifier, ServiceParts,
};
use flotilla_protocol::bounty::{campaign_hash, task_hash, ForfeitReason, TaskAuthorization};
use flotilla_protocol::ledger::{split_gross, verify_leaf_hash, MerkleProof};
use flotilla_protocol::settlement_core::{keccak256, sha256};
use flotilla_protocol::SettlementSigningKey;

use super::*;
use crate::bundle::PROOFS_FILE;
use crate::client::PendingRootView;
use crate::lane::Lane;
use crate::testutil::{MockChain, CHAIN_ID, CONTRACT};

pub(crate) const T0: u64 = 1_800_000_000;
pub(crate) const WINDOW: u64 = 7_200;
pub(crate) const FEE: Address = [0xfe; 20];
pub(crate) const VERIFIER: Bytes32 = [0x7e; 32];
pub(crate) const FUNDED: u64 = 5_000_000;
pub(crate) const ANCHORS: [u64; 3] = [T0 + 100, T0 + 300, T0 + 100 + WINDOW];

pub(crate) fn bkey(label: &str) -> SettlementSigningKey {
    SettlementSigningKey::from_bytes(&keccak256(label.as_bytes())).unwrap()
}

/// A three-epoch bounty history: two awards, a forfeiture, then vesting and a refund.
pub(crate) struct BountyFixture {
    pub svc: BountyService,
    pub clock: Arc<ManualClock>,
    pub sponsor: SettlementSigningKey,
    pub coordinator: Address,
    pub alice: SettlementSigningKey,
    pub bob: SettlementSigningKey,
    pub campaign: Bytes32,
    pub ta: Bytes32,
    pub tb: Bytes32,
    pub manifests: Vec<flotilla_bounty::Manifest>,
    pub _dir: tempfile::TempDir,
}

impl BountyFixture {
    pub(crate) fn build() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = BountyConfig::new(CHAIN_ID, CONTRACT, dir.path().join("bundles"));
        config.fee_bps = 500;
        config.fee_address = FEE;
        config.holdback_bps = 2_000;
        config.holdback_window_secs = WINDOW;
        config.max_active_leases = 4;
        let clock = Arc::new(ManualClock::new(T0));
        let coordinator = bkey("coordinator");
        let svc = BountyService::open(
            config,
            &dir.path().join("ledger.sqlite3"),
            ServiceParts {
                coordinator: bkey("coordinator"),
                attestor: Some(bkey("attestor")),
                operator_token: "operator-token-for-tests".into(),
                runner: Arc::new(MockVerifier::new(VERIFIER)),
                clock: clock.clone(),
            },
        )
        .unwrap();
        let sponsor = bkey("sponsor");
        let mut f = Self {
            campaign: campaign_hash(&sponsor.address(), "c1"),
            svc,
            clock,
            sponsor,
            coordinator: coordinator.address(),
            alice: bkey("alice"),
            bob: bkey("bob"),
            ta: [0; 32],
            tb: [0; 32],
            manifests: Vec::new(),
            _dir: dir,
        };
        f.run();
        f
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.svc.config().bundles_root.clone()
    }

    fn now(&self) -> u64 {
        self.clock.now()
    }

    fn run(&mut self) {
        let svc = &self.svc;
        svc.register_campaign(&self.register_campaign()).unwrap();
        svc.record_deposit(
            &self.campaign,
            &RecordDeposit {
                tx_hash: [1; 32],
                log_index: 1,
                campaign_hash: self.campaign,
                sponsor: self.sponsor.address(),
                amount_micro_usd: FUNDED,
                finalized_block: 10,
            },
        )
        .unwrap();
        for who in [&self.alice, &self.bob] {
            svc.register_contributor(&self.register_contributor(who))
                .unwrap();
        }
        self.clock.advance(1);
        self.ta = self.award(&self.alice, "ta", 1_000_000);
        self.tb = self.award(&self.bob, "tb", 2_000_000);
        self.svc.close_epoch(0).unwrap();
        self.anchor(0);

        self.clock.set(T0 + 200);
        self.svc
            .forfeit(&RecordForfeit {
                task_hash: self.ta,
                reason: ForfeitReason::Plagiarism,
                reason_hash: [9; 32],
            })
            .unwrap();
        self.svc.close_epoch(1).unwrap();
        self.anchor(1);

        self.clock.set(T0 + 100 + WINDOW + 1);
        self.svc.refund(&self.campaign).unwrap().unwrap();
        self.svc.close_epoch(2).unwrap();
        self.anchor(2);
    }

    fn anchor(&mut self, epoch: u64) {
        let m = self.svc.export_epoch(epoch).unwrap();
        let m = self
            .svc
            .record_anchor(
                epoch,
                &RecordAnchor {
                    receipt_root: m.receipt_root,
                    receipt_count: m.leaf_count,
                    anchored_at: ANCHORS[epoch as usize],
                },
            )
            .unwrap();
        self.manifests.push(m);
    }

    fn register_campaign(&self) -> RegisterCampaign {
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
        RegisterCampaign {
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
        }
    }

    fn register_contributor(&self, who: &SettlementSigningKey) -> RegisterContributor {
        let request = BountyRequest {
            signer: who.address(),
            action: ACTION_REGISTER_CONTRIBUTOR,
            subject: [0; 32],
            issued_at: self.now(),
        };
        RegisterContributor {
            contributor: who.address(),
            issued_at: request.issued_at,
            signature: request.sign(self.svc.domain(), who).unwrap().to_vec(),
            skill_credentials: Vec::new(),
        }
    }

    fn award(&self, who: &SettlementSigningKey, task: &str, bounty: u64) -> Bytes32 {
        let svc = &self.svc;
        let authorization = TaskAuthorization {
            campaign_hash: self.campaign,
            task_hash: task_hash(&self.campaign, task),
            verifier_hash: VERIFIER,
            verifier_signer: bkey("attestor").address(),
            max_gross_micro_usd: bounty,
            expires_at: T0 + 30 * 86_400,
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
        let artifact = task.as_bytes();
        let artifact_hash = sha256(artifact);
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
                    artifact: artifact.to_vec(),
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

    pub(crate) fn params(&self) -> BountyParams {
        let mut params = BountyParams::new(CHAIN_ID, CONTRACT, self.coordinator);
        params.policy = Some(self.policy());
        params
    }

    pub(crate) fn policy(&self) -> BountyPolicy {
        BountyPolicy {
            fee_address: FEE,
            fee_bps: 500,
            holdback_bps: 2_000,
            holdback_window_secs: WINDOW,
        }
    }

    /// A bounty vault that has anchored `epochs` epochs and posted each payout root, the last
    /// one pending.
    pub(crate) fn chain(&self, epochs: u64) -> MockChain {
        let chain = MockChain::new(CHAIN_ID, CONTRACT, 40);
        chain.with(|s| {
            s.domain_separator = Lane::Bounty.domain_separator(CHAIN_ID, CONTRACT);
            s.coordinator = self.coordinator;
            s.sponsors.insert(self.campaign, self.sponsor.address());
            s.funded.insert(self.campaign, U256::from(FUNDED));
            for (e, m) in self.manifests.iter().enumerate().take(epochs as usize) {
                s.anchors.insert(
                    (self.coordinator, e as u64),
                    EpochAnchorView {
                        receipt_root: m.receipt_root,
                        receipt_count: m.leaf_count,
                        anchored_at: ANCHORS[e],
                    },
                );
            }
        });
        for (e, m) in self.manifests.iter().enumerate().take(epochs as usize) {
            chain.post_log(
                10 + 5 * e as u64,
                m.cumulative_payout_root.unwrap(),
                e as u64,
                m.cumulative_leaf_count.unwrap(),
                m.cumulative_total.unwrap(),
            );
        }
        if let Some(last) = epochs.checked_sub(1) {
            let m = &self.manifests[last as usize];
            chain.with(|s| {
                s.pending = PendingRootView {
                    exists: true,
                    epoch: last,
                    root: m.cumulative_payout_root.unwrap(),
                    leaf_count: m.cumulative_leaf_count.unwrap(),
                    total: U256::from(m.cumulative_total.unwrap()),
                    delta: U256::from(m.cumulative_total.unwrap()),
                    posted_at: 1_000,
                    claimable_at: 1_000 + 86_400,
                    paused_at_post: 0,
                };
                s.effective_claimable_at = 1_000 + 86_400;
            });
        }
        chain
    }
}

pub(crate) fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    edit(&mut value);
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

pub(crate) fn edit_line(path: &Path, index: usize, edit: impl FnOnce(&mut serde_json::Value)) {
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut value: serde_json::Value = serde_json::from_str(&lines[index]).unwrap();
    edit(&mut value);
    lines[index] = serde_json::to_string(&value).unwrap();
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

fn amount_of(tree: &PayoutTree, account: &Address) -> u128 {
    tree.proof_for(account)
        .map_or(0, |p| p.leaf.cumulative_amount)
}

#[tokio::test]
async fn an_honest_history_rebuilds_to_the_service_roots_and_payouts() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let rebuilt = recompute_bounty(&chain, &f.root(), 2, &f.params())
        .await
        .unwrap();
    check_bounty_publication(&f.root(), &rebuilt, &f.params()).unwrap();
    for (summary, m) in rebuilt.epochs.iter().zip(&f.manifests) {
        assert!(summary.anchor_matches());
        assert_eq!(summary.receipt_root, m.receipt_root);
        let payout = summary.payout.unwrap();
        assert_eq!(Some(payout.root), m.cumulative_payout_root);
        assert_eq!(Some(payout.total), m.cumulative_total);
    }
    let counts: Vec<_> = rebuilt
        .epochs
        .iter()
        .map(|s| (s.receipt_count, s.forfeit_count, s.refund_count))
        .collect();
    assert_eq!(counts, [(2, 0, 0), (0, 1, 0), (0, 0, 1)]);

    let (sa, sb) = (
        split_gross(1_000_000, 500, 2_000).unwrap(),
        split_gross(2_000_000, 500, 2_000).unwrap(),
    );
    let tree = rebuilt.require_anchored().unwrap();
    assert_eq!(
        amount_of(tree, &f.alice.address()),
        u128::from(sa.available)
    );
    assert_eq!(
        amount_of(tree, &f.bob.address()),
        u128::from(sb.available + sb.holdback)
    );
    assert_eq!(amount_of(tree, &FEE), u128::from(sa.fee + sb.fee));
    assert_eq!(tree.total(), u128::from(FUNDED));
    assert_eq!(
        rebuilt.holdbacks[&f.ta].state,
        HoldbackState::Forfeited { epoch: 1 }
    );
    assert_eq!(
        rebuilt.holdbacks[&f.tb].state,
        HoldbackState::Vested { epoch: 2 }
    );
    let position = rebuilt.campaigns[&f.campaign];
    assert_eq!(position.obligation, u128::from(FUNDED));
    assert_eq!(position.funded, U256::from(FUNDED));

    // Epoch 0 alone pays only the available parts and the fees.
    let first = recompute_bounty(&chain, &f.root(), 0, &f.params())
        .await
        .unwrap();
    let tree = first.require_anchored().unwrap();
    assert_eq!(amount_of(tree, &f.bob.address()), u128::from(sb.available));
    assert_eq!(
        tree.total(),
        u128::from(sa.available + sb.available + sa.fee + sb.fee)
    );
}

#[tokio::test]
async fn both_implementations_agree_on_every_schema() {
    let f = BountyFixture::build();
    for (e, written) in f.manifests.iter().enumerate() {
        let read = read_bounty_manifest(&f.root(), e as u64).unwrap();
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::to_value(written).unwrap()
        );
        for file in [RECEIPTS_FILE, FORFEITS_FILE, REFUNDS_FILE] {
            let text = fs::read_to_string(epoch_dir(&f.root(), e as u64).join(file)).unwrap();
            for line in text.lines() {
                let original: serde_json::Value = serde_json::from_str(line).unwrap();
                let again = match file {
                    RECEIPTS_FILE => serde_json::to_value(
                        serde_json::from_str::<BountyReceiptLine>(line).unwrap(),
                    ),
                    FORFEITS_FILE => {
                        serde_json::to_value(serde_json::from_str::<ForfeitLine>(line).unwrap())
                    }
                    _ => serde_json::to_value(serde_json::from_str::<RefundLine>(line).unwrap()),
                }
                .unwrap();
                assert_eq!(original, again, "{file}");
            }
        }
    }
}

#[tokio::test]
async fn a_receipt_is_found_with_a_proof_under_its_epoch_root() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let found = find_bounty_receipt(&chain, &f.root(), 0, f.tb, &f.params())
        .await
        .unwrap();
    assert_eq!(found.line.receipt.task_hash, f.tb);
    assert_eq!(found.receipt_root, f.manifests[0].receipt_root);
    assert!(verify_leaf_hash(
        &found.receipt_root,
        found.leaf_count,
        &found.line.receipt.leaf_hash(),
        &MerkleProof {
            index: found.index,
            siblings: found.siblings.clone(),
        }
    ));
    assert!(matches!(
        find_bounty_receipt(&chain, &f.root(), 1, f.tb, &f.params()).await,
        Err(BountyBundleError::ReceiptNotFound { epoch: 1, .. })
    ));
}

#[tokio::test]
async fn funding_below_the_obligations_is_insolvent() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    chain.with(|s| {
        s.funded.insert(f.campaign, U256::from(FUNDED - 1));
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 2, &f.params()).await,
        Err(BountyBundleError::Insolvent { obligation, .. }) if obligation == u128::from(FUNDED)
    ));
}

#[tokio::test]
async fn another_or_no_on_chain_sponsor_is_refused() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    chain.with(|s| s.sponsors.clear());
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &f.params()).await,
        Err(BountyBundleError::Sponsor { onchain, .. }) if onchain == [0; 20]
    ));
    chain.with(|s| {
        s.sponsors.insert(f.campaign, [0x99; 20]);
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &f.params()).await,
        Err(BountyBundleError::Sponsor { .. })
    ));
}

#[tokio::test]
async fn a_forfeiture_anchored_at_or_after_the_deadline_is_void() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    chain.with(|s| {
        s.anchors.get_mut(&(f.coordinator, 1)).unwrap().anchored_at = ANCHORS[0] + WINDOW;
    });
    // The anchored epoch still replays: the late forfeiture moves no value and the holdback
    // vests at that anchor, as the service's own replay decides.
    let rebuilt = recompute_bounty(&chain, &f.root(), 1, &f.params())
        .await
        .unwrap();
    assert_eq!(rebuilt.epochs[1].forfeit_count, 1);
    assert_eq!(
        rebuilt.holdbacks[&f.ta].state,
        HoldbackState::Vested { epoch: 1 }
    );
    let sa = split_gross(1_000_000, 500, 2_000).unwrap();
    assert_eq!(
        amount_of(rebuilt.payout.as_ref().unwrap(), &f.alice.address()),
        u128::from(sa.available + sa.holdback)
    );
    assert_eq!(rebuilt.campaigns[&f.campaign].obligation, 3_000_000);
    let replay = flotilla_bounty::replay_payouts(
        &[records_of(&f.root(), 0), records_of(&f.root(), 1)],
        &[ANCHORS[0], ANCHORS[0] + WINDOW],
        FEE,
        WINDOW,
    )
    .unwrap();
    assert_eq!(replay.tree.root(), rebuilt.payout.as_ref().unwrap().root());
    chain.with(|s| {
        s.anchors.get_mut(&(f.coordinator, 1)).unwrap().anchored_at = ANCHORS[0] - 1;
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 1, &f.params()).await,
        Err(BountyBundleError::NonMonotonicAnchor(1))
    ));
}

#[tokio::test]
async fn tampered_records_and_bindings_are_refused() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let receipts = epoch_dir(&f.root(), 0).join(RECEIPTS_FILE);
    let original = fs::read(&receipts).unwrap();

    // Unsigned amounts that move value between the parts.
    edit_line(&receipts, 0, |v| {
        let fee = v["fee_micro_usd"].as_u64().unwrap();
        v["fee_micro_usd"] = (fee - 1).into();
        let available = v["available_micro_usd"].as_u64().unwrap();
        v["available_micro_usd"] = (available + 1).into();
    });
    let err = recompute_bounty(&chain, &f.root(), 0, &f.params())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("policy split"), "{err}");

    // A signed field.
    fs::write(&receipts, &original).unwrap();
    edit_line(&receipts, 0, |v| {
        v["receipt"]["gross_micro_usd"] = 999_999u64.into();
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &f.params()).await,
        Err(BountyBundleError::Record {
            epoch: 0,
            line: 1,
            ..
        })
    ));

    // Lines out of order.
    fs::write(&receipts, &original).unwrap();
    let text = String::from_utf8(original.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    fs::write(&receipts, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
    let err = recompute_bounty(&chain, &f.root(), 0, &f.params())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ascending"), "{err}");

    // A manifest with other rates than the pinned policy.
    fs::write(&receipts, &original).unwrap();
    let mut other = f.params();
    other.policy = Some(BountyPolicy {
        holdback_bps: 1_000,
        ..f.policy()
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &other).await,
        Err(BountyBundleError::ManifestField {
            field: "holdback_bps",
            ..
        })
    ));
    // Another lane.
    edit_json(&epoch_dir(&f.root(), 0).join(MANIFEST_FILE), |v| {
        v["lane"] = "inference".into();
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &f.params()).await,
        Err(BountyBundleError::ManifestField { field: "lane", .. })
    ));
}

#[tokio::test]
async fn an_unanchored_epoch_stops_the_payout_but_not_the_record_checks() {
    let f = BountyFixture::build();
    let chain = f.chain(2);
    let rebuilt = recompute_bounty(&chain, &f.root(), 2, &f.params())
        .await
        .unwrap();
    assert!(rebuilt.payout.is_none());
    assert!(rebuilt.epochs[1].payout.is_some());
    assert!(!rebuilt.target().anchor.is_anchored());
    assert_eq!(rebuilt.target().receipt_root, f.manifests[2].receipt_root);
    assert!(matches!(
        rebuilt.require_anchored(),
        Err(BountyBundleError::NotAnchored(2))
    ));
    rebuilt.require_anchorable().unwrap();
    // The manifest claims an anchor the chain does not hold.
    assert!(matches!(
        check_bounty_publication(&f.root(), &rebuilt, &f.params()),
        Err(BountyBundleError::ManifestClaim {
            epoch: 2,
            field: "anchored_at"
        })
    ));
    let anchored = recompute_bounty(&f.chain(3), &f.root(), 2, &f.params())
        .await
        .unwrap();
    assert!(matches!(
        anchored.require_anchorable(),
        Err(BountyBundleError::AlreadyAnchored(2))
    ));
}

#[tokio::test]
async fn published_claims_and_proofs_must_match() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let rebuilt = recompute_bounty(&chain, &f.root(), 2, &f.params())
        .await
        .unwrap();
    let manifest = epoch_dir(&f.root(), 1).join(MANIFEST_FILE);
    let original = fs::read(&manifest).unwrap();
    edit_json(&manifest, |v| v["cumulative_total"] = "1".into());
    let edited = recompute_bounty(&chain, &f.root(), 2, &f.params())
        .await
        .unwrap();
    let err = check_bounty_publication(&f.root(), &edited, &f.params()).unwrap_err();
    assert!(err.is_publication(), "{err}");
    fs::write(&manifest, &original).unwrap();

    let proofs = epoch_dir(&f.root(), 2).join(PROOFS_FILE);
    edit_json(&proofs, |v| {
        v["proofs"][0]["cumulative_amount"] = "7".into()
    });
    let err = check_bounty_publication(&f.root(), &rebuilt, &f.params()).unwrap_err();
    assert!(err.is_publication(), "{err}");
    fs::remove_file(&proofs).unwrap();
    let err = check_bounty_publication(&f.root(), &rebuilt, &f.params()).unwrap_err();
    assert!(err.is_missing(), "{err}");
}

/// The service's own view of one published epoch, read back from the bundle files.
fn records_of(root: &Path, epoch: u64) -> flotilla_bounty::EpochRecords {
    let read = |file: &str| fs::read_to_string(epoch_dir(root, epoch).join(file)).unwrap();
    let mut records = flotilla_bounty::EpochRecords {
        receipts: read(RECEIPTS_FILE)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        forfeits: read(FORFEITS_FILE)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        refunds: read(REFUNDS_FILE)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
    };
    records.sort();
    records
}

#[tokio::test]
async fn a_replay_needs_a_pinned_policy_unless_it_is_an_inspection() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let mut params = BountyParams::new(CHAIN_ID, CONTRACT, f.coordinator);
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 2, &params).await,
        Err(BountyBundleError::PolicyRequired)
    ));
    assert!(matches!(
        find_bounty_receipt(&chain, &f.root(), 0, f.tb, &params).await,
        Err(BountyBundleError::PolicyRequired)
    ));
    params.inspection = true;
    let inspected = recompute_bounty(&chain, &f.root(), 2, &params)
        .await
        .unwrap();
    assert_eq!(inspected.policy, f.policy());
}

#[tokio::test]
async fn signatures_are_checked_before_any_campaign_read() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    let receipts = epoch_dir(&f.root(), 0).join(RECEIPTS_FILE);
    edit_line(&receipts, 0, |v| {
        v["contributor_signature"] = format!("0x{}", "11".repeat(65)).into();
    });
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 0, &f.params()).await,
        Err(BountyBundleError::Record {
            epoch: 0,
            line: 1,
            ..
        })
    ));
    assert_eq!(chain.with(|s| s.sponsor_reads), 0);
}

#[tokio::test]
async fn the_replay_budget_bounds_records_and_bytes_across_epochs() {
    let f = BountyFixture::build();
    let chain = f.chain(3);
    // The history holds four records: two receipts, a forfeiture and a refund.
    let mut params = f.params();
    params.max_replay_records = 3;
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 2, &params).await,
        Err(BountyBundleError::ReplayLimit {
            what: "records",
            limit: 3
        })
    ));
    params.max_replay_records = 4;
    recompute_bounty(&chain, &f.root(), 2, &params)
        .await
        .unwrap();
    params.max_replay_bytes = 100;
    assert!(matches!(
        recompute_bounty(&chain, &f.root(), 2, &params).await,
        Err(BountyBundleError::ReplayLimit {
            what: "bytes",
            limit: 100
        })
    ));
}

#[test]
fn a_policy_digest_binds_every_field() {
    let base = BountyPolicy {
        fee_address: FEE,
        fee_bps: 500,
        holdback_bps: 2_000,
        holdback_window_secs: WINDOW,
    };
    let variants = [
        BountyPolicy {
            fee_address: [0xfd; 20],
            ..base
        },
        BountyPolicy {
            fee_bps: 501,
            ..base
        },
        BountyPolicy {
            holdback_bps: 2_001,
            ..base
        },
        BountyPolicy {
            holdback_window_secs: WINDOW + 1,
            ..base
        },
    ];
    for v in variants {
        assert_ne!(v.digest(), base.digest());
    }
    assert_eq!(base.digest(), base.digest());
}

#[test]
fn a_policy_file_is_bounded_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.json");
    let policy = BountyPolicy {
        fee_address: FEE,
        fee_bps: 500,
        holdback_bps: 2_000,
        holdback_window_secs: WINDOW,
    };
    fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
    assert_eq!(BountyPolicy::from_file(&path).unwrap(), policy);
    fs::write(
        &path,
        serde_json::to_vec(&BountyPolicy {
            fee_bps: 10_001,
            ..policy
        })
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        BountyPolicy::from_file(&path),
        Err(BountyBundleError::Policy(_))
    ));
    fs::write(&path, br#"{"fee_address":"0x00","extra":1}"#).unwrap();
    assert!(BountyPolicy::from_file(&path).is_err());
    // A fee with no fee account would be lost.
    fs::write(
        &path,
        serde_json::to_vec(&BountyPolicy {
            fee_address: [0; 20],
            ..policy
        })
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        BountyPolicy::from_file(&path),
        Err(BountyBundleError::Policy(m)) if m.contains("fee address")
    ));
}
