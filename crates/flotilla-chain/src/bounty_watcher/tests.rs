use std::fs;
use std::sync::Arc;

use super::*;
use crate::bounty_bundle::tests::{edit_json, edit_line, BountyFixture, FUNDED};
use crate::bounty_bundle::{FORFEITS_FILE, REFUNDS_FILE};
use crate::bundle::{epoch_dir, MANIFEST_FILE, PROOFS_FILE};
use crate::testutil::{MockChain, CHAIN_ID, CONTRACT};

struct Setup {
    fixture: BountyFixture,
    chain: Arc<MockChain>,
    state: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let fixture = BountyFixture::build();
        let chain = Arc::new(fixture.chain(3));
        Self {
            fixture,
            chain,
            state: tempfile::tempdir().unwrap(),
        }
    }

    fn config(&self) -> BountyWatchConfig {
        BountyWatchConfig::new(
            CHAIN_ID,
            CONTRACT,
            self.fixture.coordinator,
            self.fixture.policy(),
            self.fixture.root(),
            self.state.path().join("checkpoint.json"),
            0,
        )
    }

    fn open(&self) -> BountyWatcher<Arc<MockChain>> {
        BountyWatcher::open(self.chain.clone(), self.config()).unwrap()
    }
}

fn kinds(findings: &[WatchFinding]) -> Vec<&'static str> {
    findings
        .iter()
        .map(|f| match f {
            WatchFinding::MissingBundle { .. } => "missing_bundle",
            WatchFinding::InvalidBundle { .. } => "invalid_bundle",
            WatchFinding::UnexpectedCoordinator { .. } => "unexpected_coordinator",
            WatchFinding::ReceiptRootMismatch { .. } => "receipt_root_mismatch",
            WatchFinding::PayoutRootMismatch { .. } => "payout_root_mismatch",
            WatchFinding::PayoutTotalMismatch { .. } => "payout_total_mismatch",
            WatchFinding::PublicationMismatch { .. } => "publication_mismatch",
        })
        .collect()
}

#[tokio::test]
async fn an_honest_bounty_history_has_no_findings_and_the_checkpoint_advances() {
    let setup = Setup::new();
    let mut watcher = setup.open();
    let report = watcher.run_once().await.unwrap();
    assert!(!report.has_findings(), "{report:?}");
    assert_eq!(report.posted.len(), 3);
    let pending = report.pending.unwrap();
    assert_eq!(pending.pending.epoch, 2);
    assert_eq!(pending.pending.total, U256::from(FUNDED));
    assert_eq!(watcher.checkpoint().last_block_number, Some(40));
    // A second run scans nothing new and still checks the pending root.
    let again = watcher.run_once().await.unwrap();
    assert!(again.posted.is_empty() && again.pending.is_some());
}

#[tokio::test]
async fn an_inflated_posted_root_recommends_a_veto() {
    let setup = Setup::new();
    setup.chain.with(|s| {
        s.pending.total += U256::from(1);
        s.pending.root = [0x66; 32];
    });
    let mut watcher = setup.open();
    let report = watcher.run_once().await.unwrap();
    let pending = report.pending.as_ref().unwrap();
    assert_eq!(
        kinds(&pending.findings),
        ["payout_root_mismatch", "payout_total_mismatch"]
    );
    assert!(report.veto_recommended());
}

#[tokio::test]
async fn an_anchor_that_differs_from_the_bundle_is_found() {
    let setup = Setup::new();
    let coordinator = setup.fixture.coordinator;
    setup.chain.with(|s| {
        s.anchors.get_mut(&(coordinator, 1)).unwrap().receipt_root = [0x44; 32];
    });
    let watcher = setup.open();
    let findings = watcher
        .evaluate(2, coordinator, [0; 32], 0, U256::ZERO)
        .await
        .unwrap();
    assert!(findings.iter().any(|f| matches!(
        f,
        WatchFinding::ReceiptRootMismatch {
            anchored_epoch: 1,
            ..
        }
    )));
}

#[tokio::test]
async fn invalid_insolvent_and_missing_bundles_are_found() {
    let setup = Setup::new();
    let coordinator = setup.fixture.coordinator;
    let pending = setup.chain.with(|s| s.pending);
    let watcher = setup.open();
    let evaluate = || {
        watcher.evaluate(
            2,
            coordinator,
            pending.root,
            pending.leaf_count,
            pending.total,
        )
    };
    assert!(evaluate().await.unwrap().is_empty());

    // Funding withdrawn below what the campaign owes.
    setup.chain.with(|s| {
        s.funded
            .insert(setup.fixture.campaign, U256::from(FUNDED - 1));
    });
    let findings = evaluate().await.unwrap();
    assert_eq!(kinds(&findings), ["invalid_bundle"]);
    assert!(
        matches!(&findings[0], WatchFinding::InvalidBundle { detail, .. } if detail.contains("funding"))
    );
    setup.chain.with(|s| {
        s.funded.insert(setup.fixture.campaign, U256::from(FUNDED));
    });

    // A forfeiture with a forged signature.
    let forfeits = epoch_dir(&setup.fixture.root(), 1).join(FORFEITS_FILE);
    let original = fs::read(&forfeits).unwrap();
    edit_line(&forfeits, 0, |v| {
        v["record"]["reason_hash"] = format!("0x{}", "11".repeat(32)).into()
    });
    assert_eq!(kinds(&evaluate().await.unwrap()), ["invalid_bundle"]);
    fs::write(&forfeits, original).unwrap();

    fs::remove_file(epoch_dir(&setup.fixture.root(), 2).join(REFUNDS_FILE)).unwrap();
    assert_eq!(kinds(&evaluate().await.unwrap()), ["missing_bundle"]);
}

#[tokio::test]
async fn a_publication_mismatch_alone_does_not_recommend_a_veto() {
    let setup = Setup::new();
    edit_json(
        &epoch_dir(&setup.fixture.root(), 2).join(PROOFS_FILE),
        |v| v["proofs"][0]["siblings"] = serde_json::json!([]),
    );
    edit_json(
        &epoch_dir(&setup.fixture.root(), 0).join(MANIFEST_FILE),
        |v| v["refund_count"] = 0.into(),
    );
    let mut watcher = setup.open();
    let report = watcher.run_once().await.unwrap();
    let pending = report.pending.as_ref().unwrap();
    assert_eq!(kinds(&pending.findings), ["publication_mismatch"]);
    assert!(!report.veto_recommended());
}

#[tokio::test]
async fn another_coordinator_lane_or_policy_is_refused() {
    let setup = Setup::new();
    let watcher = setup.open();
    assert_eq!(
        kinds(
            &watcher
                .evaluate(0, [0x77; 20], [0; 32], 0, U256::ZERO)
                .await
                .unwrap()
        ),
        ["unexpected_coordinator"]
    );
    drop(watcher);

    // An inference contract at the same address is not a bounty vault.
    setup
        .chain
        .with(|s| s.domain_separator = crate::Lane::Inference.domain_separator(CHAIN_ID, CONTRACT));
    let mut watcher = setup.open();
    assert!(matches!(
        watcher.run_once().await,
        Err(WatchError::DomainMismatch { .. })
    ));
    assert_eq!(watcher.checkpoint().last_block_number, None);
    drop(watcher);

    // The inference watcher refuses the bounty vault in turn.
    setup
        .chain
        .with(|s| s.domain_separator = crate::Lane::Bounty.domain_separator(CHAIN_ID, CONTRACT));
    let inference = crate::WatchConfig::new(
        CHAIN_ID,
        CONTRACT,
        setup.fixture.coordinator,
        crate::testutil::fixture_pricing(),
        setup.fixture.root(),
        setup.state.path().join("inference.json"),
        0,
    );
    let mut watcher = crate::Watcher::open(setup.chain.clone(), inference).unwrap();
    assert!(matches!(
        watcher.run_once().await,
        Err(WatchError::DomainMismatch { .. })
    ));

    // Another pinned policy finds every bundle invalid.
    let mut config = setup.config();
    config.checkpoint_path = setup.state.path().join("other.json");
    config.policy.fee_bps = 400;
    let mut watcher = BountyWatcher::open(setup.chain.clone(), config).unwrap();
    let report = watcher.run_once().await.unwrap();
    assert!(report.veto_recommended());
    assert_eq!(kinds(&report.pending.unwrap().findings), ["invalid_bundle"]);

    let mut config = setup.config();
    config.checkpoint_path = setup.state.path().join("bad.json");
    config.policy.holdback_bps = 10_001;
    assert!(matches!(
        BountyWatcher::open(setup.chain.clone(), config),
        Err(WatchError::InvalidConfig(_))
    ));
    let mut config = setup.config();
    config.checkpoint_path = setup.state.path().join("feeless.json");
    config.policy.fee_address = [0; 20];
    assert!(matches!(
        BountyWatcher::open(setup.chain.clone(), config),
        Err(WatchError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn the_checkpoint_binds_the_lane_and_the_policy() {
    let setup = Setup::new();
    let mut watcher = setup.open();
    watcher.run_once().await.unwrap();
    let stored = watcher.checkpoint().clone();
    assert_eq!(stored.lane.as_deref(), Some("bounty"));
    assert_eq!(stored.policy_digest, Some(setup.fixture.policy().digest()));
    drop(watcher);

    // The same checkpoint under another policy is refused, not reused.
    let mut other = setup.config();
    other.policy.holdback_window_secs += 1;
    assert!(matches!(
        BountyWatcher::open(setup.chain.clone(), other),
        Err(WatchError::CheckpointBinding {
            field: "policy_digest"
        })
    ));
    // The inference watcher refuses the bounty checkpoint.
    let inference = crate::WatchConfig::new(
        CHAIN_ID,
        CONTRACT,
        setup.fixture.coordinator,
        crate::testutil::fixture_pricing(),
        setup.fixture.root(),
        setup.config().checkpoint_path,
        0,
    );
    assert!(matches!(
        crate::Watcher::open(setup.chain.clone(), inference),
        Err(WatchError::CheckpointBinding { field: "lane" })
    ));
    // A checkpoint without the bounty binding is refused by the bounty watcher.
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&setup.config().checkpoint_path).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("lane");
    legacy.as_object_mut().unwrap().remove("policy_digest");
    fs::write(
        &setup.config().checkpoint_path,
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        BountyWatcher::open(setup.chain.clone(), setup.config()),
        Err(WatchError::CheckpointBinding { field: "lane" })
    ));
}
