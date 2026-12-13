//! The bounty lifecycle through the library API, with a deterministic verifier and clock.
#![forbid(unsafe_code)]

mod common;

use std::sync::{mpsc, Arc, Mutex};

use common::*;
use flotilla_bounty::api::{RecordAnchor, RecordDeposit, RecordForfeit};
use flotilla_bounty::bundler::{
    epoch_dir, FORFEITS_FILE, PROOFS_FILE, RECEIPTS_FILE, REFUNDS_FILE,
};
use flotilla_bounty::{
    BountyConfig, BountyService, ManualClock, MockVerifier, PayoutProofs, ServiceError,
    VerificationOutcome, VerificationRequest, VerifierError, VerifierRunner,
};
use flotilla_protocol::bounty::{campaign_hash, ForfeitReason, VerificationAttestation};
use flotilla_settlement_core::{split_gross, Bytes32};

fn deposit(h: &Harness, campaign: &str, tx: u8, amount: u64) -> RecordDeposit {
    RecordDeposit {
        tx_hash: [tx; 32],
        log_index: 1,
        campaign_hash: h.campaign_hash(campaign),
        sponsor: h.sponsor.address(),
        amount_micro_usd: amount,
        finalized_block: 10,
    }
}

fn anchor(h: &Harness, epoch: u64, at: u64) -> flotilla_bounty::Manifest {
    let m = h.svc.export_epoch(epoch).unwrap();
    h.svc
        .record_anchor(
            epoch,
            &RecordAnchor {
                receipt_root: m.receipt_root,
                receipt_count: m.leaf_count,
                anchored_at: at,
            },
        )
        .unwrap()
}

fn proofs(h: &Harness, epoch: u64) -> PayoutProofs {
    let path = epoch_dir(&h.svc.config().bundles_root, epoch).join(PROOFS_FILE);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn amount_of(p: &PayoutProofs, account: &[u8; 20]) -> u128 {
    p.proofs
        .iter()
        .find(|e| e.account == *account)
        .map_or(0, |e| e.cumulative_amount)
}

/// Award `task` to `who` in the open epoch, end to end.
fn award(
    h: &Harness,
    who: &flotilla_settlement_core::SigningKey,
    task: &str,
    bounty: u64,
) -> Bytes32 {
    let view = h.svc.publish_task(&h.publish("c1", task, bounty)).unwrap();
    let lease = h
        .svc
        .claim(&view.task_hash, &h.claim(who, view.task_hash))
        .unwrap();
    let out = h
        .svc
        .submit(
            &view.task_hash,
            &h.submit(who, view.task_hash, lease.lease_generation, task.as_bytes()),
        )
        .unwrap();
    assert!(out.passed);
    h.svc
        .finalize(
            &view.task_hash,
            &h.finalize(who, view.task_hash, lease.lease_generation),
        )
        .unwrap();
    view.task_hash
}

#[test]
fn a_task_runs_from_funding_to_a_dual_signed_award() {
    let h = Harness::new();
    let alice = key("alice");
    let bob = key("bob");

    // Campaign metadata alone gives no budget.
    let c = h
        .svc
        .register_campaign(&h.register_campaign("c1", Some(GATE), 2))
        .unwrap();
    assert_eq!((c.funded_micro_usd, c.available_micro_usd), (0, 0));
    assert_eq!(c.campaign_hash, h.campaign_hash("c1"));
    assert!(matches!(
        h.svc.publish_task(&h.publish("c1", "t1", 1_000_000)),
        Err(ServiceError::InsufficientFunds { available: 0, .. })
    ));

    // A finalized deposit credits once; a repeat is a no-op and a forged repeat a conflict.
    assert!(
        h.svc
            .record_deposit(&h.campaign_hash("c1"), &deposit(&h, "c1", 1, 3_000_000))
            .unwrap()
            .credited
    );
    assert!(
        !h.svc
            .record_deposit(&h.campaign_hash("c1"), &deposit(&h, "c1", 1, 3_000_000))
            .unwrap()
            .credited
    );
    assert!(matches!(
        h.svc
            .record_deposit(&h.campaign_hash("c1"), &deposit(&h, "c1", 1, 9_000_000)),
        Err(ServiceError::Conflict(_))
    ));
    let mut wrong = deposit(&h, "c1", 2, 1);
    wrong.sponsor = alice.address();
    assert!(matches!(
        h.svc.record_deposit(&h.campaign_hash("c1"), &wrong),
        Err(ServiceError::BadRequest(_))
    ));
    assert_eq!(
        h.svc
            .campaign(&h.campaign_hash("c1"))
            .unwrap()
            .available_micro_usd,
        3_000_000
    );

    // Task publication checks license, signer, ceiling and the funded balance.
    let mut bad_license = h.publish("c1", "t1", 1_000_000);
    bad_license.license = "LicenseRef-Unlisted".into();
    assert!(matches!(
        h.svc.publish_task(&bad_license),
        Err(ServiceError::BadRequest(_))
    ));
    let mut forged = h.publish("c1", "t1", 1_000_000);
    forged.sponsor_signature = forged
        .authorization
        .sign(h.svc.domain(), &key("mallory-sponsor"))
        .map(|s| s.to_bytes().to_vec())
        .unwrap_or_else(|_| vec![0; 65]);
    assert!(h.svc.publish_task(&forged).is_err());
    let mut over = h.publish("c1", "t1", 1_000_000);
    over.bounty_micro_usd = 1_000_001;
    assert!(matches!(
        h.svc.publish_task(&over),
        Err(ServiceError::BadRequest(_))
    ));
    let task = h
        .svc
        .publish_task(&h.publish("c1", "t1", 1_000_000))
        .unwrap();
    assert_eq!(
        h.svc
            .campaign(&h.campaign_hash("c1"))
            .unwrap()
            .available_micro_usd,
        2_000_000
    );
    assert_eq!(task.state, "open");
    // Publishing again is idempotent and reserves nothing more.
    h.svc
        .publish_task(&h.publish("c1", "t1", 1_000_000))
        .unwrap();
    assert_eq!(
        h.svc
            .campaign(&h.campaign_hash("c1"))
            .unwrap()
            .available_micro_usd,
        2_000_000
    );

    // Claims need registration and, here, a skill credential for this campaign.
    assert!(matches!(
        h.svc
            .claim(&task.task_hash, &h.claim(&alice, task.task_hash)),
        Err(ServiceError::Unauthorized(_))
    ));
    h.svc
        .register_contributor(&h.register_contributor(&alice, Some("c0")))
        .unwrap();
    h.clock.advance(1);
    assert!(matches!(
        h.svc
            .claim(&task.task_hash, &h.claim(&alice, task.task_hash)),
        Err(ServiceError::Unauthorized(_))
    ));
    h.svc
        .register_contributor(&h.register_contributor(&alice, Some("c1")))
        .unwrap();
    h.svc
        .register_contributor(&h.register_contributor(&bob, Some("c1")))
        .unwrap();
    let lease = h
        .svc
        .claim(&task.task_hash, &h.claim(&alice, task.task_hash))
        .unwrap();
    assert_eq!(lease.lease_generation, 1);
    // A replayed signed request is refused.
    let replay = h.claim(&alice, task.task_hash);
    h.clock.advance(1);
    let renewed = h
        .svc
        .claim(&task.task_hash, &h.claim(&alice, task.task_hash))
        .unwrap();
    assert_eq!(renewed.lease_generation, 1);
    assert!(matches!(
        h.svc.claim(&task.task_hash, &replay),
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        h.svc.claim(&task.task_hash, &h.claim(&bob, task.task_hash)),
        Err(ServiceError::Conflict(_))
    ));

    // A failing artifact leaves the lease in place; a forged digest is refused.
    let out = h
        .svc
        .submit(
            &task.task_hash,
            &h.submit(&alice, task.task_hash, 1, b"FAIL"),
        )
        .unwrap();
    assert!(!out.passed && out.receipt.is_none());
    let mut forged = h.submit(&alice, task.task_hash, 1, b"solution");
    forged.artifact = b"other".to_vec();
    assert!(h.svc.submit(&task.task_hash, &forged).is_err());
    assert!(matches!(
        h.svc.submit(
            &task.task_hash,
            &h.submit(&alice, task.task_hash, 2, b"solution")
        ),
        Err(ServiceError::Conflict(_))
    ));
    h.clock.advance(1);
    let out = h
        .svc
        .submit(
            &task.task_hash,
            &h.submit(&alice, task.task_hash, 1, b"solution"),
        )
        .unwrap();
    assert!(out.passed);
    let pending = out.receipt.unwrap();
    assert_eq!(pending.epoch, 0);
    assert_eq!(pending.contributor, alice.address());
    assert_eq!(pending.gross_micro_usd, 1_000_000);
    let attestation: VerificationAttestation = out.attestation;
    attestation
        .verify(
            h.svc.domain(),
            &h.attestor.address(),
            out.attestation_signature.as_deref().unwrap(),
        )
        .unwrap();
    assert_eq!(attestation.evidence_hash, pending.evidence_hash);

    // The epoch closes before the contributor signs: the receipt rolls forward.
    let stale = h.finalize(&alice, task.task_hash, 1);
    assert_eq!(h.svc.close_epoch(0).unwrap(), 1);
    assert!(matches!(
        h.svc.finalize(&task.task_hash, &stale),
        Err(ServiceError::Conflict(_))
    ));
    let rolled = h.svc.pending_receipt(&task.task_hash).unwrap();
    assert_eq!(rolled.epoch, 1);
    assert_eq!(
        (
            rolled.artifact_hash,
            rolled.evidence_hash,
            rolled.verified_at
        ),
        (
            pending.artifact_hash,
            pending.evidence_hash,
            pending.verified_at
        )
    );
    let fin = h.finalize(&alice, task.task_hash, 1);
    let award = h.svc.finalize(&task.task_hash, &fin).unwrap();
    let split = split_gross(1_000_000, 500, 2_000).unwrap();
    assert_eq!(
        (
            award.line.fee_micro_usd,
            award.line.available_micro_usd,
            award.line.holdback_micro_usd
        ),
        (split.fee, split.available, split.holdback)
    );
    assert_eq!(split.fee + split.available + split.holdback, 1_000_000);
    award
        .line
        .receipt
        .verify_dual(
            h.svc.domain(),
            &h.sponsor.address(),
            &award.line.contributor_signature,
            &award.line.coordinator_signature,
        )
        .unwrap();
    // Retrying returns the same dual-signed receipt.
    assert_eq!(h.svc.finalize(&task.task_hash, &fin).unwrap(), award);
    assert_eq!(h.svc.bounty_receipt(&task.task_hash).unwrap(), award);
    assert_eq!(h.svc.task(&task.task_hash).unwrap().state, "awarded");

    // Epoch 0 is empty; epoch 1 holds the award.
    assert!(matches!(
        h.svc.export_epoch(1),
        Err(ServiceError::Conflict(_))
    ));
    let m0 = anchor(&h, 0, T0 + 10);
    assert_eq!((m0.leaf_count, m0.cumulative_leaf_count), (0, Some(0)));
    h.svc.close_epoch(1).unwrap();
    let m1 = anchor(&h, 1, T0 + 20);
    assert_eq!((m1.receipt_count, m1.leaf_count), (1, 1));
    let p1 = proofs(&h, 1);
    assert_eq!(
        amount_of(&p1, &alice.address()),
        u128::from(split.available)
    );
    assert_eq!(amount_of(&p1, &FEE_ADDRESS), u128::from(split.fee));
    assert_eq!(h.svc.holdback_state(&task.task_hash).unwrap(), "unvested");
    for file in [RECEIPTS_FILE, FORFEITS_FILE, REFUNDS_FILE] {
        assert!(epoch_dir(&h.svc.config().bundles_root, 1)
            .join(file)
            .is_file());
    }
}

#[test]
fn holdbacks_vest_after_the_window_forfeits_return_funds_and_refunds_close() {
    let h = Harness::with(|c| c.max_active_leases = 4);
    let alice = key("alice");
    let bob = key("bob");
    h.svc
        .register_campaign(&h.register_campaign("c1", None, 4))
        .unwrap();
    h.svc
        .record_deposit(&h.campaign_hash("c1"), &deposit(&h, "c1", 1, 5_000_000))
        .unwrap();
    h.svc
        .register_contributor(&h.register_contributor(&alice, None))
        .unwrap();
    h.svc
        .register_contributor(&h.register_contributor(&bob, None))
        .unwrap();
    h.clock.advance(1);
    let ta = award(&h, &alice, "ta", 1_000_000);
    let tb = award(&h, &bob, "tb", 2_000_000);
    let (sa, sb) = (
        split_gross(1_000_000, 500, 2_000).unwrap(),
        split_gross(2_000_000, 500, 2_000).unwrap(),
    );
    h.svc.close_epoch(0).unwrap();
    anchor(&h, 0, T0 + 100);

    // Epoch 1: the forfeiture of alice's holdback, before the deadline.
    h.clock.set(T0 + 200);
    let forfeit = h
        .svc
        .forfeit(&RecordForfeit {
            task_hash: ta,
            reason: ForfeitReason::Plagiarism,
            reason_hash: [9; 32],
        })
        .unwrap();
    assert_eq!(forfeit.record.epoch, 1);
    assert!(matches!(
        h.svc.forfeit(&RecordForfeit {
            task_hash: ta,
            reason: ForfeitReason::ReproFlake,
            reason_hash: [9; 32]
        }),
        Err(ServiceError::Conflict(_))
    ));
    // The holdback stays held until the forfeiture's epoch is anchored in time.
    let c1 = h.campaign_hash("c1");
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 2_000_000);
    assert_eq!(h.svc.holdback_state(&ta).unwrap(), "forfeit_pending");
    assert_eq!(h.svc.forfeit_state(&ta).unwrap(), "pending_anchor");
    let remaining = 5_000_000 - 3_000_000 + sa.holdback;
    h.svc.close_epoch(1).unwrap();
    h.svc.export_epoch(1).unwrap();
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 2_000_000);
    let m1 = anchor(&h, 1, T0 + 300);
    assert_eq!((m1.forfeit_count, m1.leaf_count), (1, 1));
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, remaining);
    assert_eq!(h.svc.forfeit_state(&ta).unwrap(), "credited");
    // Recording the anchor again credits nothing more.
    anchor(&h, 1, T0 + 300);
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, remaining);

    // Epoch 2: after the window bob's holdback vests; a refund closes the campaign.
    h.clock.set(T0 + 100 + WINDOW + 1);
    assert!(matches!(
        h.svc.forfeit(&RecordForfeit {
            task_hash: tb,
            reason: ForfeitReason::Plagiarism,
            reason_hash: [1; 32]
        }),
        Err(ServiceError::Conflict(_))
    ));
    let refund = h.svc.refund(&h.campaign_hash("c1")).unwrap().unwrap();
    assert_eq!(refund.record.amount_micro_usd, remaining);
    assert_eq!(refund.record.sponsor, h.sponsor.address());
    assert!(h.svc.campaign(&h.campaign_hash("c1")).unwrap().closed);
    assert!(h.svc.refund(&h.campaign_hash("c1")).unwrap().is_none());
    h.svc.close_epoch(2).unwrap();
    let m2 = anchor(&h, 2, T0 + 100 + WINDOW);
    assert_eq!(m2.refund_count, 1);
    let p2 = proofs(&h, 2);
    assert_eq!(amount_of(&p2, &alice.address()), u128::from(sa.available));
    assert_eq!(
        amount_of(&p2, &bob.address()),
        u128::from(sb.available + sb.holdback)
    );
    assert_eq!(amount_of(&p2, &h.sponsor.address()), u128::from(remaining));
    assert_eq!(amount_of(&p2, &FEE_ADDRESS), u128::from(sa.fee + sb.fee));
    // Everything deposited is paid out exactly once.
    assert_eq!(p2.total, 5_000_000);
    assert_eq!(h.svc.holdback_state(&tb).unwrap(), "vested");
    assert_eq!(h.svc.holdback_state(&ta).unwrap(), "forfeited");
    // Recording the same anchor again is idempotent; another time is refused.
    assert_eq!(anchor(&h, 2, T0 + 100 + WINDOW), m2);
    assert!(h
        .svc
        .record_anchor(
            2,
            &RecordAnchor {
                receipt_root: m2.receipt_root,
                receipt_count: m2.leaf_count,
                anchored_at: T0 + 1
            }
        )
        .is_err());
}

#[test]
fn leases_are_exclusive_bounded_and_atomic() {
    let h = Harness::new();
    h.svc
        .register_campaign(&h.register_campaign("c1", None, 2))
        .unwrap();
    h.svc
        .record_deposit(&h.campaign_hash("c1"), &deposit(&h, "c1", 1, 10_000_000))
        .unwrap();
    let contributors: Vec<_> = (0..8).map(|i| key(&format!("racer-{i}"))).collect();
    for c in &contributors {
        h.svc
            .register_contributor(&h.register_contributor(c, None))
            .unwrap();
    }
    h.clock.advance(1);
    let task = h
        .svc
        .publish_task(&h.publish("c1", "race", 1_000_000))
        .unwrap();

    // Eight contributors race for one task; exactly one wins.
    let wins: usize = std::thread::scope(|s| {
        let handles: Vec<_> = contributors
            .iter()
            .map(|c| {
                let svc = Arc::clone(&h.svc);
                let req = h.claim(c, task.task_hash);
                let hash = task.task_hash;
                s.spawn(move || svc.claim(&hash, &req).is_ok())
            })
            .collect();
        handles
            .into_iter()
            .map(|j| j.join().unwrap() as usize)
            .sum()
    });
    assert_eq!(wins, 1);

    // The campaign allows two live leases, a contributor two.
    for t in ["a", "b", "c"] {
        h.svc.publish_task(&h.publish("c1", t, 1_000_000)).unwrap();
    }
    let holder = h.svc.task(&task.task_hash).unwrap().lease.unwrap().holder;
    let winner = contributors.iter().find(|c| c.address() == holder).unwrap();
    let other = contributors.iter().find(|c| c.address() != holder).unwrap();
    let a = h.task_hash("c1", "a");
    let b = h.task_hash("c1", "b");
    h.svc.claim(&a, &h.claim(other, a)).unwrap();
    assert!(matches!(
        h.svc.claim(&b, &h.claim(winner, b)),
        Err(ServiceError::Conflict(_))
    ));

    // After expiry a new holder takes the next generation.
    h.clock.advance(h.svc.config().lease_secs + 1);
    let lease = h
        .svc
        .claim(&task.task_hash, &h.claim(other, task.task_hash))
        .unwrap();
    assert_eq!(lease.lease_generation, 2);
    assert!(matches!(
        h.svc.submit(
            &task.task_hash,
            &h.submit(winner, task.task_hash, 1, b"late")
        ),
        Err(ServiceError::Conflict(_))
    ));
}

#[test]
fn stale_and_forged_requests_are_refused() {
    let h = Harness::new();
    let mut req = h.register_campaign("c1", None, 1);
    h.clock.advance(h.svc.config().request_ttl_secs + 1);
    assert!(matches!(
        h.svc.register_campaign(&req),
        Err(ServiceError::Unauthorized(_))
    ));
    req = h.register_campaign("c1", None, 1);
    req.max_concurrent_leases = 9;
    assert!(matches!(
        h.svc.register_campaign(&req),
        Err(ServiceError::Unauthorized(_))
    ));
    let mut other_rates = h.register_campaign("c1", None, 1);
    other_rates.fee_bps = 1;
    assert!(matches!(
        h.svc.register_campaign(&other_rates),
        Err(ServiceError::BadRequest(_))
    ));
    let ok = h.register_campaign("c1", None, 1);
    h.svc.register_campaign(&ok).unwrap();
    // The same signed registration again is idempotent.
    h.svc.register_campaign(&ok).unwrap();
    assert!(matches!(
        h.svc
            .register_campaign(&h.register_campaign("c1", Some(GATE), 1)),
        Err(ServiceError::Conflict(_))
    ));
}

fn funded_campaign(h: &Harness, contributors: &[&flotilla_settlement_core::SigningKey]) -> Bytes32 {
    let c1 = h.campaign_hash("c1");
    h.svc
        .register_campaign(&h.register_campaign("c1", None, 4))
        .unwrap();
    h.svc
        .record_deposit(&c1, &deposit(h, "c1", 1, 5_000_000))
        .unwrap();
    for who in contributors {
        h.svc
            .register_contributor(&h.register_contributor(who, None))
            .unwrap();
    }
    h.clock.advance(1);
    c1
}

#[test]
fn a_stalled_signature_expires_and_cannot_block_the_refund() {
    let h = Harness::with(|c| c.signature_ttl_secs = 600);
    let alice = key("alice");
    let c1 = funded_campaign(&h, &[&alice]);
    let task = h
        .svc
        .publish_task(&h.publish("c1", "t1", 1_000_000))
        .unwrap();
    let lease = h
        .svc
        .claim(&task.task_hash, &h.claim(&alice, task.task_hash))
        .unwrap();
    let out = h
        .svc
        .submit(
            &task.task_hash,
            &h.submit(&alice, task.task_hash, lease.lease_generation, b"solution"),
        )
        .unwrap();
    let deadline = out.signature_expires_at.unwrap();
    assert_eq!(deadline, h.now() + 600);
    assert_eq!(
        h.svc.task(&task.task_hash).unwrap().signature_expires_at,
        Some(deadline)
    );
    let unsigned = h.finalize(&alice, task.task_hash, lease.lease_generation);

    // Alice never signs. Inside the window the unsigned award holds the refund.
    h.clock.set(deadline);
    assert!(matches!(h.svc.refund(&c1), Err(ServiceError::Conflict(_))));
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 4_000_000);

    // After the window the receipt cannot be finalized, and the refund expires the task and
    // returns its bounty in the same transaction.
    h.clock.set(deadline + 1);
    assert!(matches!(
        h.svc.finalize(&task.task_hash, &unsigned),
        Err(ServiceError::Conflict(_))
    ));
    let refund = h.svc.refund(&c1).unwrap().unwrap();
    assert_eq!(refund.record.amount_micro_usd, 5_000_000);
    let view = h.svc.task(&task.task_hash).unwrap();
    assert_eq!(view.state, "expired");
    assert!(view.lease.is_none());
    // The bounty is released exactly once.
    assert_eq!(h.svc.expire_pending_signatures().unwrap(), 0);
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 0);
    assert!(matches!(
        h.svc.finalize(&task.task_hash, &unsigned),
        Err(ServiceError::Conflict(_))
    ));

    // The window never outlasts the sponsor's authorization.
    let h = Harness::with(|c| c.signature_ttl_secs = 400 * 86_400);
    funded_campaign(&h, &[&alice]);
    let task = h.svc.publish_task(&h.publish("c1", "t1", 1_000)).unwrap();
    let lease = h
        .svc
        .claim(&task.task_hash, &h.claim(&alice, task.task_hash))
        .unwrap();
    let out = h
        .svc
        .submit(
            &task.task_hash,
            &h.submit(&alice, task.task_hash, lease.lease_generation, b"solution"),
        )
        .unwrap();
    assert_eq!(
        out.signature_expires_at,
        Some(task.authorization.expires_at)
    );
}

#[test]
fn two_sponsors_use_the_same_campaign_and_task_identifiers() {
    let h = Harness::new();
    let other = key("other-sponsor");
    let mine = h.campaign_hash("c1");
    let theirs = campaign_hash(&other.address(), "c1");
    assert_ne!(mine, theirs);
    h.svc
        .register_campaign(&h.register_campaign("c1", None, 2))
        .unwrap();
    h.svc
        .register_campaign(&h.register_campaign_as(&other, "c1", None, 2))
        .unwrap();
    for (tx, sponsor, hash) in [(1u8, &h.sponsor, mine), (2u8, &other, theirs)] {
        h.svc
            .record_deposit(
                &hash,
                &RecordDeposit {
                    tx_hash: [tx; 32],
                    log_index: 1,
                    campaign_hash: hash,
                    sponsor: sponsor.address(),
                    amount_micro_usd: 2_000_000,
                    finalized_block: 10,
                },
            )
            .unwrap();
        let task = h
            .svc
            .publish_task(&h.publish_as(sponsor, "c1", "t1", 1_000_000))
            .unwrap();
        assert_eq!((task.campaign_hash, task.task_id.as_str()), (hash, "t1"));
    }
    assert_eq!(h.svc.campaign(&mine).unwrap().sponsor, h.sponsor.address());
    assert_eq!(h.svc.campaign(&theirs).unwrap().sponsor, other.address());
    assert_eq!(
        h.svc.campaign(&theirs).unwrap().available_micro_usd,
        1_000_000
    );
    assert_eq!(h.svc.list_tasks(None, None).unwrap().len(), 2);
    assert_eq!(h.svc.list_tasks(Some(&theirs), None).unwrap().len(), 1);

    // An authorization whose campaign hash is not the sponsor's identifier is refused.
    let mut forged = h.publish_as(&other, "c1", "t2", 1);
    forged.campaign_id = "c2".into();
    assert!(matches!(
        h.svc.publish_task(&forged),
        Err(ServiceError::BadRequest(_))
    ));
}

/// A verifier that signals when a run starts and waits for a release.
struct GatedVerifier {
    inner: MockVerifier,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl VerifierRunner for GatedVerifier {
    fn has_verifier(&self, verifier_hash: &Bytes32) -> bool {
        self.inner.has_verifier(verifier_hash)
    }

    fn run(&self, request: &VerificationRequest<'_>) -> Result<VerificationOutcome, VerifierError> {
        self.entered.lock().unwrap().send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        self.inner.run(request)
    }
}

#[test]
fn one_verification_runs_per_lease_generation_and_the_host_caps_them() {
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let runner = Arc::new(GatedVerifier {
        inner: MockVerifier::new(VERIFIER),
        entered: Mutex::new(entered_tx),
        release: Mutex::new(release_rx),
    });
    let h = Harness::with_runner(|c| c.max_concurrent_verifications = 2, runner);
    let (alice, bob) = (key("alice"), key("bob"));
    funded_campaign(&h, &[&alice, &bob]);
    let t1 = h
        .svc
        .publish_task(&h.publish("c1", "t1", 1_000))
        .unwrap()
        .task_hash;
    let t2 = h
        .svc
        .publish_task(&h.publish("c1", "t2", 1_000))
        .unwrap()
        .task_hash;
    h.svc.claim(&t1, &h.claim(&alice, t1)).unwrap();
    h.svc.claim(&t2, &h.claim(&bob, t2)).unwrap();

    std::thread::scope(|s| {
        let first = s.spawn(|| h.svc.submit(&t1, &h.submit(&alice, t1, 1, b"FAIL first")));
        entered.recv().unwrap();
        // The generation's slot is taken: an overlapping submission is refused at once.
        assert!(matches!(
            h.svc.submit(&t1, &h.submit(&alice, t1, 1, b"overlap")),
            Err(ServiceError::Conflict(m)) if m.contains("already running")
        ));
        let second = s.spawn(|| h.svc.submit(&t2, &h.submit(&bob, t2, 1, b"solution")));
        entered.recv().unwrap();
        // Both host permits are in use.
        assert!(matches!(
            h.svc.submit(&t1, &h.submit(&alice, t1, 1, b"third")),
            Err(ServiceError::Busy(_))
        ));
        release.send(()).unwrap();
        release.send(()).unwrap();
        assert!(!first.join().unwrap().unwrap().passed);
        assert!(second.join().unwrap().unwrap().passed);
    });

    // The failed run freed its slot and its permit: the generation can submit again.
    let again = submit_released(&h, &alice, t1, b"solution", &release, &entered);
    assert!(again.passed);
}

fn submit_released(
    h: &Harness,
    who: &flotilla_settlement_core::SigningKey,
    task: Bytes32,
    artifact: &[u8],
    release: &mpsc::Sender<()>,
    entered: &mpsc::Receiver<()>,
) -> flotilla_bounty::api::SubmitOutcome {
    release.send(()).unwrap();
    let out = h
        .svc
        .submit(&task, &h.submit(who, task, 1, artifact))
        .unwrap();
    entered.recv().unwrap();
    out
}

#[test]
fn a_forfeiture_that_misses_its_deadline_never_bricks_an_epoch() {
    let h = Harness::with(|c| c.max_active_leases = 4);
    let (alice, bob) = (key("alice"), key("bob"));
    let c1 = funded_campaign(&h, &[&alice, &bob]);
    let ta = award(&h, &alice, "ta", 1_000_000);
    award(&h, &bob, "tb", 2_000_000);
    let sa = split_gross(1_000_000, 500, 2_000).unwrap();
    h.svc.close_epoch(0).unwrap();
    anchor(&h, 0, T0 + 100);

    // Epoch 1: a forfeiture recorded and exported in time, but anchored at the deadline.
    h.clock.set(T0 + 200);
    h.svc
        .forfeit(&RecordForfeit {
            task_hash: ta,
            reason: ForfeitReason::Plagiarism,
            reason_hash: [9; 32],
        })
        .unwrap();
    let tc = award(&h, &alice, "tc", 1_000_000);
    h.svc.close_epoch(1).unwrap();
    h.svc.export_epoch(1).unwrap();
    let late = T0 + 100 + WINDOW;
    let m1 = anchor(&h, 1, late);
    assert_eq!((m1.forfeit_count, m1.receipt_count), (1, 1));
    // The forfeiture is void: nothing returns to the campaign and the holdback vests.
    assert_eq!(h.svc.forfeit_state(&ta).unwrap(), "void");
    assert_eq!(h.svc.holdback_state(&ta).unwrap(), "vested");
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 1_000_000);
    assert_eq!(
        amount_of(&proofs(&h, 1), &alice.address()),
        u128::from(sa.available + sa.holdback + sa.available)
    );

    // Epoch 2: a forfeiture whose deadline passes before its epoch closes leaves the epoch.
    h.clock.set(late + 10);
    h.svc
        .forfeit(&RecordForfeit {
            task_hash: tc,
            reason: ForfeitReason::Plagiarism,
            reason_hash: [8; 32],
        })
        .unwrap();
    assert_eq!(h.svc.holdback_state(&tc).unwrap(), "forfeit_pending");
    let deadline_c = late + WINDOW;
    h.clock.set(deadline_c);
    h.svc.close_epoch(2).unwrap();
    assert_eq!(h.svc.forfeit_state(&tc).unwrap(), "excluded");
    assert_eq!(h.svc.holdback_state(&tc).unwrap(), "unvested");
    let m2 = anchor(&h, 2, deadline_c);
    assert_eq!(m2.forfeit_count, 0);
    assert_eq!(h.svc.holdback_state(&tc).unwrap(), "vested");
    assert_eq!(h.svc.campaign(&c1).unwrap().available_micro_usd, 1_000_000);
    // Every award is paid in full, and the campaign keeps the rest.
    assert_eq!(proofs(&h, 2).total, 4_000_000);
}

#[test]
fn a_ledger_refuses_to_reopen_under_other_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite3");
    let open = |edit: fn(&mut BountyConfig), coordinator: &str| {
        let mut config = Harness::config(dir.path());
        edit(&mut config);
        let mut parts = Harness::parts(
            Arc::new(ManualClock::new(T0)),
            Arc::new(MockVerifier::new(VERIFIER)),
        );
        parts.coordinator = key(coordinator);
        BountyService::open(config, &path, parts).map(drop)
    };
    open(|_| {}, "coordinator").unwrap();
    open(|_| {}, "coordinator").unwrap();
    let edits: [fn(&mut BountyConfig); 6] = [
        |c| c.chain_id += 1,
        |c| c.vault_contract = [0x11; 20],
        |c| c.fee_bps = 400,
        |c| c.fee_address = [0x12; 20],
        |c| c.holdback_bps = 1_000,
        |c| c.holdback_window_secs = 60,
    ];
    for edit in edits {
        assert!(matches!(
            open(edit, "coordinator"),
            Err(ServiceError::Conflict(_))
        ));
    }
    assert!(matches!(
        open(|_| {}, "another-coordinator"),
        Err(ServiceError::Conflict(_))
    ));
    // A limit that binds no signed record may change.
    open(|c| c.lease_secs = 60, "coordinator").unwrap();
}

#[test]
fn a_fee_without_a_fee_address_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Harness::config(dir.path());
    config.fee_address = [0; 20];
    let parts = Harness::parts(
        Arc::new(ManualClock::new(T0)),
        Arc::new(MockVerifier::new(VERIFIER)),
    );
    assert!(matches!(
        BountyService::in_memory(config, parts),
        Err(ServiceError::BadRequest(_))
    ));
}
