//! The HTTP API over a loopback socket.
#![forbid(unsafe_code)]

mod common;

use common::*;
use flotilla_bounty::api::{AwardView, LeaseView, SubmitOutcome, TaskView};
use flotilla_settlement_core::format_hex;
use serde_json::{json, Value};

#[tokio::test]
async fn the_api_runs_a_task_to_an_award_and_guards_operator_endpoints() {
    let h = Harness::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = flotilla_bounty::http::router(h.svc.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let http = reqwest::Client::new();
    let post = |path: &str, body: Value| http.post(format!("{base}{path}")).json(&body);

    let health: Value = http
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(
        health["coordinator"],
        format_hex(&key("coordinator").address())
    );

    let r = post("/v1/campaigns", json!(h.register_campaign("c1", None, 2)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let deposit = json!({
        "tx_hash": format_hex(&[1u8; 32]),
        "log_index": 0,
        "campaign_hash": format_hex(&h.campaign_hash("c1")),
        "sponsor": format_hex(&h.sponsor.address()),
        "amount_micro_usd": 2_000_000u64,
        "finalized_block": 5,
    });
    let deposits = format!(
        "/v1/campaigns/{}/deposits",
        format_hex(&h.campaign_hash("c1"))
    );
    let r = post(&deposits, deposit.clone()).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = post(&deposits, deposit.clone())
        .bearer_auth("wrong-token-wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = post(&deposits, deposit)
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let task: TaskView = post("/v1/tasks", json!(h.publish("c1", "t1", 1_500_000)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = post("/v1/tasks", json!(h.publish("c1", "t2", 1_000_000)))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        409,
        "the remaining balance does not cover a second task"
    );
    let listed: Vec<TaskView> = http
        .get(format!(
            "{base}/v1/tasks?campaign_hash={}&state=open",
            format_hex(&h.campaign_hash("c1"))
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed, vec![task.clone()]);

    let alice = key("alice");
    assert_eq!(
        post(
            "/v1/contributors",
            json!(h.register_contributor(&alice, None))
        )
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let t1 = format!("/v1/tasks/{}", format_hex(&task.task_hash));
    let lease: LeaseView = post(
        &format!("{t1}/claim"),
        json!(h.claim(&alice, task.task_hash)),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let out: SubmitOutcome = post(
        &format!("{t1}/submit"),
        json!(h.submit(&alice, task.task_hash, lease.lease_generation, b"answer")),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert!(out.passed);
    let award: AwardView = post(
        &format!("{t1}/finalize"),
        json!(h.finalize(&alice, task.task_hash, lease.lease_generation)),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let fetched: AwardView = http
        .get(format!(
            "{base}/v1/bounty-receipts/{}",
            format_hex(&task.task_hash)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched, award);

    assert_eq!(
        http.get(format!("{base}/v1/epochs/0"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        post("/v1/epochs/0/close", json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let closed: Value = post("/v1/epochs/0/close", json!({}))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(closed["current_open_epoch"], 1);
    let manifest: Value = post("/v1/epochs/0/export", json!({}))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["lane"], "bounty");
    assert_eq!(manifest["receipt_count"], 1);
    let published: Value = http
        .get(format!("{base}/v1/epochs/0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(published, manifest);
    let error: Value = http
        .get(format!("{base}/v1/bounty-receipts/0x12"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(error["error"].as_str().unwrap().contains("task hash"));
    // A display identifier is not an address.
    let r = http
        .get(format!("{base}/v1/tasks/t1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}
