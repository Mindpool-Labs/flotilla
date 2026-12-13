//! The HTTP API.
//!
//! | method | path | auth | what it does |
//! |---|---|---|---|
//! | `GET` | `/healthz` | none | liveness |
//! | `POST` | `/v1/campaigns` | sponsor signature | registers campaign metadata |
//! | `GET` | `/v1/campaigns/{campaign_hash}` | none | one campaign |
//! | `POST` | `/v1/campaigns/{campaign_hash}/deposits` | operator | records a finalized deposit |
//! | `POST` | `/v1/campaigns/{campaign_hash}/refund` | operator | closes the campaign and refunds the sponsor |
//! | `POST` | `/v1/tasks` | sponsor authorization | publishes a task |
//! | `GET` | `/v1/tasks` | none | lists tasks (`campaign_hash`, `state`) |
//! | `GET` | `/v1/tasks/{task_hash}` | none | one task |
//! | `POST` | `/v1/contributors` | contributor signature | registers a contributor |
//! | `POST` | `/v1/tasks/{task_hash}/claim` | contributor signature | creates or renews a lease |
//! | `POST` | `/v1/tasks/{task_hash}/submit` | contributor signature | verifies an artifact |
//! | `GET` | `/v1/tasks/{task_hash}/receipt` | none | the pending unsigned receipt |
//! | `POST` | `/v1/tasks/{task_hash}/finalize` | contributor receipt signature | awards the task |
//! | `POST` | `/v1/tasks/expire-pending` | operator | expires unsigned awards past their window |
//! | `POST` | `/v1/forfeits` | operator | records a forfeiture, settled at the epoch anchor |
//! | `GET` | `/v1/epochs/current` | none | the open epoch |
//! | `POST` | `/v1/epochs/{epoch}/close` | operator | closes the open epoch |
//! | `POST` | `/v1/epochs/{epoch}/export` | operator | writes the epoch records |
//! | `POST` | `/v1/epochs/{epoch}/anchor` | operator | records the anchor and writes the payouts |
//! | `GET` | `/v1/epochs/{epoch}` | none | the epoch manifest |
//! | `GET` | `/v1/bounty-receipts/{task_hash}` | none | a dual-signed receipt |
//!
//! Campaigns and tasks are addressed by their 32-byte hashes in `0x` hex, so two sponsors can use
//! the same identifiers. The operator token is a bearer token. Every error is JSON:
//! `{"error": "..."}`. A server failure answers `{"error": "internal_error"}` and logs the cause.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use flotilla_settlement_core::{parse_hex_fixed, Bytes32};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::api::{
    ClaimTask, EpochStatus, FinalizeTask, PublishTask, RecordAnchor, RecordDeposit, RecordForfeit,
    RegisterCampaign, RegisterContributor, SubmitArtifact,
};
use crate::service::{BountyService, ServiceError};

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        let status = match &self {
            ServiceError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ServiceError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ServiceError::NotFound(_) => StatusCode::NOT_FOUND,
            ServiceError::Conflict(_) | ServiceError::InsufficientFunds { .. } => {
                StatusCode::CONFLICT
            }
            ServiceError::Busy(_) => StatusCode::SERVICE_UNAVAILABLE,
            ServiceError::Store(_) | ServiceError::Io(_) | ServiceError::Internal(_) => {
                tracing::error!(error = %self, "request failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "internal_error" })),
                )
                    .into_response();
            }
        };
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
}

type Svc = Arc<BountyService>;
type ApiResult<T> = Result<Json<T>, ServiceError>;

async fn blocking<T: Send + 'static>(
    svc: &Svc,
    f: impl FnOnce(&BountyService) -> Result<T, ServiceError> + Send + 'static,
) -> ApiResult<T> {
    let svc = svc.clone();
    tokio::task::spawn_blocking(move || f(&svc))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map(Json)
}

fn operator(svc: &BountyService, headers: &HeaderMap) -> Result<(), ServiceError> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match token {
        Some(t) if svc.is_operator(t) => Ok(()),
        _ => Err(ServiceError::Unauthorized(
            "this endpoint needs the operator bearer token".into(),
        )),
    }
}

/// The router of the API over `svc`.
pub fn router(svc: Svc) -> Router {
    let body_limit = svc
        .config()
        .max_artifact_bytes
        .saturating_mul(2)
        .max(1 << 20);
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/campaigns", post(register_campaign))
        .route("/v1/campaigns/:campaign_hash", get(campaign))
        .route("/v1/campaigns/:campaign_hash/deposits", post(deposit))
        .route("/v1/campaigns/:campaign_hash/refund", post(refund))
        .route("/v1/tasks", post(publish_task).get(list_tasks))
        .route("/v1/tasks/expire-pending", post(expire_pending))
        .route("/v1/tasks/:task_hash", get(task))
        .route("/v1/tasks/:task_hash/claim", post(claim))
        .route(
            "/v1/tasks/:task_hash/submit",
            post(submit).layer(DefaultBodyLimit::max(body_limit)),
        )
        .route("/v1/tasks/:task_hash/receipt", get(pending_receipt))
        .route("/v1/tasks/:task_hash/finalize", post(finalize))
        .route("/v1/contributors", post(register_contributor))
        .route("/v1/forfeits", post(forfeit))
        .route("/v1/epochs/current", get(current_epoch))
        .route("/v1/epochs/:epoch", get(epoch_manifest))
        .route("/v1/epochs/:epoch/close", post(close_epoch))
        .route("/v1/epochs/:epoch/export", post(export_epoch))
        .route("/v1/epochs/:epoch/anchor", post(record_anchor))
        .route("/v1/bounty-receipts/:task_hash", get(bounty_receipt))
        .with_state(svc)
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    coordinator: flotilla_settlement_core::Address,
    chain_id: u64,
    #[serde(with = "flotilla_settlement_core::serde_hex::fixed")]
    vault_contract: flotilla_settlement_core::Address,
}

async fn healthz(State(svc): State<Svc>) -> Json<Health> {
    Json(Health {
        status: "ok",
        coordinator: svc.coordinator_address(),
        chain_id: svc.config().chain_id,
        vault_contract: svc.config().vault_contract,
    })
}

async fn register_campaign(
    State(svc): State<Svc>,
    Json(req): Json<RegisterCampaign>,
) -> impl IntoResponse {
    blocking(&svc, move |s| s.register_campaign(&req)).await
}

fn hash_param(kind: &str, text: &str) -> Result<Bytes32, ServiceError> {
    parse_hex_fixed::<32>(text).map_err(|e| ServiceError::BadRequest(format!("{kind}: {e}")))
}

async fn campaign(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("campaign hash", &hash)?;
    blocking(&svc, move |s| s.campaign(&hash)).await
}

async fn deposit(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Path(hash): Path<String>,
    Json(req): Json<RecordDeposit>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    let hash = hash_param("campaign hash", &hash)?;
    blocking(&svc, move |s| s.record_deposit(&hash, &req)).await
}

async fn refund(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    let hash = hash_param("campaign hash", &hash)?;
    blocking(&svc, move |s| s.refund(&hash)).await
}

async fn publish_task(State(svc): State<Svc>, Json(req): Json<PublishTask>) -> impl IntoResponse {
    blocking(&svc, move |s| s.publish_task(&req)).await
}

#[derive(Deserialize)]
struct TaskFilter {
    campaign_hash: Option<String>,
    state: Option<String>,
}

async fn list_tasks(
    State(svc): State<Svc>,
    Query(f): Query<TaskFilter>,
) -> Result<impl IntoResponse, ServiceError> {
    let campaign = f
        .campaign_hash
        .as_deref()
        .map(|h| hash_param("campaign hash", h))
        .transpose()?;
    blocking(&svc, move |s| {
        s.list_tasks(campaign.as_ref(), f.state.as_deref())
    })
    .await
}

async fn task(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("task hash", &hash)?;
    blocking(&svc, move |s| s.task(&hash)).await
}

#[derive(Serialize)]
struct Expired {
    expired: u64,
}

async fn expire_pending(
    State(svc): State<Svc>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    blocking(&svc, |s| {
        Ok(Expired {
            expired: s.expire_pending_signatures()?,
        })
    })
    .await
}

async fn register_contributor(
    State(svc): State<Svc>,
    Json(req): Json<RegisterContributor>,
) -> impl IntoResponse {
    blocking(&svc, move |s| s.register_contributor(&req)).await
}

async fn claim(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
    Json(req): Json<ClaimTask>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("task hash", &hash)?;
    blocking(&svc, move |s| s.claim(&hash, &req)).await
}

async fn submit(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
    Json(req): Json<SubmitArtifact>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("task hash", &hash)?;
    blocking(&svc, move |s| s.submit(&hash, &req)).await
}

async fn pending_receipt(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("task hash", &hash)?;
    blocking(&svc, move |s| s.pending_receipt(&hash)).await
}

async fn finalize(
    State(svc): State<Svc>,
    Path(hash): Path<String>,
    Json(req): Json<FinalizeTask>,
) -> Result<impl IntoResponse, ServiceError> {
    let hash = hash_param("task hash", &hash)?;
    blocking(&svc, move |s| s.finalize(&hash, &req)).await
}

async fn forfeit(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Json(req): Json<RecordForfeit>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    blocking(&svc, move |s| s.forfeit(&req)).await
}

async fn current_epoch(State(svc): State<Svc>) -> impl IntoResponse {
    blocking(&svc, |s| {
        Ok(EpochStatus {
            current_open_epoch: s.current_open_epoch()?,
        })
    })
    .await
}

fn epoch_number(text: &str) -> Result<u64, ServiceError> {
    text.parse()
        .map_err(|_| ServiceError::BadRequest(format!("{text:?} is not an epoch number")))
}

async fn epoch_manifest(
    State(svc): State<Svc>,
    Path(epoch): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    let epoch = epoch_number(&epoch)?;
    blocking(&svc, move |s| s.epoch_manifest(epoch)).await
}

async fn close_epoch(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Path(epoch): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    let epoch = epoch_number(&epoch)?;
    blocking(&svc, move |s| {
        Ok(EpochStatus {
            current_open_epoch: s.close_epoch(epoch)?,
        })
    })
    .await
}

async fn export_epoch(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Path(epoch): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    let epoch = epoch_number(&epoch)?;
    blocking(&svc, move |s| s.export_epoch(epoch)).await
}

async fn record_anchor(
    State(svc): State<Svc>,
    headers: HeaderMap,
    Path(epoch): Path<String>,
    Json(req): Json<RecordAnchor>,
) -> Result<impl IntoResponse, ServiceError> {
    operator(&svc, &headers)?;
    let epoch = epoch_number(&epoch)?;
    blocking(&svc, move |s| s.record_anchor(epoch, &req)).await
}

async fn bounty_receipt(
    State(svc): State<Svc>,
    Path(task_hash): Path<String>,
) -> Result<impl IntoResponse, ServiceError> {
    let task_hash = hash_param("task hash", &task_hash)?;
    blocking(&svc, move |s| s.bounty_receipt(&task_hash)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body(response: Response) -> (StatusCode, String) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_server_failure_hides_its_cause() {
        for e in [
            ServiceError::Store("/srv/ledger.sqlite3: database is locked".into()),
            ServiceError::Internal("verifier output capture failed".into()),
            ServiceError::Io(std::io::Error::other("/srv/bundles/3: denied")),
        ] {
            let (status, text) = body(e.into_response()).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(text, r#"{"error":"internal_error"}"#);
        }
        let (status, text) = body(ServiceError::Busy("full".into()).into_response()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(text.contains("busy: full"), "{text}");
        let (status, text) = body(ServiceError::Conflict("taken".into()).into_response()).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(text.contains("conflict: taken"), "{text}");
    }
}
