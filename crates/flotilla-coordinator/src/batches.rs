//! The batch lane: many chat requests stored at once and run in the background when providers
//! have spare capacity.
//!
//! ## Submission
//!
//! ```text
//! POST /v1/batches
//! {
//!   "model": "m-1",
//!   "flotilla_privacy_class": "p0",          optional; the key's default class otherwise
//!   "completion_window": "24h",              optional; only "24h"
//!   "requests": [
//!     { "custom_id": "r-1", "body": { "messages": [..], "max_tokens": 64 } },
//!     ..
//!   ]
//! }
//! ```
//!
//! | check | answer when it fails |
//! |---|---|
//! | bearer key | `401 invalid_api_key` |
//! | body at most [`MAX_BATCH_BODY_BYTES`] | `413` |
//! | 1 to [`MAX_BATCH_ITEMS`] requests, each `custom_id` 1 to [`MAX_CUSTOM_ID_BYTES`] bytes and unique | `400 invalid_request` |
//! | each `body` is a valid chat request, at most `max_request_bytes`, not streamed | `400` |
//! | a `body` that names a model or a privacy class names the batch's own | `400 model_mismatch` or `400 privacy_class_mismatch` |
//! | the model is priced | `404 model_not_found` |
//! | the class is one this coordinator can ever serve | `503 no_eligible_capacity` |
//! | the key's unreserved credit covers the worst case of every item | `402 insufficient_credit` |
//!
//! A batch never runs below its privacy class. An item waits in the queue until a session at
//! its class or above has spare capacity.
//!
//! ## Reads and cancel
//!
//! `GET /v1/batches/{id}`, `GET /v1/batches/{id}/output` and `POST /v1/batches/{id}/cancel`
//! answer `404 batch_not_found` for a batch the caller's consumer does not own, exactly as for
//! a batch that does not exist.
//!
//! The output holds one JSON line per finished item, in item order. It is streamed: the
//! coordinator reads [`OUTPUT_PAGE_ITEMS`] items at a time and never holds the whole output in
//! memory. The owner check runs before the first byte is sent.
//!
//! ```text
//! {"custom_id":"r-1","status":"succeeded","response":{..chat.completion..},"receipt_job_hash":"0x..","error":null}
//! {"custom_id":"r-2","status":"failed","response":null,"receipt_job_hash":null,"error":{"code":"..","message":".."}}
//! ```
//!
//! ## The worker
//!
//! [`spawn_batch_worker`] claims queued items only while some session keeps at least
//! `interactive_headroom` free slots after taking one, so interactive requests keep priority.
//! The hub checks the headroom again under its lock when it dispatches the item. Each item
//! runs through the same placement, receipt check, countersignature and recording path as an
//! interactive job, so every finished item has a dual-signed EIP-712 receipt.
//!
//! Each run of an item makes exactly one provider dispatch. A retryable failure queues the
//! item again, so `max_attempts` bounds the total dispatches of one item.
//!
//! A claimed item holds a lease of `lease` from its claim. When a worker starts, it queues
//! again only the running items whose lease has ended, so it never takes over the items of
//! another live worker. The lease must be longer than the longest run of one item.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use flotilla_protocol::ledger::split_receipt;
use flotilla_protocol::{ModelId, PrivacyClass};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;

use crate::api::{
    authenticate, eligible_classes, input_token_bound, insufficient_credit, no_capacity,
    output_token_bound, prepare, run_batch_item, ApiError, BatchJobOutcome,
};
use crate::hub::{batch_eligible, free_slots};
use crate::ledger_store::{
    BatchItemRecord, BatchItemRef, BatchItemStatus, BatchRecord, BatchWorkItem, ItemError,
    LedgerStoreError, NewBatch, NewBatchItem,
};
use crate::{unix_now, CoordinatorState, MAX_PLAINTEXT_CLASS};

/// The most requests one batch may hold.
pub const MAX_BATCH_ITEMS: usize = 1000;
/// The largest batch submission body, in bytes.
pub const MAX_BATCH_BODY_BYTES: usize = 4 * 1024 * 1024;
/// The longest `custom_id`, in bytes.
pub const MAX_CUSTOM_ID_BYTES: usize = 64;
/// The prefix of every batch identifier.
pub const BATCH_ID_PREFIX: &str = "batch_";
/// The longest batch identifier the routes accept, in bytes.
const MAX_BATCH_ID_BYTES: usize = 64;
/// The items `GET /v1/batches/{batch_id}/output` reads from the ledger at a time.
pub const OUTPUT_PAGE_ITEMS: usize = 16;

/// How the batch worker runs.
#[derive(Debug, Clone)]
pub struct BatchWorkerConfig {
    /// The most batch items in flight at once.
    pub concurrency: usize,
    /// The free slots a session must still have after it takes a batch item.
    pub interactive_headroom: u32,
    /// The most attempts for one item before it fails.
    pub max_attempts: u32,
    /// How often the worker looks for queued items when nothing wakes it sooner.
    pub poll_interval: Duration,
    /// How long a claimed item stays leased to this worker. Must exceed one item's longest run.
    pub lease: Duration,
}

impl Default for BatchWorkerConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            interactive_headroom: 1,
            max_attempts: 3,
            poll_interval: Duration::from_secs(1),
            lease: Duration::from_secs(900),
        }
    }
}

impl BatchWorkerConfig {
    /// Checks the configuration.
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        if self.concurrency == 0 || self.concurrency > 1024 {
            return Err(crate::ConfigError::Invalid(
                "the batch concurrency must be 1 to 1024",
            ));
        }
        if !(1..=10).contains(&self.max_attempts) {
            return Err(crate::ConfigError::Invalid(
                "the batch attempt limit must be 1 to 10",
            ));
        }
        if self.poll_interval.is_zero() {
            return Err(crate::ConfigError::Invalid(
                "the batch poll interval must not be zero",
            ));
        }
        if self.lease.as_secs() == 0 {
            return Err(crate::ConfigError::Invalid(
                "the batch lease must be at least one second",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    model: String,
    #[serde(default)]
    flotilla_privacy_class: Option<PrivacyClass>,
    #[serde(default)]
    completion_window: Option<String>,
    requests: Vec<BatchRequestItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequestItem {
    custom_id: String,
    body: Map<String, Value>,
}

/// A checked submission, ready to store.
#[derive(Debug)]
pub(crate) struct CheckedBatch {
    pub(crate) model: ModelId,
    pub(crate) class: Option<PrivacyClass>,
    pub(crate) items: Vec<CheckedItem>,
}

/// One checked request of a submission.
#[derive(Debug)]
pub(crate) struct CheckedItem {
    pub(crate) custom_id: String,
    pub(crate) prompt_json: String,
    pub(crate) prompt_bytes: u64,
    pub(crate) message_count: u64,
    pub(crate) max_tokens: Option<u32>,
}

/// Parses and checks a submission body. The privacy class is settled later, against the key.
pub(crate) fn parse_batch(body: &[u8], max_request_bytes: usize) -> Result<CheckedBatch, ApiError> {
    let invalid = |m: String| ApiError::bad_request("invalid_request", m);
    let req: BatchRequest =
        serde_json::from_slice(body).map_err(|e| invalid(format!("invalid batch: {e}")))?;
    if req.completion_window.as_deref().is_some_and(|w| w != "24h") {
        return Err(invalid("completion_window must be 24h".into()));
    }
    if req.requests.is_empty() || req.requests.len() > MAX_BATCH_ITEMS {
        return Err(invalid(format!(
            "requests must hold 1 to {MAX_BATCH_ITEMS} requests"
        )));
    }
    let model = ModelId::new(req.model).map_err(|e| invalid(format!("model: {e}")))?;
    let class = req.flotilla_privacy_class;
    let mut seen = HashSet::new();
    let mut items = Vec::with_capacity(req.requests.len());
    for (index, item) in req.requests.into_iter().enumerate() {
        let id = &item.custom_id;
        if id.is_empty() || id.len() > MAX_CUSTOM_ID_BYTES || id.chars().any(char::is_control) {
            return Err(invalid(format!(
                "request {index}: custom_id must be 1 to {MAX_CUSTOM_ID_BYTES} bytes with no control characters"
            )));
        }
        if !seen.insert(id.clone()) {
            return Err(invalid(format!(
                "request {index}: custom_id {id:?} appears twice"
            )));
        }
        let mut body = item.body;
        match body.get("model") {
            None => {}
            Some(Value::String(m)) if m == model.as_str() => {}
            Some(_) => {
                return Err(ApiError::bad_request(
                    "model_mismatch",
                    format!("request {index}: the body names another model than the batch"),
                ))
            }
        }
        if body.get("stream").is_some_and(|v| v != &Value::Bool(false)) {
            return Err(ApiError::bad_request(
                "parameters_unsupported",
                format!("request {index}: a batch request cannot be streamed"),
            ));
        }
        if body.contains_key("stream_options") {
            return Err(ApiError::bad_request(
                "parameters_unsupported",
                format!("request {index}: stream_options is not supported in a batch"),
            ));
        }
        if let Some(named) = body.get("flotilla_privacy_class") {
            let named: PrivacyClass = serde_json::from_value(named.clone()).map_err(|_| {
                invalid(format!(
                    "request {index}: flotilla_privacy_class is not valid"
                ))
            })?;
            // Every item runs at the batch's class: no item may ask for another one, higher or
            // lower.
            if Some(named) != class {
                return Err(ApiError::bad_request(
                    "privacy_class_mismatch",
                    format!(
                        "request {index}: flotilla_privacy_class must equal the batch's flotilla_privacy_class"
                    ),
                ));
            }
            body.remove("flotilla_privacy_class");
        }
        body.insert("model".into(), Value::String(model.to_string()));
        body.insert("stream".into(), Value::Bool(false));
        let bytes = serde_json::to_vec(&body).map_err(|_| ApiError::internal())?;
        if bytes.len() > max_request_bytes {
            return Err(invalid(format!(
                "request {index}: the body exceeds {max_request_bytes} bytes"
            )));
        }
        let p = prepare(&bytes).map_err(|e| {
            ApiError::new(
                e.status(),
                e.code(),
                format!("request {index}: {}", e.message()),
            )
        })?;
        items.push(CheckedItem {
            custom_id: item.custom_id,
            prompt_json: p.prompt_json,
            prompt_bytes: p.prompt_bytes,
            message_count: p.message_count,
            max_tokens: p.max_tokens,
        });
    }
    Ok(CheckedBatch {
        model,
        class,
        items,
    })
}

fn batch_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "batch_not_found",
        "no batch with this identifier is visible to this API key",
    )
}

fn valid_batch_id(id: &str) -> bool {
    id.len() <= MAX_BATCH_ID_BYTES
        && id
            .strip_prefix(BATCH_ID_PREFIX)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn new_batch_id() -> String {
    format!("{BATCH_ID_PREFIX}{}", uuid::Uuid::new_v4().simple())
}

/// The published form of a batch.
pub(crate) fn batch_json(b: &BatchRecord) -> Value {
    json!({
        "id": b.batch_id,
        "object": "batch",
        "endpoint": "/v1/chat/completions",
        "model": b.model_id.as_str(),
        "flotilla_privacy_class": b.privacy_class,
        "completion_window": "24h",
        "status": b.status.as_str(),
        "created_at": b.created_at,
        "completed_at": b.completed_at,
        "cancelled_at": b.cancelled_at,
        "reserved_micro_usd": b.reserved_micro_usd,
        "request_counts": {
            "total": b.counts.total,
            "queued": b.counts.queued,
            "running": b.counts.running,
            "completed": b.counts.succeeded,
            "failed": b.counts.failed,
            "cancelled": b.counts.cancelled,
        },
    })
}

/// One output line of a finished item, or `None` for an item that has not ended.
pub(crate) fn output_line(item: &BatchItemRecord) -> Option<Value> {
    if !item.status.is_terminal() {
        return None;
    }
    let response = item
        .response_json
        .as_deref()
        .and_then(|r| serde_json::from_str::<Value>(r).ok());
    let error = match (&item.error_code, item.status) {
        (_, BatchItemStatus::Succeeded) => Value::Null,
        (Some(code), _) => json!({ "code": code, "message": item.error_message }),
        (None, _) => json!({ "code": item.status.as_str(), "message": Value::Null }),
    };
    Some(json!({
        "custom_id": item.custom_id,
        "status": item.status.as_str(),
        "response": response,
        "receipt_job_hash": item.receipt_job_hash,
        "error": error,
    }))
}

async fn ledger_call<T, F>(state: &CoordinatorState, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&crate::ledger_store::LedgerStore) -> Result<T, LedgerStoreError> + Send + 'static,
{
    let ledger = Arc::clone(state.ledger());
    tokio::task::spawn_blocking(move || f(&ledger))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| match e {
            LedgerStoreError::InsufficientCredit => insufficient_credit(),
            e => {
                tracing::error!(error = %e, "a batch ledger call failed");
                ApiError::internal()
            }
        })
}

/// `POST /v1/batches`.
pub(crate) async fn create_batch(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let key = authenticate(&state, &headers).await?;
    let checked = parse_batch(&body, state.config().max_request_bytes)?;
    let price = state.price(&checked.model).cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "model_not_found",
            format!("model {} is not offered", checked.model),
        )
    })?;
    let class = checked.class.unwrap_or(key.default_privacy_class);
    if class > MAX_PLAINTEXT_CLASS || class > state.config().max_accepted_class {
        // The class can never be served here. Refuse now instead of holding credit forever.
        let snapshots = state.hub().snapshots();
        return Err(no_capacity(
            class,
            eligible_classes(&snapshots, &checked.model),
        ));
    }
    let max_response_bytes = state.config().max_response_bytes;
    let mut items = Vec::with_capacity(checked.items.len());
    for item in checked.items {
        let reservation = split_receipt(
            0,
            0,
            &price,
            input_token_bound(item.prompt_bytes, item.message_count),
            output_token_bound(item.max_tokens, max_response_bytes),
        )
        .map_err(|_| insufficient_credit())?
        .amount;
        items.push(NewBatchItem {
            custom_id: item.custom_id,
            prompt_json: item.prompt_json,
            prompt_bytes: item.prompt_bytes,
            message_count: item.message_count,
            max_tokens: item.max_tokens,
            reservation_micro_usd: reservation,
        });
    }
    let batch_id = new_batch_id();
    let model = checked.model;
    let record = ledger_call(&state, move |ledger| {
        ledger.create_batch(&NewBatch {
            batch_id: &batch_id,
            key_hash: &key.key_hash,
            consumer_id: &key.consumer_id,
            model: &model,
            privacy_class: class,
            items: &items,
            now: unix_now(),
        })
    })
    .await?;
    state.batch_wake().notify_one();
    Ok((StatusCode::OK, Json(batch_json(&record))).into_response())
}

/// `GET /v1/batches/{batch_id}`.
pub(crate) async fn get_batch(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    Path(batch_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let key = authenticate(&state, &headers).await?;
    if !valid_batch_id(&batch_id) {
        return Err(batch_not_found());
    }
    let record = ledger_call(&state, move |l| l.get_batch(&batch_id, &key.consumer_id))
        .await?
        .ok_or_else(batch_not_found)?;
    Ok(Json(batch_json(&record)))
}

/// `GET /v1/batches/{batch_id}/output`.
pub(crate) async fn batch_output(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    Path(batch_id): Path<String>,
) -> Result<Response, ApiError> {
    let key = authenticate(&state, &headers).await?;
    if !valid_batch_id(&batch_id) {
        return Err(batch_not_found());
    }
    // The owner check runs before any output is streamed.
    let owner_check = batch_id.clone();
    ledger_call(&state, move |l| l.get_batch(&owner_check, &key.consumer_id))
        .await?
        .ok_or_else(batch_not_found)?;
    let ledger = Arc::clone(state.ledger());
    let pages = futures_util::stream::try_unfold(
        (ledger, batch_id, None::<u64>, false),
        |(ledger, batch_id, after, done)| async move {
            if done {
                return Ok(None);
            }
            let (l, id) = (Arc::clone(&ledger), batch_id.clone());
            let page = tokio::task::spawn_blocking(move || {
                l.finished_batch_items_page(&id, after, OUTPUT_PAGE_ITEMS)
            })
            .await
            .map_err(std::io::Error::other)?
            .map_err(|e| {
                tracing::error!(error = %e, "reading batch output failed");
                std::io::Error::other("the batch output could not be read")
            })?;
            let done = page.len() < OUTPUT_PAGE_ITEMS;
            let after = page.last().map(|i| i.item_index).or(after);
            let mut text = String::new();
            for line in page.iter().filter_map(output_line) {
                text.push_str(&line.to_string());
                text.push('\n');
            }
            Ok::<_, std::io::Error>(Some((Bytes::from(text), (ledger, batch_id, after, done))))
        },
    );
    let mut response = Body::from_stream(pages).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/jsonl"),
    );
    Ok(response)
}

/// `POST /v1/batches/{batch_id}/cancel`.
pub(crate) async fn cancel_batch(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    Path(batch_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let key = authenticate(&state, &headers).await?;
    if !valid_batch_id(&batch_id) {
        return Err(batch_not_found());
    }
    let record = ledger_call(&state, move |l| {
        l.cancel_batch(&batch_id, &key.consumer_id, unix_now())
    })
    .await?
    .ok_or_else(batch_not_found)?;
    state.batch_wake().notify_one();
    Ok(Json(batch_json(&record)))
}

/// The batch items the live sessions can take now for `(model, class)` while each keeps more
/// than `headroom` free slots.
fn spare_slots(
    state: &CoordinatorState,
    model: &ModelId,
    class: PrivacyClass,
    headroom: u32,
) -> usize {
    state
        .hub()
        .snapshots()
        .iter()
        .filter(|s| batch_eligible(s, model, class, headroom))
        .map(|s| (free_slots(s) - headroom) as usize)
        .sum()
}

/// Starts the batch worker. Running items whose lease has ended, such as those a previous
/// process left, are queued again first.
pub fn spawn_batch_worker(
    state: CoordinatorState,
    config: BatchWorkerConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let ledger = Arc::clone(state.ledger());
        match tokio::task::spawn_blocking(move || ledger.recover_running_batch_items(unix_now()))
            .await
        {
            Ok(Ok(n)) if n > 0 => tracing::info!(items = n, "queued interrupted batch items again"),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "could not recover batch items"),
            Err(e) => tracing::error!(error = %e, "the ledger task failed"),
        }
        let permits = Arc::new(Semaphore::new(config.concurrency));
        loop {
            batch_tick(&state, &config, &permits).await;
            tokio::select! {
                _ = state.batch_wake().notified() => {}
                _ = tokio::time::sleep(config.poll_interval) => {}
            }
        }
    })
}

/// One pass of the worker: claims as many queued items as there are permits and spare slots.
async fn batch_tick(
    state: &CoordinatorState,
    config: &BatchWorkerConfig,
    permits: &Arc<Semaphore>,
) {
    let ledger = Arc::clone(state.ledger());
    let lanes = match tokio::task::spawn_blocking(move || ledger.queued_batch_lanes()).await {
        Ok(Ok(lanes)) => lanes,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not list batch lanes");
            return;
        }
        Err(_) => return,
    };
    for (model, class) in lanes {
        let spare = spare_slots(state, &model, class, config.interactive_headroom);
        for _ in 0..spare {
            let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
                return;
            };
            let ledger = Arc::clone(state.ledger());
            let lane = model.clone();
            let lease_secs = config.lease.as_secs();
            let claimed = tokio::task::spawn_blocking(move || {
                ledger.claim_next_batch_item(&lane, class, unix_now(), lease_secs)
            })
            .await;
            let item = match claimed {
                Ok(Ok(Some(item))) => item,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "could not claim a batch item");
                    break;
                }
                Err(_) => break,
            };
            let state = state.clone();
            let config = config.clone();
            tokio::spawn(async move {
                let wake = run_claimed(&state, &config, item).await;
                drop(permit);
                // An item that found no capacity waits for the next poll, so a session the
                // scheduler refuses cannot make the worker spin.
                if wake {
                    state.batch_wake().notify_one();
                }
            });
        }
    }
}

/// Runs one claimed item and settles its row. Returns whether the worker should look for more
/// work at once.
async fn run_claimed(
    state: &CoordinatorState,
    config: &BatchWorkerConfig,
    item: BatchWorkItem,
) -> bool {
    let outcome = run_batch_item(state, &item, config.interactive_headroom).await;
    let wake = outcome != BatchJobOutcome::NoCapacity;
    let ledger = Arc::clone(state.ledger());
    let max_attempts = config.max_attempts;
    let result = tokio::task::spawn_blocking(move || {
        let at = BatchItemRef {
            batch_id: &item.batch_id,
            item_index: item.item_index,
        };
        let now = unix_now();
        match outcome {
            BatchJobOutcome::Succeeded => Ok(()),
            BatchJobOutcome::NoCapacity => ledger.requeue_batch_item(at, now).map(drop),
            BatchJobOutcome::Retryable { code, message } => ledger
                .retry_or_fail_batch_item(
                    at,
                    max_attempts,
                    ItemError {
                        code,
                        message: &message,
                    },
                    now,
                )
                .map(drop),
            BatchJobOutcome::Failed { code, message } => ledger
                .fail_batch_item(
                    at,
                    ItemError {
                        code,
                        message: &message,
                    },
                    now,
                )
                .map(drop),
        }
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "could not settle a batch item"),
        Err(e) => tracing::error!(error = %e, "the ledger task failed"),
    }
    wake
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(v: Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    fn item(id: &str) -> Value {
        json!({ "custom_id": id, "body": { "messages": [{"role": "user", "content": "hi"}], "max_tokens": 8 } })
    }

    #[test]
    fn parses_a_batch_and_forwards_only_whitelisted_fields() {
        let b = parse_batch(
            &body(json!({
                "model": "m-1",
                "completion_window": "24h",
                "requests": [item("a"), {
                    "custom_id": "b",
                    "body": {"model": "m-1", "messages": [{"role": "user", "content": "yo"}], "user": "x", "stream": false}
                }],
            })),
            1 << 20,
        )
        .unwrap();
        assert_eq!(b.model.as_str(), "m-1");
        assert_eq!(b.class, None);
        assert_eq!(b.items.len(), 2);
        assert_eq!(b.items[0].max_tokens, Some(8));
        let prompt: Value = serde_json::from_str(&b.items[1].prompt_json).unwrap();
        assert_eq!(
            prompt,
            json!({"messages": [{"role": "user", "content": "yo"}]})
        );
    }

    #[test]
    fn refuses_bad_batches() {
        let many: Vec<Value> = (0..=MAX_BATCH_ITEMS)
            .map(|i| item(&i.to_string()))
            .collect();
        let cases = [
            (json!({"model": "m-1", "requests": []}), "invalid_request"),
            (json!({"model": "m-1", "requests": many}), "invalid_request"),
            (
                json!({"model": "m-1", "requests": [item("a"), item("a")]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "requests": [item("")]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "requests": [item(&"x".repeat(65))]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "requests": [item("a\n")]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "completion_window": "1h", "requests": [item("a")]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "extra": 1, "requests": [item("a")]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "requests": [{"custom_id": "a", "body": {"model": "m-2", "messages": [{"role": "user", "content": "x"}]}}]}),
                "model_mismatch",
            ),
            (
                json!({"model": "m-1", "requests": [{"custom_id": "a", "body": {"stream": true, "messages": [{"role": "user", "content": "x"}]}}]}),
                "parameters_unsupported",
            ),
            (
                json!({"model": "m-1", "requests": [{"custom_id": "a", "body": {"messages": []}}]}),
                "invalid_request",
            ),
            (
                json!({"model": "m-1", "requests": [{"custom_id": "a", "body": {"tools": [], "messages": [{"role": "user", "content": "x"}]}}]}),
                "parameters_unsupported",
            ),
        ];
        for (b, code) in cases {
            let e = parse_batch(&body(b.clone()), 1 << 20).unwrap_err();
            assert_eq!(e.code(), code, "{b}");
        }
    }

    #[test]
    fn an_item_cannot_name_another_privacy_class_than_the_batch() {
        let with = |batch: Option<&str>, item_class: &str| {
            let mut b = json!({
                "model": "m-1",
                "requests": [{"custom_id": "a", "body": {
                    "messages": [{"role": "user", "content": "x"}],
                    "flotilla_privacy_class": item_class,
                }}],
            });
            if let Some(c) = batch {
                b["flotilla_privacy_class"] = json!(c);
            }
            parse_batch(&body(b), 1 << 20)
        };
        assert_eq!(
            with(Some("p1"), "p0").unwrap_err().code(),
            "privacy_class_mismatch"
        );
        assert_eq!(
            with(None, "p0").unwrap_err().code(),
            "privacy_class_mismatch"
        );
        assert_eq!(
            with(Some("p0"), "p1").unwrap_err().code(),
            "privacy_class_mismatch"
        );
        let ok = with(Some("p0"), "p0").unwrap();
        assert_eq!(ok.class, Some(PrivacyClass::P0));
        assert!(!ok.items[0].prompt_json.contains("flotilla_privacy_class"));
    }

    #[test]
    fn refuses_an_item_above_the_request_size_limit() {
        let b = json!({"model": "m-1", "requests": [{"custom_id": "a", "body": {
            "messages": [{"role": "user", "content": "x".repeat(200)}],
        }}]});
        assert_eq!(
            parse_batch(&body(b), 100).unwrap_err().code(),
            "invalid_request"
        );
    }

    #[test]
    fn batch_ids_are_checked_before_any_lookup() {
        assert!(valid_batch_id(&new_batch_id()));
        for bad in [
            "",
            "batch_",
            "batch_xyz",
            "other_abc",
            &format!("batch_{}", "a".repeat(64)),
        ] {
            assert!(!valid_batch_id(bad), "{bad}");
        }
    }

    #[test]
    fn output_lines_cover_finished_items_only() {
        let base = BatchItemRecord {
            item_index: 0,
            custom_id: "a".into(),
            status: BatchItemStatus::Queued,
            attempts: 0,
            response_json: None,
            receipt_job_hash: None,
            error_code: None,
            error_message: None,
        };
        assert!(output_line(&base).is_none());
        let done = BatchItemRecord {
            status: BatchItemStatus::Succeeded,
            response_json: Some(r#"{"object":"chat.completion"}"#.into()),
            receipt_job_hash: Some("0xab".into()),
            ..base.clone()
        };
        assert_eq!(
            output_line(&done).unwrap(),
            json!({"custom_id": "a", "status": "succeeded", "response": {"object": "chat.completion"}, "receipt_job_hash": "0xab", "error": null})
        );
        let failed = BatchItemRecord {
            status: BatchItemStatus::Failed,
            error_code: Some("provider_failed".into()),
            error_message: Some("m".into()),
            ..base
        };
        assert_eq!(
            output_line(&failed).unwrap()["error"],
            json!({"code": "provider_failed", "message": "m"})
        );
    }

    #[test]
    fn the_worker_configuration_is_checked() {
        BatchWorkerConfig::default().validate().unwrap();
        for bad in [
            BatchWorkerConfig {
                concurrency: 0,
                ..Default::default()
            },
            BatchWorkerConfig {
                max_attempts: 0,
                ..Default::default()
            },
            BatchWorkerConfig {
                poll_interval: Duration::ZERO,
                ..Default::default()
            },
            BatchWorkerConfig {
                lease: Duration::from_millis(500),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
