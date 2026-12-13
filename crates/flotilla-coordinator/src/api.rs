//! The consumer HTTP API.
//!
//! | route | auth | answer |
//! |---|---|---|
//! | `GET /healthz` | none | `{"status":"ok","providers_online":N,"models":[..]}` |
//! | `GET /v1/models` | none | OpenAI model list with privacy classes and prices |
//! | `GET /v1/receipts/{job_hash}` | none | the dual-signed receipt, its domain and its split |
//! | `GET /v1/epochs/{epoch}` | none | the epoch's receipt root and the cumulative payout root |
//! | `POST /v1/chat/completions` | bearer key | OpenAI chat completion, streamed as SSE or as one JSON body |
//! | `POST /v1/batches` | bearer key | stores a batch of chat requests (see [`crate::batches`]) |
//! | `GET /v1/batches/{batch_id}` | bearer key, owner only | the batch and its request counts |
//! | `GET /v1/batches/{batch_id}/output` | bearer key, owner only | one JSON line per finished item |
//! | `POST /v1/batches/{batch_id}/cancel` | bearer key, owner only | cancels the queued items |
//! | `GET /v1/canaries` | none | recent spot-check results, without prompts (see [`crate::canary`]) |
//! | `GET /v1/sealed/providers` | none | the attested P1 sessions serving a model (see [`crate::sealed`]) |
//! | `POST /v1/sealed/chat/completions` | bearer key | relays a sealed P1 request and its sealed output (see [`crate::sealed`]) |
//! | `GET /ws/provider` | signed session | the provider WebSocket (see [`crate::hub`]) |
//!
//! ## A chat completion
//!
//! 1. The bearer key is hashed and looked up. The key must have a positive balance.
//! 2. The privacy class is `flotilla_privacy_class` if the request names one, else the key's
//!    default. The job never runs below that class: if no session can take it, the answer is
//!    `503` with code `no_eligible_capacity` and the classes that do have capacity now. This
//!    route sends the prompt in plaintext, so it serves P0 only (see
//!    [`crate::MAX_PLAINTEXT_CLASS`]); P1 requests go through [`crate::sealed`].
//! 3. The coordinator reserves the worst-case cost of the job on the key: the price of the
//!    largest token counts the receipt checks below can accept. If the key's unreserved credit
//!    does not cover it, the answer is `402`. The reservation is settled when the receipt is
//!    recorded, and released in full on any other ending.
//! 4. The scheduler ranks eligible sessions by estimated time to finish and picks one in the
//!    tie band. The hub checks the pick again when it dispatches.
//! 5. A retryable `job_failed` (or a lost session) before any content reaches the consumer
//!    moves the job to the next eligible provider, up to three attempts in total. After content
//!    reaches the consumer the job is never moved.
//! 6. If the consumer goes away, the coordinator sends `job_cancel` at once and still records
//!    the receipt for the tokens already generated. The provider has one fixed grace period
//!    from the cancel to end the job.
//! 7. A job that streams more than `max_response_bytes` is cancelled and fails with `502`.
//! 8. The coordinator counts the prompt bytes it sent and the completion bytes it received.
//!    It refuses a receipt whose fields differ from the dispatch, or whose token counts exceed
//!    what those bytes can carry; only then does it countersign and record the receipt.
//! 9. If the receipt is refused, or cannot be countersigned or recorded, the job fails: a
//!    non-streaming request gets `502` with code `settlement_failed`, and a stream ends with an
//!    error event in place of `[DONE]`. A completion is never reported without its receipt.
//!
//! The token bounds rest on one fact: a byte-level tokenizer yields at least one byte of text
//! per token, apart from a few special tokens.
//!
//! ```text
//! output_tokens == 0                                       (when no completion byte was streamed)
//! output_tokens <= completion_bytes + 4
//! output_tokens <= max_tokens                              (when the request sets it)
//! input_tokens  <= prompt_bytes + 8 * messages + 32        (chat template overhead)
//! ```

use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use flotilla_protocol::canary::MAX_TOP_LOGPROBS;
use flotilla_protocol::ledger::{split_receipt, ModelPrice};
use flotilla_protocol::scheduler::{
    pick_within_tie_band, select_candidates, ProviderSnapshot, ScheduleRequest,
};
use flotilla_protocol::{
    format_hex, parse_hex_fixed, sha256, verify_provider_signature, Address, Bytes32,
    JobFailedReason, ModelId, PrivacyClass, Receipt,
};
use futures_util::stream::{self, Stream};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio::time::Instant as Deadline;

use crate::batches::MAX_BATCH_BODY_BYTES;
use crate::hub::{self, Chunk, Dispatch, DispatchError, JobHandle, Terminal};
use crate::ledger_store::{
    ApiKeyRecord, BatchItemRef, BatchWorkItem, CompletedJob, KeyHash, LedgerStore,
    LedgerStoreError, MAX_API_KEY_BYTES,
};
use crate::{unix_now, CoordinatorState, MAX_PLAINTEXT_CLASS};

/// The most messages one request may carry.
pub const MAX_MESSAGES: usize = 1024;
/// The slack on the completion token bound, for special tokens that carry no text. It applies
/// only when at least one completion byte was streamed.
pub const OUTPUT_TOKEN_SLACK: u64 = 4;
/// The prompt token allowance per message, for chat template markup.
pub const INPUT_TOKENS_PER_MESSAGE: u64 = 8;
/// The fixed prompt token allowance, for chat template markup.
pub const INPUT_TOKEN_BASE: u64 = 32;
/// How far a provider's receipt times may differ from the coordinator's clock, in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// The response header that carries the job hash, so a consumer can fetch the receipt.
pub const JOB_HASH_HEADER: &str = "x-flotilla-job-hash";
/// The response header that carries the privacy class the job ran at.
pub const PRIVACY_CLASS_HEADER: &str = "x-flotilla-privacy-class";

pub(crate) const CONSUMER_BUFFER: usize = 64;
const JOB_HASH_TAG: &[u8] = b"flotilla-job-v1";
/// The most sessions one attempt tries before it gives up on finding one that takes the job.
const MAX_PICKS_PER_ATTEMPT: usize = 16;

pub(crate) fn router(state: CoordinatorState) -> Router {
    let body_limit = state.config().max_request_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/models", get(models))
        .route("/v1/receipts/:job_hash", get(receipt))
        .route("/v1/epochs/:epoch", get(epoch))
        .route(
            "/v1/chat/completions",
            post(chat_completions).layer(DefaultBodyLimit::max(body_limit)),
        )
        .route(
            "/v1/batches",
            post(crate::batches::create_batch).layer(DefaultBodyLimit::max(MAX_BATCH_BODY_BYTES)),
        )
        .route("/v1/batches/:batch_id", get(crate::batches::get_batch))
        .route(
            "/v1/batches/:batch_id/output",
            get(crate::batches::batch_output),
        )
        .route(
            "/v1/batches/:batch_id/cancel",
            post(crate::batches::cancel_batch),
        )
        .route("/v1/canaries", get(crate::canary::list_canaries))
        .route("/v1/sealed/providers", get(crate::sealed::sealed_providers))
        .route(
            "/v1/sealed/chat/completions",
            post(crate::sealed::sealed_chat_completions)
                .layer(DefaultBodyLimit::max(crate::sealed::MAX_SEALED_BODY_BYTES)),
        )
        .route("/ws/provider", get(hub::ws_provider))
        .with_state(state)
}

/// An error in the OpenAI error shape.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    eligible_classes: Option<Vec<PrivacyClass>>,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            eligible_classes: None,
        }
    }

    pub(crate) fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "the coordinator could not complete the request",
        )
    }

    /// The HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The machine-readable code.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The machine-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn body(&self) -> Value {
        let kind = match self.status {
            StatusCode::UNAUTHORIZED => "authentication_error",
            StatusCode::PAYMENT_REQUIRED => "insufficient_quota",
            s if s.is_client_error() => "invalid_request_error",
            _ => "server_error",
        };
        let mut error = json!({
            "message": self.message,
            "type": kind,
            "code": self.code,
        });
        if let Some(classes) = &self.eligible_classes {
            error["eligible_classes"] = json!(classes);
        }
        json!({ "error": error })
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body())).into_response()
    }
}

pub(crate) async fn healthz(State(state): State<CoordinatorState>) -> Json<Value> {
    let hub = state.hub();
    Json(json!({
        "status": "ok",
        "providers_online": hub.providers_online(),
        "models": hub.online_models(),
    }))
}

pub(crate) async fn models(State(state): State<CoordinatorState>) -> Json<Value> {
    let snapshots = state.hub().snapshots();
    let data: Vec<Value> = state
        .prices()
        .map(|p| {
            json!({
                "id": p.model_id.as_str(),
                "object": "model",
                "created": 0,
                "owned_by": "flotilla",
                "flotilla_privacy_classes": eligible_classes(&snapshots, &p.model_id),
                "pricing": {
                    "input_micro_usd_per_million": p.input_micro_usd_per_million,
                    "output_micro_usd_per_million": p.output_micro_usd_per_million,
                },
            })
        })
        .collect();
    Json(json!({ "object": "list", "data": data }))
}

pub(crate) async fn receipt(
    State(state): State<CoordinatorState>,
    Path(job_hash): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let job_hash: Bytes32 = parse_hex_fixed(&job_hash).map_err(|_| {
        ApiError::bad_request(
            "invalid_job_hash",
            "the job hash must be 0x and 64 hex digits",
        )
    })?;
    let ledger = Arc::clone(state.ledger());
    let stored = tokio::task::spawn_blocking(move || ledger.get_receipt_by_job_hash(&job_hash))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| {
            tracing::error!(error = %e, "receipt lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "receipt_not_found",
                "no receipt is recorded for this job hash",
            )
        })?;
    let domain = stored.domain;
    Ok(Json(json!({
        "job_hash": format_hex(&job_hash),
        "receipt": stored.receipt,
        "provider_signature": flotilla_protocol::types::format_hex_slice(&stored.provider_signature),
        "coordinator_signature": flotilla_protocol::types::format_hex_slice(&stored.coordinator_signature),
        "domain": {
            "name": flotilla_protocol::eip712::DOMAIN_NAME,
            "version": flotilla_protocol::eip712::DOMAIN_VERSION,
            "chain_id": domain.chain_id,
            "verifying_contract": format_hex(&domain.verifying_contract),
        },
        "split": {
            "amount_micro_usd": stored.split.amount,
            "fee_micro_usd": stored.split.fee,
            "available_micro_usd": stored.split.available,
            "holdback_micro_usd": stored.split.holdback,
        },
        "recorded_at": stored.created_at,
    })))
}

/// Parses an epoch path segment: decimal digits only, within 64 bits.
fn parse_epoch(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The summary of one epoch: its receipt root, and the cumulative payout tree over every epoch
/// up to it. An epoch with no receipt answers with the root of an empty tree.
pub(crate) async fn epoch(
    State(state): State<CoordinatorState>,
    Path(epoch): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let epoch = parse_epoch(&epoch).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_epoch",
            "the epoch must be a decimal integer below 2^64",
        )
    })?;
    let fee_address = state.config().fee_address;
    let ledger = Arc::clone(state.ledger());
    let summary = tokio::task::spawn_blocking(move || ledger.epoch_summary(epoch, fee_address))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| {
            tracing::error!(error = %e, "epoch summary failed");
            ApiError::internal()
        })?;
    let domain = state.domain();
    Ok(Json(json!({
        "epoch": summary.epoch,
        "receipt_count": summary.receipt_count,
        "receipt_root": format_hex(&summary.receipt_root),
        "cumulative_payout_root": format_hex(&summary.cumulative_payout_root),
        "cumulative_leaf_count": summary.cumulative_leaf_count,
        "cumulative_total": summary.cumulative_total.to_string(),
        "fee_address": format_hex(&fee_address),
        "coordinator": format_hex(&state.coordinator_address()),
        "chain_id": domain.chain_id,
        "verifying_contract": format_hex(&domain.verifying_contract),
    })))
}

/// The classes for which at least one session can take a job for `model` right now.
pub(crate) fn eligible_classes(
    snapshots: &[ProviderSnapshot],
    model: &ModelId,
) -> Vec<PrivacyClass> {
    PrivacyClass::ALL
        .into_iter()
        .filter(|class| {
            let req = ScheduleRequest {
                model: model.clone(),
                privacy_class: *class,
                est_input_tokens: 0,
                est_output_tokens: 0,
            };
            !select_candidates(snapshots, &req, &[]).is_empty()
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    System,
    User,
    Assistant,
}

#[derive(Debug, Deserialize)]
struct ChatMessage {
    role: Role,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Stop {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Default, Deserialize)]
struct StreamOptions {
    #[serde(default)]
    include_usage: bool,
}

#[derive(Debug, Deserialize)]
struct ChatRequest {
    model: String,
    messages: Vec<ChatMessage>,
    #[serde(default)]
    stream: bool,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    max_completion_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_p: Option<f64>,
    #[serde(default)]
    stop: Option<Stop>,
    #[serde(default)]
    n: Option<u32>,
    #[serde(default)]
    stream_options: Option<StreamOptions>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    logprobs: Option<bool>,
    #[serde(default)]
    top_logprobs: Option<u8>,
    #[serde(default)]
    flotilla_privacy_class: Option<PrivacyClass>,
    #[serde(default)]
    tools: Option<Value>,
    #[serde(default)]
    tool_choice: Option<Value>,
    #[serde(default)]
    functions: Option<Value>,
    #[serde(default)]
    function_call: Option<Value>,
}

/// A request after its checks, reduced to what is forwarded.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub(crate) model: ModelId,
    pub(crate) stream: bool,
    include_usage: bool,
    pub(crate) max_tokens: Option<u32>,
    pub(crate) requested_class: Option<PrivacyClass>,
    pub(crate) prompt_json: String,
    pub(crate) prompt_bytes: u64,
    pub(crate) message_count: u64,
}

pub(crate) fn prepare(body: &[u8]) -> Result<Prepared, ApiError> {
    let req: ChatRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_request", format!("invalid request: {e}")))?;
    let unsupported = |what: &str| {
        ApiError::bad_request("parameters_unsupported", format!("{what} is not supported"))
    };
    if req.tools.is_some()
        || req.tool_choice.is_some()
        || req.functions.is_some()
        || req.function_call.is_some()
    {
        return Err(unsupported("tool calling"));
    }
    if req.n.is_some_and(|n| n != 1) {
        return Err(unsupported("n other than 1"));
    }
    if req.messages.is_empty() || req.messages.len() > MAX_MESSAGES {
        return Err(ApiError::bad_request(
            "invalid_request",
            "messages must hold 1 to 1024 messages",
        ));
    }
    let model = ModelId::new(req.model)
        .map_err(|e| ApiError::bad_request("invalid_request", format!("model: {e}")))?;
    let max_tokens = req.max_tokens.or(req.max_completion_tokens);
    if max_tokens == Some(0) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "max_tokens must be at least 1",
        ));
    }
    if let Some(t) = req.temperature {
        if !(t.is_finite() && (0.0..=2.0).contains(&t)) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "temperature must be between 0 and 2",
            ));
        }
    }
    if let Some(p) = req.top_p {
        if !(p.is_finite() && p > 0.0 && p <= 1.0) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "top_p must be above 0 and at most 1",
            ));
        }
    }
    let stop = match req.stop {
        None => None,
        Some(Stop::One(s)) => Some(vec![s]),
        Some(Stop::Many(v)) => Some(v),
    };
    if stop.as_ref().is_some_and(|v| v.len() > 4) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "stop may hold at most 4 sequences",
        ));
    }
    if let Some(k) = req.top_logprobs {
        if usize::from(k) > MAX_TOP_LOGPROBS {
            return Err(ApiError::bad_request(
                "invalid_request",
                "top_logprobs must be at most 20",
            ));
        }
        if req.logprobs != Some(true) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "top_logprobs requires logprobs: true",
            ));
        }
    }

    let mut prompt_bytes = 0u64;
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|m| {
            prompt_bytes += m.content.len() as u64;
            json!({ "role": m.role, "content": m.content })
        })
        .collect();
    let mut prompt = Map::new();
    prompt.insert("messages".into(), Value::Array(messages));
    if let Some(t) = req.temperature {
        prompt.insert("temperature".into(), json!(t));
    }
    if let Some(p) = req.top_p {
        prompt.insert("top_p".into(), json!(p));
    }
    if let Some(m) = max_tokens {
        prompt.insert("max_tokens".into(), json!(m));
    }
    if let Some(s) = stop {
        prompt.insert("stop".into(), json!(s));
    }
    if let Some(seed) = req.seed {
        prompt.insert("seed".into(), json!(seed));
    }
    if let Some(l) = req.logprobs {
        prompt.insert("logprobs".into(), json!(l));
    }
    if let Some(k) = req.top_logprobs {
        prompt.insert("top_logprobs".into(), json!(k));
    }
    let prompt_json =
        serde_json::to_string(&Value::Object(prompt)).map_err(|_| ApiError::internal())?;

    Ok(Prepared {
        model,
        stream: req.stream,
        include_usage: req.stream_options.unwrap_or_default().include_usage,
        max_tokens,
        requested_class: req.flotilla_privacy_class,
        prompt_json,
        prompt_bytes,
        message_count: req.messages.len() as u64,
    })
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && token.len() <= MAX_API_KEY_BYTES)
        .then_some(token)
}

pub(crate) async fn authenticate(
    state: &CoordinatorState,
    headers: &HeaderMap,
) -> Result<ApiKeyRecord, ApiError> {
    let unauthorized = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "a valid bearer API key is required",
        )
    };
    let token = bearer_token(headers).ok_or_else(unauthorized)?.to_owned();
    let ledger = Arc::clone(state.ledger());
    tokio::task::spawn_blocking(move || ledger.lookup_api_key(&token))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| {
            tracing::error!(error = %e, "key lookup failed");
            ApiError::internal()
        })?
        .ok_or_else(unauthorized)
}

/// The job hash: SHA-256 over a tag, a fresh random salt and every dispatched field, each
/// length-prefixed.
#[allow(clippy::too_many_arguments)]
pub fn job_hash(
    salt: &Bytes32,
    consumer_id: &str,
    epoch: u64,
    model: &ModelId,
    class: PrivacyClass,
    prompt_json: &str,
    max_tokens: Option<u32>,
    stream: bool,
) -> Bytes32 {
    let mut bytes = Vec::with_capacity(128 + prompt_json.len());
    let mut field = |b: &[u8]| {
        bytes.extend_from_slice(&(b.len() as u64).to_be_bytes());
        bytes.extend_from_slice(b);
    };
    field(JOB_HASH_TAG);
    field(salt);
    field(consumer_id.as_bytes());
    field(&epoch.to_be_bytes());
    field(model.as_str().as_bytes());
    field(&[class.as_u8()]);
    field(prompt_json.as_bytes());
    match max_tokens {
        Some(m) => field(&[&[1u8][..], &m.to_be_bytes()].concat()),
        None => field(&[0u8]),
    }
    field(&[u8::from(stream)]);
    sha256(&bytes)
}

pub(crate) async fn chat_completions(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let key = authenticate(&state, &headers).await?;
    let req = prepare(&body)?;
    let price = state.price(&req.model).cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "model_not_found",
            format!("model {} is not offered", req.model),
        )
    })?;
    if key
        .credit_balance_micro_usd
        .saturating_sub(key.reserved_micro_usd)
        <= 0
    {
        return Err(insufficient_credit());
    }
    let class = req.requested_class.unwrap_or(key.default_privacy_class);
    let config = state.config();
    let sched = ScheduleRequest {
        model: req.model.clone(),
        privacy_class: class,
        est_input_tokens: req.prompt_bytes.div_ceil(4).max(1),
        est_output_tokens: req
            .max_tokens
            .map_or(config.default_output_tokens_estimate, u64::from),
    };
    let snapshots = state.hub().snapshots();
    if class > MAX_PLAINTEXT_CLASS || select_candidates(&snapshots, &sched, &[]).is_empty() {
        return Err(no_capacity(class, eligible_classes(&snapshots, &req.model)));
    }

    let input_token_bound = input_token_bound(req.prompt_bytes, req.message_count);
    let output_token_bound = output_token_bound(req.max_tokens, config.max_response_bytes);
    // The receipt checks accept no more than these counts, so their price is the worst case.
    let reservation_micro_usd = split_receipt(0, 0, &price, input_token_bound, output_token_bound)
        .map_err(|_| insufficient_credit())?
        .amount;

    let epoch = unix_now() / config.epoch_length_secs;
    let salt: Bytes32 = rand::random();
    let job_hash = job_hash(
        &salt,
        &key.consumer_id,
        epoch,
        &req.model,
        class,
        &req.prompt_json,
        req.max_tokens,
        req.stream,
    );
    let plan = JobPlan {
        state: state.clone(),
        key_hash: key.key_hash,
        consumer_id: key.consumer_id,
        job_hash,
        epoch,
        model: req.model.clone(),
        class,
        prompt_json: req.prompt_json,
        max_tokens: req.max_tokens,
        stream: req.stream,
        price,
        sched,
        input_token_bound,
        reservation_micro_usd,
        batch: None,
    };
    let (tx, mut rx) = mpsc::channel(CONSUMER_BUFFER);
    tokio::spawn(run_job(plan, tx));

    let meta = ChunkMeta {
        id: format!("chatcmpl-{}", hex::encode(&job_hash[..12])),
        created: unix_now(),
        model: req.model.to_string(),
    };
    let first = rx
        .recv()
        .await
        .unwrap_or(ConsumerEvent::Error(JobError::Internal));
    if let ConsumerEvent::Error(e) = first {
        return Err(e.into_api_error(class));
    }
    let mut response = if req.stream {
        Sse::new(sse_events(first, rx, meta, req.include_usage, class))
            .keep_alive(KeepAlive::default())
            .into_response()
    } else {
        collect_json(first, rx, meta, class).await?
    };
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&format_hex(&job_hash)) {
        headers.insert(JOB_HASH_HEADER, v);
    }
    headers.insert(
        PRIVACY_CLASS_HEADER,
        HeaderValue::from_static(class.as_str()),
    );
    Ok(response)
}

/// The most prompt tokens a prompt of `prompt_bytes` bytes in `messages` messages can carry.
pub fn input_token_bound(prompt_bytes: u64, messages: u64) -> u64 {
    prompt_bytes
        .saturating_add(INPUT_TOKENS_PER_MESSAGE.saturating_mul(messages))
        .saturating_add(INPUT_TOKEN_BASE)
}

/// The most completion tokens a receipt can claim for a job that may stream at most
/// `max_response_bytes` bytes.
pub fn output_token_bound(max_tokens: Option<u32>, max_response_bytes: usize) -> u64 {
    let by_bytes = (max_response_bytes as u64).saturating_add(OUTPUT_TOKEN_SLACK);
    max_tokens.map_or(by_bytes, |m| by_bytes.min(u64::from(m)))
}

pub(crate) fn no_capacity(class: PrivacyClass, eligible: Vec<PrivacyClass>) -> ApiError {
    ApiError {
        eligible_classes: Some(eligible),
        ..ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_eligible_capacity",
            format!("no provider can take this job at privacy class {class} now"),
        )
    }
}

pub(crate) fn insufficient_credit() -> ApiError {
    ApiError::new(
        StatusCode::PAYMENT_REQUIRED,
        "insufficient_credit",
        "the API key does not have enough unreserved credit for this request",
    )
}

/// What a request's driver needs.
struct JobPlan {
    state: CoordinatorState,
    key_hash: KeyHash,
    consumer_id: String,
    job_hash: Bytes32,
    epoch: u64,
    model: ModelId,
    class: PrivacyClass,
    prompt_json: String,
    max_tokens: Option<u32>,
    stream: bool,
    price: ModelPrice,
    sched: ScheduleRequest,
    input_token_bound: u64,
    reservation_micro_usd: u64,
    /// Set for a batch item: the item, and the free slots a session must keep for interactive
    /// jobs.
    batch: Option<BatchSlot>,
}

/// The batch item a job runs for.
#[derive(Debug, Clone)]
struct BatchSlot {
    batch_id: String,
    item_index: u64,
    interactive_headroom: u32,
}

impl JobPlan {
    fn dispatch(&self) -> Dispatch {
        Dispatch {
            job_id: hub::new_job_id(),
            epoch: self.epoch,
            consumer_id: self.consumer_id.clone(),
            job_hash: self.job_hash,
            model: self.model.clone(),
            privacy_class: self.class,
            prompt_json: self.prompt_json.clone(),
            max_tokens: self.max_tokens,
            stream: self.stream,
        }
    }
}

/// The token counts of a recorded receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) prompt_tokens: u64,
    pub(crate) completion_tokens: u64,
}

#[derive(Debug)]
enum ConsumerEvent {
    Chunk(String),
    /// The job finished and its receipt is recorded.
    Done {
        finish_reason: Option<String>,
        usage: Usage,
    },
    Error(JobError),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JobError {
    NoCapacity(Vec<PrivacyClass>),
    Exhausted(Option<JobFailedReason>),
    Failed(JobFailedReason),
    Timeout,
    Disconnected,
    Violation,
    Truncated,
    ResponseTooLarge,
    Settlement,
    InsufficientCredit,
    Internal,
}

impl JobError {
    pub(crate) fn into_api_error(self, class: PrivacyClass) -> ApiError {
        match self {
            JobError::NoCapacity(eligible) => no_capacity(class, eligible),
            JobError::Exhausted(reason) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "provider_unavailable",
                match reason {
                    Some(r) => format!(
                        "no provider could run the job (last reason: {})",
                        r.as_str()
                    ),
                    None => "no provider could run the job".to_owned(),
                },
            ),
            JobError::Failed(reason) => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "provider_failed",
                format!("the provider failed the job: {}", reason.as_str()),
            ),
            JobError::Timeout => ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "provider_timeout",
                "the provider stopped responding",
            ),
            JobError::Disconnected => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "provider_disconnected",
                "the provider disconnected",
            ),
            JobError::Violation => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "provider_protocol_error",
                "the provider broke the job protocol",
            ),
            JobError::Truncated => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "response_truncated",
                "the response was cut short because it was not read fast enough",
            ),
            JobError::ResponseTooLarge => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "response_too_large",
                "the response exceeded the coordinator's size limit",
            ),
            JobError::Settlement => ApiError::new(
                StatusCode::BAD_GATEWAY,
                "settlement_failed",
                "the provider's receipt could not be verified and recorded",
            ),
            JobError::InsufficientCredit => insufficient_credit(),
            JobError::Internal => ApiError::internal(),
        }
    }
}

enum Attempt {
    Finished,
    Retry(Option<JobFailedReason>),
}

/// Credit held on a key for one job. Settled by [`settle`]; otherwise released when the job
/// ends.
pub(crate) struct Reservation {
    ledger: Arc<LedgerStore>,
    key_hash: KeyHash,
    pub(crate) amount: u64,
    pub(crate) held: bool,
    /// A batch item's reservation is owned by its item row. Only the batch ledger calls
    /// release it, so this value never releases it on its own.
    batch_owned: bool,
}

impl Reservation {
    async fn acquire(plan: &JobPlan) -> Result<Self, JobError> {
        Self::acquire_for(&plan.state, &plan.key_hash, plan.reservation_micro_usd).await
    }

    /// Holds `amount` of the key's unreserved credit.
    ///
    /// The guard is built inside the ledger task, in the same step as the reservation. If the
    /// caller is dropped while it waits, the task's result is dropped with it, and the guard
    /// gives the credit back. So a cancelled request never strands a reservation.
    pub(crate) async fn acquire_for(
        state: &CoordinatorState,
        key_hash: &KeyHash,
        amount: u64,
    ) -> Result<Self, JobError> {
        let ledger = Arc::clone(state.ledger());
        let key_hash = key_hash.clone();
        let reserve = move || {
            ledger.reserve_credit(&key_hash, amount)?;
            Ok::<_, LedgerStoreError>(Self {
                ledger,
                key_hash,
                amount,
                held: true,
                batch_owned: false,
            })
        };
        match tokio::task::spawn_blocking(reserve).await {
            Ok(Ok(reservation)) => Ok(reservation),
            Ok(Err(LedgerStoreError::InsufficientCredit)) => Err(JobError::InsufficientCredit),
            Ok(Err(e)) => {
                tracing::error!(error = %e, "could not reserve credit");
                Err(JobError::Internal)
            }
            Err(e) => {
                tracing::error!(error = %e, "the ledger task failed");
                Err(JobError::Internal)
            }
        }
    }

    pub(crate) async fn release(mut self) {
        if !self.held || self.batch_owned {
            return;
        }
        self.held = false;
        let ledger = Arc::clone(&self.ledger);
        let key_hash = self.key_hash.clone();
        let amount = self.amount;
        match tokio::task::spawn_blocking(move || ledger.release_reservation(&key_hash, amount))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "could not release a credit reservation"),
            Err(e) => tracing::error!(error = %e, "the ledger task failed"),
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Only a driver that unwinds gets here with the reservation still held.
        if self.held && !self.batch_owned {
            if let Err(e) = self.ledger.release_reservation(&self.key_hash, self.amount) {
                tracing::error!(error = %e, "could not release a credit reservation");
            }
        }
    }
}

/// Sends the last event of a job, without waiting longer than `wait` for a stalled reader.
async fn send_final(tx: &mpsc::Sender<ConsumerEvent>, event: ConsumerEvent, wait: Duration) {
    let _ = tokio::time::timeout(wait, tx.send(event)).await;
}

/// Reserves the job's credit, places the job, and releases what the job did not settle.
async fn run_job(plan: JobPlan, tx: mpsc::Sender<ConsumerEvent>) {
    let wait = plan.state.config().inter_chunk_timeout;
    let mut reservation = match Reservation::acquire(&plan).await {
        Ok(r) => r,
        Err(e) => {
            send_final(&tx, ConsumerEvent::Error(e), wait).await;
            return;
        }
    };
    place_job(&plan, &tx, &mut reservation).await;
    reservation.release().await;
}

/// Places a job, retries it under rule 5, and forwards its output to the consumer.
///
/// A batch item makes one provider attempt here: the batch ledger counts its attempts and
/// queues it again, so its attempt cap bounds the total dispatches.
async fn place_job(
    plan: &JobPlan,
    tx: &mpsc::Sender<ConsumerEvent>,
    reservation: &mut Reservation,
) {
    let hub = Arc::clone(plan.state.hub());
    let wait = plan.state.config().inter_chunk_timeout;
    let mut exclude: Vec<Address> = Vec::new();
    let mut skip: HashSet<(Address, Bytes32)> = HashSet::new();
    let mut last_reason = None;
    let max_attempts = if plan.batch.is_some() {
        1
    } else {
        plan.state.config().max_attempts
    };
    let min_free_slots = plan.batch.as_ref().map_or(0, |b| b.interactive_headroom);
    for attempt in 0..max_attempts {
        let mut placed = None;
        for _ in 0..MAX_PICKS_PER_ATTEMPT {
            if tx.is_closed() {
                return;
            }
            let snapshots = hub.snapshots();
            let mut candidates = select_candidates(&snapshots, &plan.sched, &exclude);
            candidates.retain(|c| !skip.contains(&(c.provider, c.session_id)));
            if let Some(slot) = &plan.batch {
                // A batch job only takes a session that keeps free slots for interactive jobs.
                let roomy: HashSet<(Address, Bytes32)> = snapshots
                    .iter()
                    .filter(|s| hub::free_slots(s) > slot.interactive_headroom)
                    .map(|s| (s.provider, s.session_id))
                    .collect();
                candidates.retain(|c| roomy.contains(&(c.provider, c.session_id)));
            }
            let Some(pick) = pick_within_tie_band(&candidates, rand::random()).copied() else {
                let error = if attempt == 0 {
                    JobError::NoCapacity(eligible_classes(&snapshots, &plan.model))
                } else {
                    JobError::Exhausted(last_reason)
                };
                send_final(tx, ConsumerEvent::Error(error), wait).await;
                return;
            };
            let dispatched_at = unix_now();
            // The hub checks the headroom again under its lock, so concurrent batch dispatches
            // cannot take the slots kept for interactive jobs.
            match hub.dispatch_with_headroom(
                pick.provider,
                pick.session_id,
                plan.dispatch(),
                min_free_slots,
            ) {
                Ok(handle) => {
                    placed = Some((handle, dispatched_at));
                    break;
                }
                Err(DispatchError::Encode) => {
                    send_final(tx, ConsumerEvent::Error(JobError::Internal), wait).await;
                    return;
                }
                Err(e) => {
                    // The snapshot was stale. Try another session.
                    tracing::debug!(error = %e, "dispatch did not reach the session");
                    skip.insert((pick.provider, pick.session_id));
                }
            }
        }
        let Some((handle, dispatched_at)) = placed else {
            break;
        };
        let provider = handle.provider;
        match drive_attempt(plan, handle, tx, dispatched_at, reservation).await {
            Attempt::Finished => return,
            Attempt::Retry(reason) => {
                exclude.push(provider);
                last_reason = reason.or(last_reason);
            }
        }
    }
    send_final(
        tx,
        ConsumerEvent::Error(JobError::Exhausted(last_reason)),
        wait,
    )
    .await;
}

/// Runs one dispatched attempt to its end.
///
/// | timer | starts | on expiry |
/// |---|---|---|
/// | provider | dispatch, then each chunk that makes progress | cancel, cool the provider down, `504` |
/// | consumer | a chunk waits for the consumer | cancel, as if the consumer left |
/// | cancel grace | the cancel, once; never reset | stop waiting, cool the provider down |
async fn drive_attempt(
    plan: &JobPlan,
    mut handle: JobHandle,
    tx: &mpsc::Sender<ConsumerEvent>,
    dispatched_at: u64,
    reservation: &mut Reservation,
) -> Attempt {
    let hub = Arc::clone(plan.state.hub());
    let config = plan.state.config();
    let wait = config.inter_chunk_timeout;
    let max_bytes = config.max_response_bytes as u64;
    let started = Instant::now();
    // Whether content reached the consumer. After that, the job is never moved.
    let mut delivered = false;
    let mut cancel_deadline: Option<Deadline> = None;
    let mut chunks_open = true;
    let mut finish_reason: Option<String> = None;
    let mut received_bytes: u64 = 0;
    // The whole completion, kept only for a batch item, whose response is stored.
    let mut output = String::new();
    // A chunk waiting for room in the consumer queue, and when the consumer must take it.
    let mut pending: Option<(String, Deadline)> = None;
    let mut provider_deadline = Deadline::now() + config.prefill_timeout;

    loop {
        let cancelled = cancel_deadline.is_some();
        let deadline = cancel_deadline
            .or(pending.as_ref().map(|(_, d)| *d))
            .unwrap_or(provider_deadline);
        tokio::select! {
            biased;
            _ = tx.closed(), if !cancelled => {
                hub.cancel(handle.session_id, &handle.job_id);
                pending = None;
                cancel_deadline = Some(Deadline::now() + config.cancel_grace);
            }
            permit = tx.reserve(), if pending.is_some() && !cancelled => {
                match permit {
                    Ok(permit) => {
                        if let Some((text, _)) = pending.take() {
                            permit.send(ConsumerEvent::Chunk(text));
                        }
                        delivered = true;
                        provider_deadline = Deadline::now() + config.inter_chunk_timeout;
                    }
                    Err(_) => {
                        hub.cancel(handle.session_id, &handle.job_id);
                        pending = None;
                        cancel_deadline = Some(Deadline::now() + config.cancel_grace);
                    }
                }
            }
            chunk = handle.chunks.recv(), if chunks_open && pending.is_none() => {
                let Some(Chunk { delta_content, finish_reason: reason, logprobs, last, .. }) = chunk else {
                    chunks_open = false;
                    continue;
                };
                // An empty chunk that is not the last proves nothing, so it never extends the
                // provider's silence deadline.
                let progress = !delta_content.is_empty()
                    || logprobs.as_ref().is_some_and(|l| !l.is_empty())
                    || last;
                received_bytes = received_bytes.saturating_add(delta_content.len() as u64);
                if received_bytes > max_bytes {
                    tracing::warn!(provider = %hex::encode(handle.provider), "job exceeded the response size limit");
                    hub.cancel(handle.session_id, &handle.job_id);
                    if !cancelled {
                        send_final(tx, ConsumerEvent::Error(JobError::ResponseTooLarge), wait).await;
                    }
                    return Attempt::Finished;
                }
                if reason.is_some() {
                    finish_reason = reason;
                }
                if plan.batch.is_some() {
                    output.push_str(&delta_content);
                }
                if progress {
                    provider_deadline = Deadline::now() + config.inter_chunk_timeout;
                }
                if !cancelled && !delta_content.is_empty() {
                    pending = Some((delta_content, Deadline::now() + wait));
                }
            }
            terminal = &mut handle.terminal, if pending.is_none() => {
                let terminal = terminal.unwrap_or(Terminal::Disconnected);
                return match terminal {
                    Terminal::Done { receipt, provider_signature, output_bytes } => {
                        let usage = settle(
                            plan,
                            Settled {
                                provider: handle.provider,
                                receipt: &receipt,
                                provider_signature: &provider_signature,
                                output_bytes,
                                dispatched_at,
                                output: &output,
                                finish_reason: finish_reason.as_deref(),
                            },
                            reservation,
                        )
                        .await;
                        hub.record_job_duration(
                            &handle.provider,
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        if !cancelled {
                            let event = match usage {
                                Some(usage) => ConsumerEvent::Done { finish_reason, usage },
                                None => ConsumerEvent::Error(JobError::Settlement),
                            };
                            send_final(tx, event, wait).await;
                        }
                        Attempt::Finished
                    }
                    Terminal::Failed(reason) => {
                        if reason.is_retryable() && !delivered && !cancelled {
                            Attempt::Retry(Some(reason))
                        } else {
                            if !cancelled {
                                send_final(tx, ConsumerEvent::Error(JobError::Failed(reason)), wait).await;
                            }
                            Attempt::Finished
                        }
                    }
                    Terminal::Disconnected => {
                        if !delivered && !cancelled {
                            Attempt::Retry(None)
                        } else {
                            if !cancelled {
                                send_final(tx, ConsumerEvent::Error(JobError::Disconnected), wait).await;
                            }
                            Attempt::Finished
                        }
                    }
                    Terminal::Truncated => {
                        if !cancelled {
                            send_final(tx, ConsumerEvent::Error(JobError::Truncated), wait).await;
                        }
                        Attempt::Finished
                    }
                    Terminal::TooLarge => {
                        tracing::warn!(provider = %hex::encode(handle.provider), "job exceeded the response size limit");
                        if !cancelled {
                            send_final(tx, ConsumerEvent::Error(JobError::ResponseTooLarge), wait).await;
                        }
                        Attempt::Finished
                    }
                    Terminal::Violation(why) => {
                        tracing::warn!(provider = %hex::encode(handle.provider), why, "job ended by a protocol fault");
                        if !cancelled {
                            send_final(tx, ConsumerEvent::Error(JobError::Violation), wait).await;
                        }
                        Attempt::Finished
                    }
                };
            }
            _ = tokio::time::sleep_until(deadline) => {
                if !cancelled && pending.is_some() {
                    // The consumer stopped reading. Treat it as gone.
                    tracing::info!("the consumer stopped reading; cancelling the job");
                    hub.cancel(handle.session_id, &handle.job_id);
                    pending = None;
                    cancel_deadline = Some(Deadline::now() + config.cancel_grace);
                    continue;
                }
                tracing::warn!(provider = %hex::encode(handle.provider), "job timed out");
                hub.abandon_hung(handle.session_id, &handle.job_id);
                if !cancelled {
                    send_final(tx, ConsumerEvent::Error(JobError::Timeout), wait).await;
                }
                return Attempt::Finished;
            }
        }
    }
}

/// What the coordinator expects a job's receipt to say.
#[derive(Debug, Clone)]
pub struct ExpectedReceipt<'a> {
    /// The dispatched epoch.
    pub epoch: u64,
    /// The dispatched job hash.
    pub job_hash: Bytes32,
    /// The dispatched model.
    pub model: &'a ModelId,
    /// The dispatched privacy class.
    pub privacy_class: PrivacyClass,
    /// The provider of the session the job ran on.
    pub provider: Address,
    /// The dispatched consumer.
    pub consumer_id: &'a str,
    /// This coordinator.
    pub coordinator: Address,
    /// When the job was dispatched, in Unix seconds.
    pub dispatched_at: u64,
    /// The request's `max_tokens`, if set.
    pub max_tokens: Option<u32>,
    /// The most prompt tokens the prompt can carry.
    pub input_token_bound: u64,
}

/// Why the coordinator refuses to countersign a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptCheckError {
    /// A field differs from the dispatch.
    #[error("the receipt field {0} differs from the dispatch")]
    Field(&'static str),
    /// A time is outside the job's window.
    #[error("the receipt times are outside the job window")]
    Time,
    /// The completion token count exceeds what the streamed bytes can carry.
    #[error("the receipt claims more completion tokens than were streamed")]
    OutputTokens,
    /// The prompt token count exceeds what the prompt can carry.
    #[error("the receipt claims more prompt tokens than the prompt holds")]
    InputTokens,
}

/// Checks a provider's receipt against the dispatch and the coordinator's own counts.
pub fn check_receipt(
    r: &Receipt,
    e: &ExpectedReceipt<'_>,
    output_bytes: u64,
    now: u64,
) -> Result<(), ReceiptCheckError> {
    let fields = [
        (r.epoch == e.epoch, "epoch"),
        (r.job_hash == e.job_hash, "job_hash"),
        (&r.model_id == e.model, "model_id"),
        (r.privacy_class == e.privacy_class, "privacy_class"),
        (r.provider == e.provider, "provider"),
        (r.consumer_id == e.consumer_id, "consumer_id"),
        (r.coordinator == e.coordinator, "coordinator"),
    ];
    if let Some((_, name)) = fields.iter().find(|(ok, _)| !ok) {
        return Err(ReceiptCheckError::Field(name));
    }
    if r.started_at.saturating_add(MAX_CLOCK_SKEW_SECS) < e.dispatched_at
        || r.completed_at > now.saturating_add(MAX_CLOCK_SKEW_SECS)
        || r.completed_at < r.started_at
    {
        return Err(ReceiptCheckError::Time);
    }
    let output_bound = if output_bytes == 0 {
        0
    } else {
        output_bytes.saturating_add(OUTPUT_TOKEN_SLACK)
    };
    if r.output_tokens > output_bound
        || e.max_tokens.is_some_and(|m| r.output_tokens > u64::from(m))
    {
        return Err(ReceiptCheckError::OutputTokens);
    }
    if r.input_tokens > e.input_token_bound {
        return Err(ReceiptCheckError::InputTokens);
    }
    Ok(())
}

/// What one finished attempt hands to [`settle`].
struct Settled<'a> {
    provider: Address,
    receipt: &'a Receipt,
    provider_signature: &'a [u8],
    output_bytes: u64,
    dispatched_at: u64,
    /// The completion text. Kept only for a batch item.
    output: &'a str,
    finish_reason: Option<&'a str>,
}

/// Checks, countersigns and records a receipt, settling the job's reservation. Returns the
/// usage when the receipt was recorded, and `None` when the job must fail.
async fn settle(plan: &JobPlan, done: Settled<'_>, reservation: &mut Reservation) -> Option<Usage> {
    let Settled {
        provider,
        receipt,
        provider_signature,
        output_bytes,
        dispatched_at,
        output,
        finish_reason,
    } = done;
    let state = &plan.state;
    let hub = state.hub();
    let domain = state.domain();
    if output_bytes > state.config().max_response_bytes as u64 {
        tracing::warn!(provider = %hex::encode(provider), "refused a receipt above the response size limit");
        return None;
    }
    let expected = ExpectedReceipt {
        epoch: plan.epoch,
        job_hash: plan.job_hash,
        model: &plan.model,
        privacy_class: plan.class,
        provider,
        consumer_id: &plan.consumer_id,
        coordinator: state.coordinator_address(),
        dispatched_at,
        max_tokens: plan.max_tokens,
        input_token_bound: plan.input_token_bound,
    };
    if let Err(e) = check_receipt(receipt, &expected, output_bytes, unix_now()) {
        tracing::warn!(provider = %hex::encode(provider), error = %e, "refused a receipt");
        hub.cooldown(&provider);
        return None;
    }
    if let Err(e) = verify_provider_signature(&domain, receipt, provider_signature) {
        tracing::warn!(provider = %hex::encode(provider), error = %e, "refused a receipt signature");
        hub.cooldown(&provider);
        return None;
    }
    let countersignature = match state.key().sign_countersignature(&domain, receipt) {
        Ok(s) => s.to_bytes(),
        Err(e) => {
            tracing::error!(error = %e, "could not countersign a receipt");
            return None;
        }
    };

    let ledger = Arc::clone(state.ledger());
    let receipt_owned = receipt.clone();
    let provider_signature = provider_signature.to_vec();
    let key_hash = plan.key_hash.clone();
    let price = plan.price.clone();
    let fee_bps = state.config().fee_bps;
    let holdback_bps = state.config().holdback_bps;
    let reserved_micro_usd = reservation.amount;
    let batch = plan.batch.clone();
    let response_json = batch.as_ref().map(|_| {
        batch_response_json(
            plan,
            output,
            finish_reason,
            Usage {
                prompt_tokens: receipt.input_tokens,
                completion_tokens: receipt.output_tokens,
            },
        )
    });
    let recorded = tokio::task::spawn_blocking(move || {
        let job = CompletedJob {
            domain: &domain,
            receipt: &receipt_owned,
            provider_signature: &provider_signature,
            coordinator_signature: &countersignature,
            key_hash: &key_hash,
            price: &price,
            reserved_micro_usd,
            fee_bps,
            holdback_bps,
            now: unix_now(),
        };
        match (&batch, &response_json) {
            (Some(slot), Some(response)) => ledger.record_completed_batch_item(
                &job,
                BatchItemRef {
                    batch_id: &slot.batch_id,
                    item_index: slot.item_index,
                },
                response,
            ),
            _ => ledger.record_completed_job(&job),
        }
    })
    .await;
    match recorded {
        Ok(Ok(_)) => {
            // The ledger released the reservation in the same transaction.
            reservation.held = false;
            Some(Usage {
                prompt_tokens: receipt.input_tokens,
                completion_tokens: receipt.output_tokens,
            })
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not record a receipt");
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "the ledger task failed");
            None
        }
    }
}

/// The stored response of a batch item: an OpenAI chat completion body.
fn batch_response_json(
    plan: &JobPlan,
    content: &str,
    finish_reason: Option<&str>,
    usage: Usage,
) -> String {
    json!({
        "id": format!("chatcmpl-{}", hex::encode(&plan.job_hash[..12])),
        "object": "chat.completion",
        "created": unix_now(),
        "model": plan.model.as_str(),
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": finish_reason.unwrap_or("stop"),
        }],
        "usage": usage_json(usage),
        "flotilla": {
            "privacy_class": plan.class,
            "receipt_recorded": true,
            "job_hash": format_hex(&plan.job_hash),
        },
    })
    .to_string()
}

/// How one run of a batch item ended.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum BatchJobOutcome {
    /// The receipt is recorded and the item is `succeeded`.
    Succeeded,
    /// No session could take the item now. No attempt counts.
    NoCapacity,
    /// The attempt failed in a way another attempt may not.
    Retryable {
        /// The machine-readable error code.
        code: &'static str,
        /// The error message.
        message: String,
    },
    /// The item failed for good.
    Failed {
        /// The machine-readable error code.
        code: &'static str,
        /// The error message.
        message: String,
    },
}

/// Runs one claimed batch item through the same placement, retry, receipt check,
/// countersignature and recording path as an interactive job. The item's reservation was made
/// at submission and is settled or released by the batch ledger calls only.
pub(crate) async fn run_batch_item(
    state: &CoordinatorState,
    item: &BatchWorkItem,
    interactive_headroom: u32,
) -> BatchJobOutcome {
    let class = item.privacy_class;
    let Some(price) = state.price(&item.model).cloned() else {
        return BatchJobOutcome::Failed {
            code: "model_not_found",
            message: format!("model {} is not offered", item.model),
        };
    };
    if class > MAX_PLAINTEXT_CLASS || class > state.config().max_accepted_class {
        return BatchJobOutcome::Failed {
            code: "no_eligible_capacity",
            message: format!("this coordinator never runs jobs at privacy class {class}"),
        };
    }
    let config = state.config();
    let stream = false;
    let epoch = unix_now() / config.epoch_length_secs;
    let salt: Bytes32 = rand::random();
    let job_hash = job_hash(
        &salt,
        &item.consumer_id,
        epoch,
        &item.model,
        class,
        &item.prompt_json,
        item.max_tokens,
        stream,
    );
    let plan = JobPlan {
        state: state.clone(),
        key_hash: item.key_hash.clone(),
        consumer_id: item.consumer_id.clone(),
        job_hash,
        epoch,
        model: item.model.clone(),
        class,
        prompt_json: item.prompt_json.clone(),
        max_tokens: item.max_tokens,
        stream,
        price,
        sched: ScheduleRequest {
            model: item.model.clone(),
            privacy_class: class,
            est_input_tokens: item.prompt_bytes.div_ceil(4).max(1),
            est_output_tokens: item
                .max_tokens
                .map_or(config.default_output_tokens_estimate, u64::from),
        },
        input_token_bound: input_token_bound(item.prompt_bytes, item.message_count),
        reservation_micro_usd: item.reservation_micro_usd,
        batch: Some(BatchSlot {
            batch_id: item.batch_id.clone(),
            item_index: item.item_index,
            interactive_headroom,
        }),
    };
    let mut reservation = Reservation {
        ledger: Arc::clone(state.ledger()),
        key_hash: item.key_hash.clone(),
        amount: item.reservation_micro_usd,
        held: true,
        batch_owned: true,
    };
    let (tx, mut rx) = mpsc::channel(CONSUMER_BUFFER);
    let drive = async {
        place_job(&plan, &tx, &mut reservation).await;
        drop(tx);
    };
    let collect = async {
        loop {
            match rx.recv().await {
                Some(ConsumerEvent::Chunk(_)) => continue,
                other => return other,
            }
        }
    };
    let ((), last) = tokio::join!(drive, collect);
    match last {
        Some(ConsumerEvent::Done { .. }) => BatchJobOutcome::Succeeded,
        Some(ConsumerEvent::Error(JobError::NoCapacity(_))) => BatchJobOutcome::NoCapacity,
        Some(ConsumerEvent::Error(e)) => {
            let retryable = match &e {
                JobError::Exhausted(_)
                | JobError::Timeout
                | JobError::Disconnected
                | JobError::Truncated => true,
                JobError::Failed(reason) => reason.is_retryable(),
                _ => false,
            };
            let api = e.into_api_error(class);
            if retryable {
                BatchJobOutcome::Retryable {
                    code: api.code,
                    message: api.message,
                }
            } else {
                BatchJobOutcome::Failed {
                    code: api.code,
                    message: api.message,
                }
            }
        }
        Some(ConsumerEvent::Chunk(_)) | None => BatchJobOutcome::Retryable {
            code: "internal_error",
            message: "the job ended without a result".into(),
        },
    }
}

struct ChunkMeta {
    id: String,
    created: u64,
    model: String,
}

impl ChunkMeta {
    fn chunk(&self, delta: Value, finish_reason: Option<&str>) -> Value {
        json!({
            "id": self.id,
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish_reason }],
        })
    }
}

pub(crate) fn usage_json(u: Usage) -> Value {
    json!({
        "prompt_tokens": u.prompt_tokens,
        "completion_tokens": u.completion_tokens,
        "total_tokens": u.prompt_tokens.saturating_add(u.completion_tokens),
    })
}

pub(crate) fn data(v: &Value) -> Event {
    Event::default().data(v.to_string())
}

struct SseState {
    pending: Option<ConsumerEvent>,
    rx: mpsc::Receiver<ConsumerEvent>,
    queue: VecDeque<Event>,
    meta: ChunkMeta,
    include_usage: bool,
    role_sent: bool,
    finished: bool,
    class: PrivacyClass,
}

fn sse_events(
    first: ConsumerEvent,
    rx: mpsc::Receiver<ConsumerEvent>,
    meta: ChunkMeta,
    include_usage: bool,
    class: PrivacyClass,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let state = SseState {
        pending: Some(first),
        rx,
        queue: VecDeque::new(),
        meta,
        include_usage,
        role_sent: false,
        finished: false,
        class,
    };
    stream::unfold(state, |mut st| async move {
        loop {
            if let Some(ev) = st.queue.pop_front() {
                return Some((Ok(ev), st));
            }
            if st.finished {
                return None;
            }
            let next = match st.pending.take() {
                Some(ev) => Some(ev),
                None => st.rx.recv().await,
            };
            match next.unwrap_or(ConsumerEvent::Error(JobError::Internal)) {
                ConsumerEvent::Chunk(text) => {
                    let delta = if st.role_sent {
                        json!({ "content": text })
                    } else {
                        st.role_sent = true;
                        json!({ "role": "assistant", "content": text })
                    };
                    st.queue.push_back(data(&st.meta.chunk(delta, None)));
                }
                ConsumerEvent::Done {
                    finish_reason,
                    usage,
                } => {
                    let reason = finish_reason.as_deref().unwrap_or("stop");
                    let delta = if st.role_sent {
                        json!({})
                    } else {
                        json!({ "role": "assistant", "content": "" })
                    };
                    st.queue
                        .push_back(data(&st.meta.chunk(delta, Some(reason))));
                    if st.include_usage {
                        let mut v = st.meta.chunk(json!({}), None);
                        v["choices"] = json!([]);
                        v["usage"] = usage_json(usage);
                        st.queue.push_back(data(&v));
                    }
                    st.queue.push_back(Event::default().data("[DONE]"));
                    st.finished = true;
                }
                ConsumerEvent::Error(e) => {
                    st.queue.push_back(data(&e.into_api_error(st.class).body()));
                    st.finished = true;
                }
            }
        }
    })
}

async fn collect_json(
    first: ConsumerEvent,
    mut rx: mpsc::Receiver<ConsumerEvent>,
    meta: ChunkMeta,
    class: PrivacyClass,
) -> Result<Response, ApiError> {
    let mut content = String::new();
    let mut next = Some(first);
    loop {
        let event = match next.take() {
            Some(ev) => Some(ev),
            None => rx.recv().await,
        };
        match event {
            Some(ConsumerEvent::Chunk(text)) => content.push_str(&text),
            Some(ConsumerEvent::Done {
                finish_reason,
                usage,
            }) => {
                let body = json!({
                    "id": meta.id,
                    "object": "chat.completion",
                    "created": meta.created,
                    "model": meta.model,
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": content },
                        "finish_reason": finish_reason.as_deref().unwrap_or("stop"),
                    }],
                    "usage": usage_json(usage),
                    "flotilla": {
                        "privacy_class": class,
                        "receipt_recorded": true,
                    },
                });
                return Ok(Json(body).into_response());
            }
            Some(ConsumerEvent::Error(e)) => return Err(e.into_api_error(class)),
            None => return Err(ApiError::internal()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> ModelId {
        ModelId::new("m-1").unwrap()
    }

    fn receipt() -> Receipt {
        Receipt {
            epoch: 5,
            job_hash: [3; 32],
            model_id: model(),
            privacy_class: PrivacyClass::P0,
            input_tokens: 10,
            output_tokens: 20,
            provider: [1; 20],
            consumer_id: "c".into(),
            coordinator: [2; 20],
            started_at: 1000,
            completed_at: 1010,
        }
    }

    fn expected(m: &ModelId) -> ExpectedReceipt<'_> {
        ExpectedReceipt {
            epoch: 5,
            job_hash: [3; 32],
            model: m,
            privacy_class: PrivacyClass::P0,
            provider: [1; 20],
            consumer_id: "c",
            coordinator: [2; 20],
            dispatched_at: 1000,
            max_tokens: Some(64),
            input_token_bound: 300,
        }
    }

    #[test]
    fn accepts_a_receipt_that_matches_the_dispatch() {
        let m = model();
        check_receipt(&receipt(), &expected(&m), 20, 1010).unwrap();
    }

    #[test]
    fn refuses_a_receipt_with_a_changed_field() {
        let m = model();
        let e = expected(&m);
        type Change = Box<dyn Fn(&mut Receipt)>;
        let cases: Vec<(Change, &str)> = vec![
            (Box::new(|r| r.epoch = 6), "epoch"),
            (Box::new(|r| r.job_hash = [4; 32]), "job_hash"),
            (
                Box::new(|r| r.model_id = ModelId::new("m-2").unwrap()),
                "model_id",
            ),
            (
                Box::new(|r| r.privacy_class = PrivacyClass::P1),
                "privacy_class",
            ),
            (Box::new(|r| r.provider = [9; 20]), "provider"),
            (Box::new(|r| r.consumer_id = "d".into()), "consumer_id"),
            (Box::new(|r| r.coordinator = [9; 20]), "coordinator"),
        ];
        for (change, name) in cases {
            let mut r = receipt();
            change(&mut r);
            assert_eq!(
                check_receipt(&r, &e, 20, 1010),
                Err(ReceiptCheckError::Field(name))
            );
        }
    }

    #[test]
    fn refuses_inflated_token_counts() {
        let m = model();
        let e = expected(&m);
        let mut r = receipt();
        r.output_tokens = 4 + OUTPUT_TOKEN_SLACK + 1;
        assert_eq!(
            check_receipt(&r, &e, 4, 1010),
            Err(ReceiptCheckError::OutputTokens)
        );
        r.output_tokens = 65;
        assert_eq!(
            check_receipt(&r, &e, 1000, 1010),
            Err(ReceiptCheckError::OutputTokens)
        );
        let mut r = receipt();
        r.input_tokens = 301;
        assert_eq!(
            check_receipt(&r, &e, 20, 1010),
            Err(ReceiptCheckError::InputTokens)
        );
    }

    #[test]
    fn no_streamed_bytes_allow_no_completion_tokens() {
        let m = model();
        let e = expected(&m);
        let mut r = receipt();
        r.output_tokens = 1;
        assert_eq!(
            check_receipt(&r, &e, 0, 1010),
            Err(ReceiptCheckError::OutputTokens)
        );
        r.output_tokens = 0;
        check_receipt(&r, &e, 0, 1010).unwrap();
    }

    #[test]
    fn completion_tokens_are_capped_at_bytes_plus_four() {
        let m = model();
        let e = expected(&m);
        let mut r = receipt();
        r.output_tokens = 10 + 4;
        check_receipt(&r, &e, 10, 1010).unwrap();
        r.output_tokens = 10 + 5;
        assert_eq!(
            check_receipt(&r, &e, 10, 1010),
            Err(ReceiptCheckError::OutputTokens)
        );
    }

    #[test]
    fn the_token_bounds_follow_the_documented_formulas() {
        assert_eq!(input_token_bound(100, 3), 100 + 8 * 3 + 32);
        assert_eq!(input_token_bound(u64::MAX, 3), u64::MAX);
        assert_eq!(output_token_bound(None, 1000), 1004);
        assert_eq!(output_token_bound(Some(64), 1000), 64);
        assert_eq!(output_token_bound(Some(5000), 1000), 1004);
    }

    #[test]
    fn new_failures_answer_502_or_402() {
        for (e, code) in [
            (JobError::Settlement, "settlement_failed"),
            (JobError::ResponseTooLarge, "response_too_large"),
            (JobError::Truncated, "response_truncated"),
        ] {
            let api = e.into_api_error(PrivacyClass::P0);
            assert_eq!(api.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(api.code(), code);
        }
        assert_eq!(
            JobError::InsufficientCredit
                .into_api_error(PrivacyClass::P0)
                .status(),
            StatusCode::PAYMENT_REQUIRED
        );
    }

    #[test]
    fn refuses_times_outside_the_job_window() {
        let m = model();
        let e = expected(&m);
        let mut r = receipt();
        r.started_at = 1000 - MAX_CLOCK_SKEW_SECS - 1;
        assert_eq!(
            check_receipt(&r, &e, 20, 1010),
            Err(ReceiptCheckError::Time)
        );
        let mut r = receipt();
        r.completed_at = 1010 + MAX_CLOCK_SKEW_SECS + 1;
        assert_eq!(
            check_receipt(&r, &e, 20, 1010),
            Err(ReceiptCheckError::Time)
        );
    }

    #[test]
    fn job_hashes_bind_every_field_and_the_salt() {
        let m = model();
        let base = job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P0, "{}", None, true);
        assert_eq!(
            base,
            job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P0, "{}", None, true)
        );
        let variants = [
            job_hash(&[1; 32], "c", 1, &m, PrivacyClass::P0, "{}", None, true),
            job_hash(&[0; 32], "d", 1, &m, PrivacyClass::P0, "{}", None, true),
            job_hash(&[0; 32], "c", 2, &m, PrivacyClass::P0, "{}", None, true),
            job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P1, "{}", None, true),
            job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P0, "{ }", None, true),
            job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P0, "{}", Some(0), true),
            job_hash(&[0; 32], "c", 1, &m, PrivacyClass::P0, "{}", None, false),
        ];
        for v in variants {
            assert_ne!(v, base);
        }
    }

    #[test]
    fn prepare_forwards_only_whitelisted_fields() {
        let body = json!({
            "model": "m-1",
            "messages": [{"role": "user", "content": "hi", "name": "x"}],
            "temperature": 0.5,
            "max_tokens": 9,
            "user": "ignored",
            "flotilla_privacy_class": "p0",
        });
        let p = prepare(body.to_string().as_bytes()).unwrap();
        let prompt: Value = serde_json::from_str(&p.prompt_json).unwrap();
        assert_eq!(
            prompt,
            json!({
                "messages": [{"role": "user", "content": "hi"}],
                "temperature": 0.5,
                "max_tokens": 9,
            })
        );
        assert!(prompt.get("model").is_none());
        assert_eq!(p.requested_class, Some(PrivacyClass::P0));
        assert_eq!(p.prompt_bytes, 2);
    }

    #[test]
    fn prepare_forwards_seed_and_logprob_fields() {
        let body = json!({
            "model": "m-1",
            "messages": [{"role": "user", "content": "hi"}],
            "temperature": 0.0,
            "seed": 42,
            "logprobs": true,
            "top_logprobs": 5,
        });
        let p = prepare(body.to_string().as_bytes()).unwrap();
        let prompt: Value = serde_json::from_str(&p.prompt_json).unwrap();
        assert_eq!(
            prompt,
            json!({
                "messages": [{"role": "user", "content": "hi"}],
                "temperature": 0.0,
                "seed": 42,
                "logprobs": true,
                "top_logprobs": 5,
            })
        );
        let bad = [
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "top_logprobs": 2}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "logprobs": false, "top_logprobs": 2}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "logprobs": true, "top_logprobs": 21}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "seed": -1}),
        ];
        for b in bad {
            assert_eq!(
                prepare(b.to_string().as_bytes()).unwrap_err().code(),
                "invalid_request",
                "{b}"
            );
        }
    }

    #[test]
    fn prepare_refuses_unsupported_requests() {
        let bad = [
            json!({"model": "m", "messages": []}),
            json!({"model": "m", "messages": [{"role": "tool", "content": "x"}]}),
            json!({"model": "m", "messages": [{"role": "user", "content": [{"type": "text"}]}]}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "tools": []}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "n": 2}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "temperature": 3}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "max_tokens": 0}),
            json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "flotilla_privacy_class": "p9"}),
            json!({"model": "has space", "messages": [{"role": "user", "content": "x"}]}),
        ];
        for b in bad {
            assert!(prepare(b.to_string().as_bytes()).is_err(), "{b}");
        }
    }

    #[test]
    fn bearer_tokens_are_parsed_strictly() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer_token(&h), None);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer sk-1"),
        );
        assert_eq!(bearer_token(&h), Some("sk-1"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer sk-1"),
        );
        assert_eq!(bearer_token(&h), Some("sk-1"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic sk-1"),
        );
        assert_eq!(bearer_token(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(bearer_token(&h), None);
    }

    #[test]
    fn the_no_capacity_error_names_the_eligible_classes() {
        let e = no_capacity(PrivacyClass::P1, vec![PrivacyClass::P0]);
        assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            e.body()["error"],
            json!({
                "message": "no provider can take this job at privacy class p1 now",
                "type": "server_error",
                "code": "no_eligible_capacity",
                "eligible_classes": ["p0"],
            })
        );
    }
}
