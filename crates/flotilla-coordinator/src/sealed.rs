//! The P1 relay: attested provider discovery and the sealed chat completion.
//!
//! | route | auth | answer |
//! |---|---|---|
//! | `GET /v1/sealed/providers?model=<model_id>` | none | the attested P1 sessions that serve the model |
//! | `POST /v1/sealed/chat/completions` | bearer key | the sealed output, streamed as SSE or as one JSON body |
//!
//! The coordinator never sees a P1 prompt or a P1 completion. The consumer verifies a
//! session's attestation, seals the request to the session's HPKE job key, and the coordinator
//! relays the ciphertext both ways:
//!
//! ```text
//! consumer                         coordinator                         provider (TEE)
//!   GET /v1/sealed/providers  -->    attested P1 sessions
//!   verify the AMD and NVIDIA chains, the report and the binding
//!   seal to hpke_pubkey with sealed_request_aad(provider, session_id, job_id, model)
//!   POST /v1/sealed/chat/completions  -->  job_dispatch {sealed_request}  -->  open, run
//!   <-- SSE / JSON of sealed chunks   <--  job_chunk {sealed_chunk}       <--  seal each chunk
//!                                   <--  job_done {P1 receipt}          <--  sign
//!                                   check, countersign, record
//! ```
//!
//! ## `GET /v1/sealed/providers`
//!
//! The answer lists every live session that registered at P1 with an attestation that
//! verified under this coordinator's policy, serves the model, and whose provider is not cooling
//! down. A session below P1 is never listed. Each entry carries `provider`, `session_id`,
//! `session_nonce`, `hpke_pubkey`, optional `xwing_pubkey`, `attestation`, `models`, `est_prefill_tps` and
//! `est_decode_tps`. With no such session the answer is `503` with code
//! `no_eligible_capacity`.
//!
//! ## `POST /v1/sealed/chat/completions`
//!
//! ```json
//! {
//!   "model": "m-1",
//!   "provider": "0x..",            // 20 bytes
//!   "session_id": "0x..",          // 32 bytes, from /v1/sealed/providers
//!   "job_id": "c0ffee-1",          // 1 to 128 of A-Z a-z 0-9 . _ : -
//!   "max_tokens": 256,             // required
//!   "stream": true,
//!   "suite": "xwing_hybrid",      // omit both fields for legacy v2
//!   "padding_profile": "strict",
//!   "sealed_request": { "encapped_key": "0x..", "ciphertext_b64": "..." }
//! }
//! ```
//!
//! The consumer picks `job_id`, because the request's associated data binds it. The steps are:
//!
//! 1. The bearer key must exist and have a positive unreserved balance (`401`, `402`).
//! 2. The body must parse, the model must be priced, and the sealed request must be a whole
//!    number of blocks within the limit (`400`, `404`).
//! 3. `(provider, session_id)` must be a live attested P1 session that serves the model. If it
//!    is not, the answer is `503` with code `no_eligible_capacity`. The job is never sent to
//!    another session or run at a lower class.
//! 4. The job hash is `sha256(encapped_key || ciphertext)`. A job hash that was already claimed is refused
//!    with `409`, including while the original job is in flight.
//! 5. The coordinator reserves the worst-case cost: the input bound below and `max_tokens`.
//! 6. The request is dispatched sealed. The coordinator never opens it.
//! 7. Each sealed chunk is relayed as it arrives. A plaintext chunk ends the job as a protocol
//!    fault, and the provider cools down.
//! 8. The P1 receipt is checked against the dispatch and the coordinator's byte counts,
//!    countersigned and recorded. Only then does the consumer get `usage` and the end of the
//!    stream. A receipt that is refused fails the job with `settlement_failed`.
//!
//! The coordinator counts the most plaintext bytes each ciphertext can hold: its length less
//! the 16-byte tag and the 4-byte length field. These counts bound the receipt:
//!
//! ```text
//! input_tokens  <= request_plaintext_bound + 32
//! output_tokens <= sum(chunk_plaintext_bound) + 4      (0 when no chunk was relayed)
//! output_tokens <= max_tokens
//! ```
//!
//! The input bound needs no per-message allowance: each message costs more JSON bytes than its
//! chat template tokens.
//!
//! ### The answer
//!
//! With `stream: true`, each SSE event is one JSON object, and the stream ends with `[DONE]`:
//!
//! | `object` | fields |
//! |---|---|
//! | `flotilla.sealed.chunk` | `id`, `job_id`, `seq`, `last`, `sealed_chunk` |
//! | `flotilla.sealed.done` | `id`, `job_id`, `job_hash`, `usage`, `flotilla` |
//!
//! With `stream: false`, one `flotilla.sealed.completion` object carries every chunk in order,
//! with `job_hash` and `usage`. Both answers carry the `x-flotilla-job-hash` and
//! `x-flotilla-privacy-class` headers. The consumer opens the chunks with the response key it
//! derives from its HPKE context and the salt on chunk 0, under `sealed_chunk_aad`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use flotilla_protocol::ledger::{split_receipt, ModelPrice};
use flotilla_protocol::seal::{LENGTH_PREFIX_BYTES, TAG_BYTES};
use flotilla_protocol::wire::MAX_JOB_ID_BYTES;
use flotilla_protocol::{
    format_hex, parse_hex_fixed, sha256, verify_provider_signature, Address, Bytes32, ModelId,
    PrivacyClass, Receipt, SealedChunkWire, SealedRequestWire, MAX_SEALED_WIRE_FRAME_BYTES,
};
use futures_util::stream::{self, Stream};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::Instant as Deadline;

use crate::api::{
    authenticate, check_receipt, data, eligible_classes, insufficient_credit, no_capacity,
    output_token_bound, usage_json, ApiError, ExpectedReceipt, JobError, Reservation, Usage,
    CONSUMER_BUFFER, INPUT_TOKEN_BASE, JOB_HASH_HEADER, PRIVACY_CLASS_HEADER,
};
use crate::hub::{
    sealed_plaintext_bound, Chunk, DispatchError, JobHandle, SealedDispatch, Terminal,
};
use crate::ledger_store::{CompletedJob, KeyHash};
use crate::{unix_now, CoordinatorState};

/// The largest `/v1/sealed/chat/completions` body, in bytes: a 4 MiB sealed request as base64
/// and its JSON fields fit.
pub const MAX_SEALED_BODY_BYTES: usize = MAX_SEALED_WIRE_FRAME_BYTES;

/// The privacy class of every job on this relay.
const CLASS: PrivacyClass = PrivacyClass::P1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProvidersQuery {
    pub(crate) model: Option<String>,
}

/// `GET /v1/sealed/providers?model=<model_id>`: the attested P1 sessions that serve a model.
pub(crate) async fn sealed_providers(
    State(state): State<CoordinatorState>,
    Query(q): Query<ProvidersQuery>,
) -> Result<Json<Value>, ApiError> {
    let model = q.model.ok_or_else(|| {
        ApiError::bad_request("invalid_request", "the model parameter is required")
    })?;
    let model = ModelId::new(model)
        .map_err(|e| ApiError::bad_request("invalid_request", format!("model: {e}")))?;
    if state.price(&model).is_none() {
        return Err(model_not_found(&model));
    }
    let listed = state.hub().list_sealed_providers(&model);
    if listed.is_empty() {
        return Err(sealed_no_capacity(&state, &model));
    }
    let data: Vec<Value> = listed
        .iter()
        .map(|p| {
            let mut entry = json!({
                "provider": format_hex(&p.provider),
                "session_id": format_hex(&p.session_id),
                "session_nonce": format_hex(&p.session_nonce),
                "hpke_pubkey": format_hex(&p.hpke_pubkey),
                "attestation": &*p.attestation,
                "models": p.models,
                "est_prefill_tps": p.est_prefill_tps,
                "est_decode_tps": p.est_decode_tps,
            });
            if let Some(key) = &p.xwing_pubkey {
                entry["xwing_pubkey"] = json!(flotilla_protocol::format_hex_slice(key));
            }
            entry
        })
        .collect();
    Ok(Json(json!({
        "object": "list",
        "model": model.as_str(),
        "privacy_class": CLASS,
        "data": data,
    })))
}

fn model_not_found(model: &ModelId) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "model_not_found",
        format!("model {model} is not offered"),
    )
}

/// `503 no_eligible_capacity` for P1, with the classes that do have capacity now.
fn sealed_no_capacity(state: &CoordinatorState, model: &ModelId) -> ApiError {
    let snapshots = state.hub().snapshots();
    no_capacity(CLASS, eligible_classes(&snapshots, model))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedChatRequest {
    suite: Option<flotilla_protocol::SealedSuite>,
    padding_profile: Option<flotilla_protocol::PaddingProfile>,
    model: String,
    provider: String,
    session_id: String,
    job_id: String,
    max_tokens: Option<u32>,
    #[serde(default)]
    stream: bool,
    sealed_request: SealedRequestWire,
}

/// A sealed request after its checks.
#[derive(Debug)]
pub(crate) struct ParsedSealed {
    pub(crate) model: ModelId,
    pub(crate) provider: Address,
    pub(crate) session_id: Bytes32,
    pub(crate) job_id: String,
    pub(crate) max_tokens: u32,
    pub(crate) stream: bool,
    pub(crate) sealed_request: SealedRequestWire,
    /// The most plaintext bytes the sealed request can hold.
    pub(crate) plaintext_bound: u64,
    pub(crate) job_hash: Bytes32,
}

/// Whether a consumer-chosen job identifier is 1 to 128 bytes of `A-Z a-z 0-9 . _ : -`.
pub fn is_valid_sealed_job_id(job_id: &str) -> bool {
    !job_id.is_empty()
        && job_id.len() <= MAX_JOB_ID_BYTES
        && job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The job hash of a sealed request: `sha256(encapped_key || ciphertext)`.
pub fn sealed_job_hash(encapped_key: &[u8], ciphertext: &[u8]) -> Bytes32 {
    let mut bytes = Vec::with_capacity(encapped_key.len() + ciphertext.len());
    bytes.extend_from_slice(encapped_key);
    bytes.extend_from_slice(ciphertext);
    sha256(&bytes)
}

/// The most prompt tokens a sealed request whose plaintext is at most `plaintext_bound` bytes
/// can carry.
pub fn sealed_input_token_bound(plaintext_bound: u64) -> u64 {
    plaintext_bound.saturating_add(INPUT_TOKEN_BASE)
}

pub(crate) fn parse_sealed(body: &[u8]) -> Result<ParsedSealed, ApiError> {
    let invalid = |m: String| ApiError::bad_request("invalid_request", m);
    let mut req: SealedChatRequest =
        serde_json::from_slice(body).map_err(|e| invalid(format!("invalid request: {e}")))?;
    let model = ModelId::new(req.model).map_err(|e| invalid(format!("model: {e}")))?;
    let provider: Address = parse_hex_fixed(&req.provider)
        .map_err(|_| invalid("provider must be 0x and 40 hex digits".into()))?;
    let session_id: Bytes32 = parse_hex_fixed(&req.session_id)
        .map_err(|_| invalid("session_id must be 0x and 64 hex digits".into()))?;
    if !is_valid_sealed_job_id(&req.job_id) {
        return Err(invalid(
            "job_id must be 1 to 128 of A-Z, a-z, 0-9, '.', '_', ':' and '-'".into(),
        ));
    }
    let max_tokens = match req.max_tokens {
        Some(m) if m >= 1 => m,
        Some(_) => return Err(invalid("max_tokens must be at least 1".into())),
        None => {
            return Err(invalid(
                "max_tokens is required for a sealed request".into(),
            ))
        }
    };
    if req.sealed_request.suite.is_some() || req.sealed_request.padding_profile.is_some() {
        return Err(invalid(
            "specify suite and padding_profile at the top level".into(),
        ));
    }
    req.sealed_request.suite = req.suite;
    req.sealed_request.padding_profile = req.padding_profile;
    let sealed = req.sealed_request.decode_request().map_err(|e| {
        ApiError::bad_request("invalid_sealed_request", format!("sealed_request: {e}"))
    })?;
    let plaintext_bound = sealed
        .ciphertext
        .len()
        .checked_sub(TAG_BYTES + LENGTH_PREFIX_BYTES)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| {
            ApiError::bad_request("invalid_sealed_request", "sealed_request is too short")
        })?;
    let job_hash = sealed_job_hash(&sealed.enc, &sealed.ciphertext);
    Ok(ParsedSealed {
        model,
        provider,
        session_id,
        job_id: req.job_id,
        max_tokens,
        stream: req.stream,
        sealed_request: req.sealed_request,
        plaintext_bound,
        job_hash,
    })
}

/// What a sealed job's driver needs.
struct SealedPlan {
    state: CoordinatorState,
    key_hash: KeyHash,
    consumer_id: String,
    job_hash: Bytes32,
    epoch: u64,
    model: ModelId,
    max_tokens: u32,
    price: ModelPrice,
    input_token_bound: u64,
}

/// One event of a sealed job, for the consumer.
#[derive(Debug)]
enum SealedEvent {
    Chunk {
        seq: u64,
        last: bool,
        sealed: SealedChunkWire,
    },
    /// The job finished and its receipt is recorded.
    Done(Usage),
    Error(JobError),
}

/// `POST /v1/sealed/chat/completions`.
pub(crate) async fn sealed_chat_completions(
    State(state): State<CoordinatorState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let key = authenticate(&state, &headers).await?;
    let req = parse_sealed(&body)?;
    let price = state
        .price(&req.model)
        .cloned()
        .ok_or_else(|| model_not_found(&req.model))?;
    if key
        .credit_balance_micro_usd
        .saturating_sub(key.reserved_micro_usd)
        <= 0
    {
        return Err(insufficient_credit());
    }
    let hub = Arc::clone(state.hub());
    // The request is sealed to this one session: it never runs anywhere else.
    if !hub.is_sealed_target(&req.provider, &req.session_id, &req.model) {
        return Err(sealed_no_capacity(&state, &req.model));
    }

    let config = state.config();
    let input_token_bound = sealed_input_token_bound(req.plaintext_bound);
    let output_bound = output_token_bound(Some(req.max_tokens), config.max_response_bytes);
    let reservation_micro_usd = split_receipt(0, 0, &price, input_token_bound, output_bound)
        .map_err(|_| insufficient_credit())?
        .amount;
    let reservation = Reservation::acquire_for(&state, &key.key_hash, reservation_micro_usd)
        .await
        .map_err(|e| e.into_api_error(CLASS))?;

    if !claim_job(&state, req.job_hash).await? {
        reservation.release().await;
        return Err(duplicate_job());
    }
    let epoch = unix_now() / config.epoch_length_secs;
    let dispatched_at = unix_now();
    let dispatch = SealedDispatch {
        job_id: req.job_id.clone(),
        epoch,
        consumer_id: key.consumer_id.clone(),
        job_hash: req.job_hash,
        model: req.model.clone(),
        max_tokens: Some(req.max_tokens),
        stream: req.stream,
        sealed_request: req.sealed_request,
    };
    let handle = match hub.dispatch_sealed_job(req.provider, req.session_id, dispatch) {
        Ok(h) => h,
        Err(e) => {
            reservation.release().await;
            return Err(match e {
                DispatchError::DuplicateJobId => ApiError::new(
                    StatusCode::CONFLICT,
                    "duplicate_job_id",
                    "the job_id is in use; seal the request again under a new job_id",
                ),
                DispatchError::Encode => ApiError::bad_request(
                    "invalid_sealed_request",
                    "the sealed request cannot be dispatched",
                ),
                DispatchError::SessionGone | DispatchError::NotEligible => {
                    sealed_no_capacity(&state, &req.model)
                }
            });
        }
    };

    let plan = SealedPlan {
        state: state.clone(),
        key_hash: key.key_hash,
        consumer_id: key.consumer_id,
        job_hash: req.job_hash,
        epoch,
        model: req.model.clone(),
        max_tokens: req.max_tokens,
        price,
        input_token_bound,
    };
    let (tx, mut rx) = mpsc::channel(CONSUMER_BUFFER);
    tokio::spawn(run_sealed(plan, handle, reservation, tx, dispatched_at));

    let meta = SealedMeta {
        id: format!("sealed-{}", hex::encode(&req.job_hash[..12])),
        created: unix_now(),
        model: req.model.to_string(),
        provider: format_hex(&req.provider),
        session_id: format_hex(&req.session_id),
        job_id: req.job_id,
        job_hash: format_hex(&req.job_hash),
    };
    let first = rx
        .recv()
        .await
        .unwrap_or(SealedEvent::Error(JobError::Internal));
    if let SealedEvent::Error(e) = first {
        return Err(e.into_api_error(CLASS));
    }
    let mut response = if req.stream {
        Sse::new(sealed_sse(first, rx, meta))
            .keep_alive(KeepAlive::default())
            .into_response()
    } else {
        collect_sealed(first, rx, meta).await?
    };
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&format_hex(&req.job_hash)) {
        headers.insert(JOB_HASH_HEADER, v);
    }
    headers.insert(
        PRIVACY_CLASS_HEADER,
        HeaderValue::from_static(CLASS.as_str()),
    );
    Ok(response)
}

fn duplicate_job() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "duplicate_job",
        "this sealed request has already been submitted",
    )
}

async fn claim_job(state: &CoordinatorState, job_hash: Bytes32) -> Result<bool, ApiError> {
    let ledger = Arc::clone(state.ledger());
    tokio::task::spawn_blocking(move || ledger.claim_sealed_job(&job_hash))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| {
            tracing::error!(error = %e, "receipt lookup failed");
            ApiError::internal()
        })
}

/// Drives a sealed job to its end, then releases what the job did not settle.
async fn run_sealed(
    plan: SealedPlan,
    mut handle: JobHandle,
    mut reservation: Reservation,
    tx: mpsc::Sender<SealedEvent>,
    dispatched_at: u64,
) {
    drive_sealed(&plan, &mut handle, &tx, dispatched_at, &mut reservation).await;
    drop(handle);
    reservation.release().await;
}

/// The relay state of one sealed job.
struct Relay<'a> {
    tx: &'a mpsc::Sender<SealedEvent>,
    seq: u64,
    received_bytes: u64,
    max_bytes: u64,
}

enum Relayed {
    /// The chunk reached the consumer, or the consumer is gone and the job is cancelled.
    Sent,
    /// The consumer did not take the chunk in time.
    ConsumerStalled,
    /// The job streamed more than the response size limit.
    TooLarge,
    /// The hub passed a chunk with no sealed output. The hub refuses these, so this is a fault.
    NotSealed,
}

impl Relay<'_> {
    async fn relay(&mut self, chunk: Chunk, cancelled: bool, wait: std::time::Duration) -> Relayed {
        let Some(sealed) = chunk.sealed_chunk else {
            return Relayed::NotSealed;
        };
        let bound = sealed_plaintext_bound(&sealed, self.seq, chunk.last).unwrap_or(u64::MAX);
        self.received_bytes = self.received_bytes.saturating_add(bound);
        if self.received_bytes > self.max_bytes {
            return Relayed::TooLarge;
        }
        let seq = self.seq;
        self.seq += 1;
        if cancelled {
            return Relayed::Sent;
        }
        let event = SealedEvent::Chunk {
            seq,
            last: chunk.last,
            sealed,
        };
        match tokio::time::timeout(wait, self.tx.send(event)).await {
            Ok(Ok(())) => Relayed::Sent,
            Ok(Err(_)) | Err(_) => Relayed::ConsumerStalled,
        }
    }
}

/// Runs the dispatched sealed job to its end. There is no retry: the request is sealed to one
/// session.
///
/// | timer | starts | on expiry |
/// |---|---|---|
/// | provider | dispatch, then each relayed chunk | cancel, cool the provider down, `504` |
/// | consumer | a chunk waits for the consumer | cancel, as if the consumer left |
/// | cancel grace | the cancel, once; never reset | stop waiting, cool the provider down |
async fn drive_sealed(
    plan: &SealedPlan,
    handle: &mut JobHandle,
    tx: &mpsc::Sender<SealedEvent>,
    dispatched_at: u64,
    reservation: &mut Reservation,
) {
    let hub = Arc::clone(plan.state.hub());
    let config = plan.state.config();
    let wait = config.inter_chunk_timeout;
    let started = Instant::now();
    let mut relay = Relay {
        tx,
        seq: 0,
        received_bytes: 0,
        max_bytes: config.max_response_bytes as u64,
    };
    let mut cancel_deadline: Option<Deadline> = None;
    let mut provider_deadline = Deadline::now() + config.prefill_timeout;
    let mut chunks_open = true;

    loop {
        let cancelled = cancel_deadline.is_some();
        let deadline = cancel_deadline.unwrap_or(provider_deadline);
        tokio::select! {
            biased;
            _ = tx.closed(), if !cancelled => {
                hub.cancel(handle.session_id, &handle.job_id);
                cancel_deadline = Some(Deadline::now() + config.cancel_grace);
            }
            chunk = handle.chunks.recv(), if chunks_open => {
                let Some(chunk) = chunk else {
                    chunks_open = false;
                    continue;
                };
                match relay.relay(chunk, cancelled, wait).await {
                    Relayed::Sent => {}
                    Relayed::ConsumerStalled => {
                        tracing::info!("the consumer stopped reading; cancelling the sealed job");
                        hub.cancel(handle.session_id, &handle.job_id);
                        cancel_deadline = Some(Deadline::now() + config.cancel_grace);
                    }
                    Relayed::TooLarge => {
                        tracing::warn!(provider = %hex::encode(handle.provider), "sealed job exceeded the response size limit");
                        hub.cancel(handle.session_id, &handle.job_id);
                        if !cancelled {
                            send_final(tx, SealedEvent::Error(JobError::ResponseTooLarge), wait).await;
                        }
                        return;
                    }
                    Relayed::NotSealed => {
                        hub.cancel(handle.session_id, &handle.job_id);
                        hub.cooldown(&handle.provider);
                        if !cancelled {
                            send_final(tx, SealedEvent::Error(JobError::Violation), wait).await;
                        }
                        return;
                    }
                }
                provider_deadline = Deadline::now() + config.inter_chunk_timeout;
            }
            terminal = &mut handle.terminal => {
                // A chunk queued just before the terminal still goes out first.
                while let Ok(chunk) = handle.chunks.try_recv() {
                    let cancelled = cancel_deadline.is_some();
                    match relay.relay(chunk, cancelled, wait).await {
                        Relayed::Sent => {}
                        Relayed::ConsumerStalled => {
                            cancel_deadline = Some(Deadline::now() + config.cancel_grace);
                        }
                        Relayed::TooLarge => {
                            if !cancelled {
                                send_final(tx, SealedEvent::Error(JobError::ResponseTooLarge), wait).await;
                            }
                            return;
                        }
                        Relayed::NotSealed => {
                            hub.cooldown(&handle.provider);
                            if !cancelled {
                                send_final(tx, SealedEvent::Error(JobError::Violation), wait).await;
                            }
                            return;
                        }
                    }
                }
                let cancelled = cancel_deadline.is_some();
                let terminal = terminal.unwrap_or(Terminal::Disconnected);
                let event = match terminal {
                    Terminal::Done { receipt, provider_signature, output_bytes } => {
                        let usage = settle_sealed(
                            plan,
                            handle.provider,
                            &receipt,
                            &provider_signature,
                            output_bytes,
                            dispatched_at,
                            reservation,
                        )
                        .await;
                        hub.record_job_duration(
                            &handle.provider,
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        match usage {
                            Some(usage) => SealedEvent::Done(usage),
                            None => SealedEvent::Error(JobError::Settlement),
                        }
                    }
                    Terminal::Failed(reason) => SealedEvent::Error(JobError::Failed(reason)),
                    Terminal::Disconnected => SealedEvent::Error(JobError::Disconnected),
                    Terminal::Truncated => SealedEvent::Error(JobError::Truncated),
                    Terminal::TooLarge => {
                        tracing::warn!(provider = %hex::encode(handle.provider), "sealed job exceeded the response size limit");
                        SealedEvent::Error(JobError::ResponseTooLarge)
                    }
                    Terminal::Violation(why) => {
                        tracing::warn!(provider = %hex::encode(handle.provider), why, "sealed job ended by a protocol fault");
                        SealedEvent::Error(JobError::Violation)
                    }
                };
                if !cancelled {
                    send_final(tx, event, wait).await;
                }
                return;
            }
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!(provider = %hex::encode(handle.provider), "sealed job timed out");
                hub.abandon_hung(handle.session_id, &handle.job_id);
                if !cancelled {
                    send_final(tx, SealedEvent::Error(JobError::Timeout), wait).await;
                }
                return;
            }
        }
    }
}

async fn send_final(tx: &mpsc::Sender<SealedEvent>, event: SealedEvent, wait: std::time::Duration) {
    let _ = tokio::time::timeout(wait, tx.send(event)).await;
}

/// Checks, countersigns and records a P1 receipt, settling the reservation. Returns the usage
/// when the receipt was recorded, and `None` when the job must fail.
async fn settle_sealed(
    plan: &SealedPlan,
    provider: Address,
    receipt: &Receipt,
    provider_signature: &[u8],
    output_bytes: u64,
    dispatched_at: u64,
    reservation: &mut Reservation,
) -> Option<Usage> {
    let state = &plan.state;
    let hub = state.hub();
    let domain = state.domain();
    if output_bytes > state.config().max_response_bytes as u64 {
        tracing::warn!(provider = %hex::encode(provider), "refused a sealed receipt above the response size limit");
        return None;
    }
    let expected = ExpectedReceipt {
        epoch: plan.epoch,
        job_hash: plan.job_hash,
        model: &plan.model,
        privacy_class: CLASS,
        provider,
        consumer_id: &plan.consumer_id,
        coordinator: state.coordinator_address(),
        dispatched_at,
        max_tokens: Some(plan.max_tokens),
        input_token_bound: plan.input_token_bound,
    };
    if let Err(e) = check_receipt(receipt, &expected, output_bytes, unix_now()) {
        tracing::warn!(provider = %hex::encode(provider), error = %e, "refused a sealed receipt");
        hub.cooldown(&provider);
        return None;
    }
    if let Err(e) = verify_provider_signature(&domain, receipt, provider_signature) {
        tracing::warn!(provider = %hex::encode(provider), error = %e, "refused a sealed receipt signature");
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
    let recorded = tokio::task::spawn_blocking(move || {
        ledger.record_completed_job(&CompletedJob {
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
        })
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
            tracing::error!(error = %e, "could not record a sealed receipt");
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "the ledger task failed");
            None
        }
    }
}

struct SealedMeta {
    id: String,
    created: u64,
    model: String,
    provider: String,
    session_id: String,
    job_id: String,
    job_hash: String,
}

impl SealedMeta {
    fn chunk(&self, seq: u64, last: bool, sealed: &SealedChunkWire) -> Value {
        json!({
            "id": self.id,
            "object": "flotilla.sealed.chunk",
            "job_id": self.job_id,
            "seq": seq,
            "last": last,
            "sealed_chunk": sealed,
        })
    }

    fn flotilla(&self) -> Value {
        json!({ "privacy_class": CLASS, "receipt_recorded": true })
    }
}

struct SseState {
    pending: Option<SealedEvent>,
    rx: mpsc::Receiver<SealedEvent>,
    queue: Vec<Event>,
    meta: SealedMeta,
    finished: bool,
}

fn sealed_sse(
    first: SealedEvent,
    rx: mpsc::Receiver<SealedEvent>,
    meta: SealedMeta,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let state = SseState {
        pending: Some(first),
        rx,
        queue: Vec::new(),
        meta,
        finished: false,
    };
    stream::unfold(state, |mut st| async move {
        loop {
            if !st.queue.is_empty() {
                let ev = st.queue.remove(0);
                return Some((Ok(ev), st));
            }
            if st.finished {
                return None;
            }
            let next = match st.pending.take() {
                Some(ev) => Some(ev),
                None => st.rx.recv().await,
            };
            match next.unwrap_or(SealedEvent::Error(JobError::Internal)) {
                SealedEvent::Chunk { seq, last, sealed } => {
                    st.queue.push(data(&st.meta.chunk(seq, last, &sealed)));
                }
                SealedEvent::Done(usage) => {
                    st.queue.push(data(&json!({
                        "id": st.meta.id,
                        "object": "flotilla.sealed.done",
                        "job_id": st.meta.job_id,
                        "job_hash": st.meta.job_hash,
                        "usage": usage_json(usage),
                        "flotilla": st.meta.flotilla(),
                    })));
                    st.queue.push(Event::default().data("[DONE]"));
                    st.finished = true;
                }
                SealedEvent::Error(e) => {
                    st.queue.push(data(&e.into_api_error(CLASS).body()));
                    st.finished = true;
                }
            }
        }
    })
}

async fn collect_sealed(
    first: SealedEvent,
    mut rx: mpsc::Receiver<SealedEvent>,
    meta: SealedMeta,
) -> Result<Response, ApiError> {
    let mut chunks = Vec::new();
    let mut next = Some(first);
    loop {
        let event = match next.take() {
            Some(ev) => Some(ev),
            None => rx.recv().await,
        };
        match event {
            Some(SealedEvent::Chunk { seq, last, sealed }) => chunks.push(json!({
                "seq": seq,
                "last": last,
                "sealed_chunk": sealed,
            })),
            Some(SealedEvent::Done(usage)) => {
                return Ok(Json(json!({
                    "id": meta.id,
                    "object": "flotilla.sealed.completion",
                    "created": meta.created,
                    "model": meta.model,
                    "provider": meta.provider,
                    "session_id": meta.session_id,
                    "job_id": meta.job_id,
                    "job_hash": meta.job_hash,
                    "chunks": chunks,
                    "usage": usage_json(usage),
                    "flotilla": meta.flotilla(),
                }))
                .into_response());
            }
            Some(SealedEvent::Error(e)) => return Err(e.into_api_error(CLASS)),
            None => return Err(ApiError::internal()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_protocol::seal::{seal_request, Ephemeral, JobSecret, REQUEST_BLOCK_BYTES};

    fn wire(plaintext: &[u8]) -> SealedRequestWire {
        let secret = JobSecret::from_keying_material(&[7; 32]);
        let (sealed, _) = seal_request(
            Ephemeral::from_keying_material(&[9; 32]),
            &secret.public_key(),
            b"aad",
            plaintext,
        )
        .unwrap();
        SealedRequestWire::from_sealed(&sealed)
    }

    fn body(w: &SealedRequestWire) -> Value {
        json!({
            "model": "m-1",
            "provider": format_hex(&[0xaa; 20]),
            "session_id": format_hex(&[0xbb; 32]),
            "job_id": "job-1",
            "max_tokens": 16,
            "stream": true,
            "sealed_request": w,
        })
    }

    #[test]
    fn parses_a_sealed_request_and_hashes_its_ciphertext() {
        let w = wire(b"{}");
        let p = parse_sealed(body(&w).to_string().as_bytes()).unwrap();
        let sealed = w.to_sealed().unwrap();
        assert_eq!(p.provider, [0xaa; 20]);
        assert_eq!(p.session_id, [0xbb; 32]);
        assert_eq!(p.max_tokens, 16);
        assert!(p.stream);
        assert_eq!(p.job_hash, sealed_job_hash(&sealed.enc, &sealed.ciphertext));
        let mut cat = sealed.enc.to_vec();
        cat.extend_from_slice(&sealed.ciphertext);
        assert_eq!(p.job_hash, sha256(&cat));
        // One 4096-byte block less the length field.
        assert_eq!(p.plaintext_bound, (REQUEST_BLOCK_BYTES - 4) as u64);
        assert_eq!(sealed_input_token_bound(p.plaintext_bound), 4092 + 32);
    }

    #[test]
    fn suite_and_padding_must_match_wire_widths() {
        let mut b = body(&wire(b"{}"));
        b["suite"] = json!("xwing_hybrid");
        assert!(parse_sealed(&serde_json::to_vec(&b).unwrap()).is_err());
        b["padding_profile"] = json!("standard");
        assert!(parse_sealed(&serde_json::to_vec(&b).unwrap()).is_err());
        b["sealed_request"]["encapped_key"] = json!(format!("0x{}", "ab".repeat(1120)));
        assert!(parse_sealed(&serde_json::to_vec(&b).unwrap()).is_ok());
        b["padding_profile"] = json!("strict");
        assert!(parse_sealed(&serde_json::to_vec(&b).unwrap()).is_err());
        b["padding_profile"] = json!("standard");
        b["suite"] = json!("x25519_hpke");
        assert!(parse_sealed(&serde_json::to_vec(&b).unwrap()).is_err());
    }

    #[test]
    fn refuses_malformed_sealed_requests() {
        let w = wire(b"{}");
        let cases: Vec<(&str, Value)> = vec![
            ("max_tokens", json!(null)),
            ("max_tokens", json!(0)),
            ("job_id", json!("")),
            ("job_id", json!("has space")),
            ("job_id", json!("x".repeat(129))),
            ("provider", json!("0x12")),
            ("session_id", json!(format_hex(&[0; 20]))),
            ("model", json!("has space")),
        ];
        for (field, value) in cases {
            let mut b = body(&w);
            b[field] = value.clone();
            let e = parse_sealed(b.to_string().as_bytes()).unwrap_err();
            assert_eq!(e.code(), "invalid_request", "{field}={value}");
        }
        let mut b = body(&w);
        b["prompt"] = json!("plaintext");
        assert_eq!(
            parse_sealed(b.to_string().as_bytes()).unwrap_err().code(),
            "invalid_request"
        );
        let mut b = body(&w);
        b["sealed_request"]["ciphertext_b64"] = json!("AAAA");
        assert_eq!(
            parse_sealed(b.to_string().as_bytes()).unwrap_err().code(),
            "invalid_sealed_request"
        );
        let mut b = body(&w);
        b["sealed_request"]["ciphertext_b64"] = json!("not base64!");
        assert_eq!(
            parse_sealed(b.to_string().as_bytes()).unwrap_err().code(),
            "invalid_sealed_request"
        );
    }

    #[test]
    fn sealed_job_ids_use_a_safe_alphabet() {
        assert!(is_valid_sealed_job_id("a.b_c:d-1"));
        assert!(is_valid_sealed_job_id(&"x".repeat(128)));
        assert!(!is_valid_sealed_job_id(&"x".repeat(129)));
        assert!(!is_valid_sealed_job_id(""));
        assert!(!is_valid_sealed_job_id("a/b"));
        assert!(!is_valid_sealed_job_id("é"));
    }
}
