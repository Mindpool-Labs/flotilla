//! The canary spot-checker.
//!
//! The coordinator sends deterministic prompts with known answers to live providers and
//! compares what comes back with [`flotilla_protocol::canary::evaluate_canary`].
//!
//! ```text
//! run_canary_once
//!   for each live provider that is not cooling down, at most `concurrency` at once:
//!     pick a canary for a model it serves
//!     dispatch to one of its sessions, a fresh opaque consumer id, temperature 0, seed, logprobs
//!     collect the text and the token log-probabilities, within `job_timeout` in total
//!     verdict = evaluate_canary(spec, text, logprobs)
//!     record the audit; on a penalised failure, in the same transaction, forfeit the holdback
//!     on a penalised failure, quarantine the provider in the hub
//! ```
//!
//! ## What a provider sees
//!
//! A canary job carries a consumer identifier of the form `usr_` and 16 hex digits, new for
//! each job. Ordinary chat requests may also set `seed`, `logprobs` and `top_logprobs`, so
//! none of these fields marks a job as a canary.
//!
//! ## Billing
//!
//! A canary job debits no API key and reserves no credit. Its receipt is never countersigned
//! and never recorded, so it never reaches an epoch, a payout tree or a consumer.
//!
//! ## Penalties
//!
//! | outcome | audit | forfeit and quarantine |
//! |---|---|---|
//! | `pass` | passed | no |
//! | `empty_output`, `missing_logprobs`, `logprob_drift`, `text_mismatch` | failed | yes |
//! | `dispatch_failed`: protocol violation, too much output, invalid log-probabilities | failed | yes |
//! | `dispatch_failed`: a terminal job failure, or no answer within the deadlines | failed | yes |
//! | `dispatch_failed`: a retryable job failure, a lost session, a full chunk queue | failed | only at `refusal_threshold` in a row |
//!
//! A provider could dodge every spot-check with retryable failures. The hub counts those
//! refusals per provider, in memory; any other outcome ends the count. The refusal that
//! reaches `refusal_threshold` is penalised as `repeated_refusal`.
//!
//! ## Publication
//!
//! `GET /v1/canaries` lists recent audits: provider, model, passed, verdict status, forfeited
//! amount and time. Prompts, reference answers and observed tokens are never published.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::Json;
use flotilla_protocol::canary::{
    evaluate_canary, CanaryError, CanarySpec, CanaryVerdict, TokenLogprob, MAX_TOP_LOGPROBS,
};
use flotilla_protocol::{format_hex, parse_hex_fixed, Address, Bytes32, ModelId, PrivacyClass};
use futures_util::StreamExt as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Instant as Deadline;

use crate::api::{job_hash, ApiError};
use crate::hub::{self, Chunk, Dispatch, Terminal};
use crate::ledger_store::{CanaryAudit, NewCanaryAudit};
use crate::{unix_now, ConfigError, CoordinatorState};

/// The prefix of the opaque consumer identifier of a canary job.
pub const CANARY_CONSUMER_PREFIX: &str = "usr_";
/// The most token log-probability entries the checker keeps for one canary job.
pub const MAX_CANARY_LOGPROBS: usize = 4096;
/// The most audits `GET /v1/canaries` returns.
pub const MAX_CANARY_LIST: usize = 200;

/// How the spot-checker runs.
#[derive(Debug, Clone)]
pub struct CanaryConfig {
    /// The canaries to send. Each provider gets one canary per round, for a model it serves.
    pub specs: Vec<CanarySpec>,
    /// The time between two rounds.
    pub interval: Duration,
    /// How long a provider takes no job after a penalised failure.
    pub quarantine: Duration,
    /// The top-k alternatives asked for at each token position. At most 20.
    pub top_logprobs: u8,
    /// The longest one canary job may take from dispatch to its end, whatever it streams.
    pub job_timeout: Duration,
    /// The most providers checked at once in one round.
    pub concurrency: usize,
    /// The retryable refusals in a row that count as a failed canary.
    pub refusal_threshold: u32,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            specs: Vec::new(),
            interval: Duration::from_secs(600),
            quarantine: Duration::from_secs(86_400),
            top_logprobs: 5,
            job_timeout: Duration::from_secs(120),
            concurrency: 8,
            refusal_threshold: 2,
        }
    }
}

impl CanaryConfig {
    /// Checks every canary and the timing values.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.interval.is_zero() {
            return Err(ConfigError::Invalid("the canary interval must not be zero"));
        }
        if self.job_timeout.is_zero() {
            return Err(ConfigError::Invalid(
                "the canary job timeout must not be zero",
            ));
        }
        if self.concurrency == 0 || self.concurrency > 1024 {
            return Err(ConfigError::Invalid(
                "the canary concurrency must be 1 to 1024",
            ));
        }
        if self.refusal_threshold == 0 {
            return Err(ConfigError::Invalid(
                "the canary refusal threshold must be at least 1",
            ));
        }
        if usize::from(self.top_logprobs) > MAX_TOP_LOGPROBS {
            return Err(ConfigError::Invalid(
                "canary top_logprobs must be at most 20",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        for spec in &self.specs {
            spec.validate()
                .map_err(|_| ConfigError::Invalid("a canary specification is not valid"))?;
            if !ids.insert(spec.id.as_str()) {
                return Err(ConfigError::Invalid("a canary identifier appears twice"));
            }
            if spec
                .messages
                .iter()
                .any(|m| !matches!(m.role.as_str(), "system" | "user" | "assistant"))
            {
                return Err(ConfigError::Invalid(
                    "a canary message role must be system, user or assistant",
                ));
            }
        }
        Ok(())
    }
}

/// The result of one spot-check of one provider.
#[derive(Debug, Clone, PartialEq)]
pub struct CanaryOutcome {
    /// The provider.
    pub provider: Address,
    /// The canary that was sent.
    pub canary_id: String,
    /// The model that was checked.
    pub model: ModelId,
    /// The verdict.
    pub verdict: CanaryVerdict,
    /// Whether the failure was penalised: holdback forfeited and provider quarantined.
    pub penalised: bool,
    /// The holdback forfeited, in micro-USD.
    pub forfeited_micro_usd: u64,
}

/// What one canary job produced.
struct Collected {
    verdict: CanaryVerdict,
    penalised: bool,
    /// Whether the provider refused the job with a retryable failure.
    refused: bool,
}

/// A fresh consumer identifier for one canary job, in the same form as an ordinary one.
pub(crate) fn opaque_consumer_id() -> String {
    format!("{CANARY_CONSUMER_PREFIX}{:016x}", rand::random::<u64>())
}

/// Whether a chunk shows that the provider is working: content, log-probabilities, or the end.
fn makes_progress(chunk: &Chunk) -> bool {
    !chunk.delta_content.is_empty()
        || chunk.logprobs.as_ref().is_some_and(|l| !l.is_empty())
        || chunk.last
}

/// The request a canary sends, as JSON text: deterministic sampling with log-probabilities.
pub(crate) fn canary_prompt_json(spec: &CanarySpec, top_logprobs: u8) -> String {
    let messages: Vec<Value> = spec
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": m.content }))
        .collect();
    json!({
        "messages": messages,
        "temperature": 0.0,
        "seed": spec.seed,
        "max_tokens": spec.max_tokens,
        "logprobs": true,
        "top_logprobs": top_logprobs,
    })
    .to_string()
}

fn dispatch_failed(reason: &str, penalised: bool) -> Collected {
    Collected {
        verdict: CanaryVerdict::DispatchFailed {
            reason: reason.to_owned(),
        },
        penalised,
        refused: false,
    }
}

fn refused(reason: &str) -> Collected {
    Collected {
        refused: true,
        ..dispatch_failed(reason, false)
    }
}

/// Sends one canary to one provider and judges the answer. Returns `None` when no session of
/// the provider could take the job, or when the canary itself is not valid; nothing is
/// recorded then.
pub async fn check_provider(
    state: &CoordinatorState,
    config: &CanaryConfig,
    provider: Address,
    spec: &CanarySpec,
) -> Option<CanaryOutcome> {
    let hub = Arc::clone(state.hub());
    let cfg = state.config();
    let prompt_json = canary_prompt_json(spec, config.top_logprobs);
    let epoch = unix_now() / cfg.epoch_length_secs;
    let salt: Bytes32 = rand::random();
    let class = PrivacyClass::P0;
    let max_tokens = Some(spec.max_tokens);
    let consumer_id = opaque_consumer_id();
    let hash = job_hash(
        &salt,
        &consumer_id,
        epoch,
        &spec.model,
        class,
        &prompt_json,
        max_tokens,
        false,
    );
    let dispatch = Dispatch {
        job_id: hub::new_job_id(),
        epoch,
        consumer_id,
        job_hash: hash,
        model: spec.model.clone(),
        privacy_class: class,
        prompt_json,
        max_tokens,
        stream: false,
    };
    let mut handle = match hub.dispatch_canary_to_provider(provider, dispatch) {
        Ok(h) => h,
        Err(e) => {
            tracing::debug!(provider = %hex::encode(provider), error = %e, "no session took a canary");
            return None;
        }
    };

    let max_bytes = cfg.max_response_bytes as u64;
    let mut text = String::new();
    let mut logprobs: Vec<TokenLogprob> = Vec::new();
    let mut chunks_open = true;
    // The silence deadline moves only on progress; the absolute deadline never moves.
    let absolute = Deadline::now() + config.job_timeout;
    let mut deadline = Deadline::now() + cfg.prefill_timeout;
    let collected = loop {
        tokio::select! {
            biased;
            chunk = handle.chunks.recv(), if chunks_open => {
                let Some(chunk) = chunk else {
                    chunks_open = false;
                    continue;
                };
                let progress = makes_progress(&chunk);
                let Chunk { delta_content, logprobs: lp, .. } = chunk;
                if (text.len() + delta_content.len()) as u64 > max_bytes {
                    hub.cancel(handle.session_id, &handle.job_id);
                    break dispatch_failed("response_too_large", true);
                }
                text.push_str(&delta_content);
                if let Some(lp) = lp {
                    if logprobs.len() + lp.len() > MAX_CANARY_LOGPROBS {
                        hub.cancel(handle.session_id, &handle.job_id);
                        break dispatch_failed("too_many_logprobs", true);
                    }
                    logprobs.extend(lp);
                }
                if progress {
                    deadline = Deadline::now() + cfg.inter_chunk_timeout;
                }
            }
            terminal = &mut handle.terminal => {
                // Drain what the provider sent before its terminal.
                while let Ok(Chunk { delta_content, logprobs: lp, .. }) = handle.chunks.try_recv() {
                    text.push_str(&delta_content);
                    if let Some(lp) = lp {
                        logprobs.extend(lp);
                    }
                }
                if text.len() as u64 > max_bytes || logprobs.len() > MAX_CANARY_LOGPROBS {
                    break dispatch_failed("response_too_large", true);
                }
                break match terminal.unwrap_or(Terminal::Disconnected) {
                    Terminal::Done { .. } => match evaluate_canary(spec, &text, &logprobs) {
                        Ok(verdict) => {
                            let penalised = !verdict.is_pass();
                            Collected { verdict, penalised, refused: false }
                        }
                        Err(CanaryError::InvalidLogprob(_)) => {
                            dispatch_failed("invalid_logprobs", true)
                        }
                        Err(CanaryError::InvalidSpec(why)) => {
                            tracing::error!(canary = %spec.id, why, "a canary specification is not valid");
                            return None;
                        }
                    },
                    // A terminal failure on a well-formed canary is a failed spot-check.
                    Terminal::Failed(reason) if !reason.is_retryable() => {
                        dispatch_failed(reason.as_str(), true)
                    }
                    Terminal::Failed(reason) => refused(reason.as_str()),
                    Terminal::Disconnected => refused("provider_disconnected"),
                    Terminal::Truncated => refused("response_truncated"),
                    Terminal::TooLarge => dispatch_failed("response_too_large", true),
                    Terminal::Violation(_) => dispatch_failed("protocol_violation", true),
                };
            }
            _ = tokio::time::sleep_until(deadline.min(absolute)) => {
                hub.abandon_hung(handle.session_id, &handle.job_id);
                break dispatch_failed("timeout", true);
            }
        }
    };
    drop(handle);

    let mut collected = collected;
    if collected.refused {
        if hub.record_canary_refusal(&provider) >= config.refusal_threshold {
            hub.clear_canary_refusals(&provider);
            collected = dispatch_failed("repeated_refusal", true);
        }
    } else {
        hub.clear_canary_refusals(&provider);
    }

    let ledger = Arc::clone(state.ledger());
    let canary_id = spec.id.clone();
    let model = spec.model.clone();
    let verdict = collected.verdict.clone();
    let forfeit = collected.penalised;
    let recorded = tokio::task::spawn_blocking(move || {
        ledger.record_canary_audit(&NewCanaryAudit {
            canary_id: &canary_id,
            provider,
            model: &model,
            verdict: &verdict,
            forfeit,
            checked_at: unix_now(),
        })
    })
    .await;
    let forfeited_micro_usd = match recorded {
        Ok(Ok(audit)) => audit.forfeited_micro_usd,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not record a canary audit");
            0
        }
        Err(e) => {
            tracing::error!(error = %e, "the ledger task failed");
            0
        }
    };
    if collected.penalised {
        // The quarantine holds even if the audit could not be written.
        hub.quarantine_provider(&provider, config.quarantine);
        tracing::warn!(
            provider = %hex::encode(provider),
            canary = %spec.id,
            forfeited_micro_usd,
            "a provider failed a canary"
        );
    }
    Some(CanaryOutcome {
        provider,
        canary_id: spec.id.clone(),
        model: spec.model.clone(),
        verdict: collected.verdict,
        penalised: collected.penalised,
        forfeited_micro_usd,
    })
}

/// Runs one round: each live provider that is not cooling down gets one canary for a model it
/// serves, at most `config.concurrency` at once. Each check ends within `config.job_timeout`
/// of its dispatch, so one silent provider cannot hold up the others. Providers that serve no
/// canary model are skipped.
pub async fn run_canary_once(
    state: &CoordinatorState,
    config: &CanaryConfig,
) -> Vec<CanaryOutcome> {
    let hub = state.hub();
    let mut by_model: BTreeMap<&ModelId, Vec<&CanarySpec>> = BTreeMap::new();
    for spec in &config.specs {
        by_model.entry(&spec.model).or_default().push(spec);
    }
    let mut checks = Vec::new();
    for provider in hub.online_providers() {
        if hub.is_cooling_down(&provider) {
            continue;
        }
        let choices: Vec<&CanarySpec> = hub
            .provider_models(&provider)
            .iter()
            .filter_map(|m| by_model.get(m))
            .flatten()
            .copied()
            .collect();
        if choices.is_empty() {
            continue;
        }
        let spec = choices[rand::random_range(0..choices.len())];
        checks.push(check_provider(state, config, provider, spec));
    }
    futures_util::stream::iter(checks)
        .buffer_unordered(config.concurrency)
        .filter_map(std::future::ready)
        .collect()
        .await
}

/// Starts the spot-checker: one round every `config.interval`, the first after one interval.
pub fn spawn_canary_runner(
    state: CoordinatorState,
    config: CanaryConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + config.interval,
            config.interval,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let outcomes = run_canary_once(&state, &config).await;
            let failed = outcomes.iter().filter(|o| !o.verdict.is_pass()).count();
            tracing::info!(checked = outcomes.len(), failed, "canary round finished");
        }
    })
}

/// The published form of an audit. The verdict is reduced to its status, so no reference
/// answer or observed token is published.
pub(crate) fn audit_json(a: &CanaryAudit) -> Value {
    let status = serde_json::to_value(&a.verdict)
        .ok()
        .and_then(|v| v.get("status").cloned())
        .unwrap_or(Value::Null);
    json!({
        "provider": format_hex(&a.provider),
        "model": a.model_id,
        "passed": a.passed,
        "verdict": status,
        "forfeited_micro_usd": a.forfeited_micro_usd,
        "checked_at": a.checked_at,
    })
}

/// The query of `GET /v1/canaries`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CanaryQuery {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /v1/canaries`: recent audits, newest first.
pub(crate) async fn list_canaries(
    State(state): State<CoordinatorState>,
    Query(q): Query<CanaryQuery>,
) -> Result<Json<Value>, ApiError> {
    let provider: Option<Address> = q
        .provider
        .as_deref()
        .map(parse_hex_fixed)
        .transpose()
        .map_err(|_| {
            ApiError::bad_request(
                "invalid_provider",
                "the provider must be 0x and 40 hex digits",
            )
        })?;
    let limit = q.limit.unwrap_or(50).clamp(1, MAX_CANARY_LIST);
    let ledger = Arc::clone(state.ledger());
    let audits =
        tokio::task::spawn_blocking(move || ledger.list_canary_audits(provider.as_ref(), limit))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(|e| {
                tracing::error!(error = %e, "canary listing failed");
                ApiError::internal()
            })?;
    let data: Vec<Value> = audits.iter().map(audit_json).collect();
    Ok(Json(json!({ "object": "list", "data": data })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flotilla_protocol::canary::CanaryMessage;

    pub(crate) fn spec() -> CanarySpec {
        CanarySpec {
            id: "c-1".into(),
            model: ModelId::new("m-1").unwrap(),
            messages: vec![CanaryMessage {
                role: "user".into(),
                content: "secret prompt".into(),
            }],
            seed: 7,
            max_tokens: 8,
            expected_text: "four".into(),
            expected_logprobs: Vec::new(),
            require_logprobs: false,
            max_logprob_l1_delta: 0.5,
            min_token_match_ratio: 0.9,
        }
    }

    #[test]
    fn the_canary_prompt_is_deterministic_and_asks_for_logprobs() {
        let v: Value = serde_json::from_str(&canary_prompt_json(&spec(), 5)).unwrap();
        assert_eq!(
            v,
            json!({
                "messages": [{"role": "user", "content": "secret prompt"}],
                "temperature": 0.0,
                "seed": 7,
                "max_tokens": 8,
                "logprobs": true,
                "top_logprobs": 5,
            })
        );
    }

    #[test]
    fn the_configuration_is_checked() {
        let ok = CanaryConfig {
            specs: vec![spec()],
            ..CanaryConfig::default()
        };
        ok.validate().unwrap();
        let mut twice = ok.clone();
        twice.specs.push(spec());
        assert!(twice.validate().is_err());
        let mut bad_role = ok.clone();
        bad_role.specs[0].messages[0].role = "tool".into();
        assert!(bad_role.validate().is_err());
        let mut bad_spec = ok.clone();
        bad_spec.specs[0].max_tokens = 0;
        assert!(bad_spec.validate().is_err());
        assert!(CanaryConfig {
            top_logprobs: 21,
            ..ok.clone()
        }
        .validate()
        .is_err());
        for bad in [
            CanaryConfig {
                interval: Duration::ZERO,
                ..ok.clone()
            },
            CanaryConfig {
                job_timeout: Duration::ZERO,
                ..ok.clone()
            },
            CanaryConfig {
                concurrency: 0,
                ..ok.clone()
            },
            CanaryConfig {
                refusal_threshold: 0,
                ..ok
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn canary_consumer_ids_are_fresh_and_opaque() {
        let a = opaque_consumer_id();
        let b = opaque_consumer_id();
        assert_ne!(a, b);
        for id in [&a, &b] {
            let hex = id.strip_prefix(CANARY_CONSUMER_PREFIX).unwrap();
            assert_eq!(hex.len(), 16);
            assert!(hex.bytes().all(|c| c.is_ascii_hexdigit()));
            assert!(!id.contains("canary") && !id.contains("flotilla"));
        }
    }

    #[test]
    fn only_content_logprobs_or_the_end_make_progress() {
        let empty = Chunk {
            delta_content: String::new(),
            finish_reason: None,
            logprobs: None,
            last: false,
            sealed_chunk: None,
        };
        assert!(!makes_progress(&empty));
        assert!(!makes_progress(&Chunk {
            logprobs: Some(Vec::new()),
            ..empty.clone()
        }));
        assert!(makes_progress(&Chunk {
            delta_content: "x".into(),
            ..empty.clone()
        }));
        assert!(makes_progress(&Chunk {
            last: true,
            ..empty
        }));
    }

    #[test]
    fn a_published_audit_carries_no_tokens() {
        let audit = CanaryAudit {
            audit_id: 1,
            canary_id: "c-1".into(),
            provider: [7; 20],
            model_id: "m-1".into(),
            passed: false,
            verdict: CanaryVerdict::LogprobDrift {
                position: 0,
                expected_token: "four".into(),
                observed_token: "five".into(),
                delta: None,
                max_allowed: 0.5,
            },
            forfeited_micro_usd: 360,
            checked_at: 99,
        };
        let v = audit_json(&audit);
        assert_eq!(
            v,
            json!({
                "provider": format_hex(&[7u8; 20]),
                "model": "m-1",
                "passed": false,
                "verdict": "logprob_drift",
                "forfeited_micro_usd": 360,
                "checked_at": 99,
            })
        );
        let text = v.to_string();
        assert!(!text.contains("four") && !text.contains("five") && !text.contains("c-1"));
    }
}
