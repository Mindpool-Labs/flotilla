//! The owner's limits on what the agent runs, and the filter that keeps a job to data only.
//!
//! [`OwnerPolicy`] holds three limits: how many jobs run at once, the hours of the day (UTC)
//! in which the agent accepts jobs, and the highest privacy class it serves. A job that breaks
//! a limit is refused at once with a typed reason; it never waits in a queue.
//!
//! A job of class `P0` arrives as plaintext ([`MAX_PLAINTEXT_CLASS`]). A job of class `P1`
//! ([`MAX_SUPPORTED_CLASS`]) arrives sealed to the session's job key, and the agent serves it
//! only on a session the coordinator accepted at `P1` after it checked the hardware
//! attestation.
//!
//! [`parse_job_request`] turns the chat request text of a job into a [`BackendRequest`]. It
//! copies the chat messages and a fixed list of sampling parameters, and nothing else. A job
//! cannot name a tool, a function, a file or any other engine feature, because no such field
//! reaches the engine. [`parse_sealed_job_request`] does the same for the opened text of a
//! sealed job, and refuses a text that names a model: the sealed request is bound to the
//! model of the job message, so the text has no say in it.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use flotilla_protocol::{JobFailedReason, ModelId, PrivacyClass, MAX_TOP_LOGPROBS};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::backend::{BackendRequest, ChatMessage};

/// The request fields a job may carry. Every other field is dropped before the engine sees
/// the request.
pub const ALLOWED_REQUEST_FIELDS: [&str; 10] = [
    "messages",
    "model",
    "temperature",
    "top_p",
    "max_tokens",
    "stream",
    "stop",
    "seed",
    "logprobs",
    "top_logprobs",
];

/// The most alternative tokens a job may ask the engine to report at each position.
pub const MAX_TOP_LOGPROBS_REQUEST: u8 = 20;

/// The chat roles a message may have.
pub const ALLOWED_ROLES: [&str; 3] = ["system", "user", "assistant"];

/// The most stop sequences a job may carry.
pub const MAX_STOP_SEQUENCES: usize = 16;

/// The longest stop sequence, in bytes.
pub const MAX_STOP_SEQUENCE_BYTES: usize = 256;

/// The highest privacy class this agent serves.
///
/// A job of this class arrives sealed. The agent claims it only with an attestation source,
/// and runs such a job only on a session the coordinator accepted at this class.
pub const MAX_SUPPORTED_CLASS: PrivacyClass = PrivacyClass::P1;

/// The highest privacy class of a job that arrives as plaintext. A job above this class must
/// arrive sealed.
pub const MAX_PLAINTEXT_CLASS: PrivacyClass = PrivacyClass::P0;

/// An owner policy value that is out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The concurrency limit is zero.
    #[error("max_concurrency must be at least 1")]
    ZeroConcurrency,
    /// An availability window hour is out of range, or the window is empty.
    #[error("the availability window must be START-END with START in 0..=23, END in 0..=24 and START different from END")]
    Window,
    /// The privacy class is above the class this agent serves.
    #[error("this agent serves privacy class p1 at most")]
    ClassNotSupported,
}

/// The hours of the day, in UTC, in which the agent accepts jobs.
///
/// The window opens at the start of `start_hour` and closes at the start of `end_hour`. A
/// window whose start is after its end runs through midnight: `22-6` is open from 22:00 to
/// 06:00.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleWindow {
    start_hour: u8,
    end_hour: u8,
}

impl ScheduleWindow {
    /// Builds a window. `start_hour` is 0 to 23, `end_hour` is 0 to 24, and they differ.
    pub fn new(start_hour: u8, end_hour: u8) -> Result<Self, PolicyError> {
        if start_hour > 23 || end_hour > 24 || start_hour == end_hour {
            return Err(PolicyError::Window);
        }
        Ok(Self {
            start_hour,
            end_hour,
        })
    }

    /// Parses `START-END`, for example `9-17` or `22-6`.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let (start, end) = text.split_once('-').ok_or(PolicyError::Window)?;
        let hour = |part: &str| -> Result<u8, PolicyError> {
            let part = part.trim();
            if part.is_empty() || part.len() > 2 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PolicyError::Window);
            }
            part.parse().map_err(|_| PolicyError::Window)
        };
        Self::new(hour(start)?, hour(end)?)
    }

    /// The hour the window opens.
    pub fn start_hour(&self) -> u8 {
        self.start_hour
    }

    /// The hour the window closes.
    pub fn end_hour(&self) -> u8 {
        self.end_hour
    }

    /// Whether the window is open at `unix_secs`, in seconds since the Unix epoch.
    pub fn is_open_at(&self, unix_secs: u64) -> bool {
        let hour = ((unix_secs / 3600) % 24) as u8;
        if self.start_hour < self.end_hour {
            self.start_hour <= hour && hour < self.end_hour
        } else {
            hour >= self.start_hour || hour < self.end_hour
        }
    }
}

/// The owner's limits. Clones share one concurrency limit.
#[derive(Debug, Clone)]
pub struct OwnerPolicy {
    max_concurrency: u32,
    window: Option<ScheduleWindow>,
    allowed_class: PrivacyClass,
    slots: Arc<Semaphore>,
}

impl OwnerPolicy {
    /// A policy that runs at most `max_concurrency` jobs at once, at any hour, at class `P0`.
    pub fn new(max_concurrency: u32) -> Result<Self, PolicyError> {
        if max_concurrency == 0 {
            return Err(PolicyError::ZeroConcurrency);
        }
        Ok(Self {
            max_concurrency,
            window: None,
            allowed_class: PrivacyClass::P0,
            slots: Arc::new(Semaphore::new(max_concurrency as usize)),
        })
    }

    /// Limits the agent to the hours of `window`.
    pub fn with_window(mut self, window: ScheduleWindow) -> Self {
        self.window = Some(window);
        self
    }

    /// Sets the highest privacy class the agent serves. A class above
    /// [`MAX_SUPPORTED_CLASS`] is refused. Class `P1` also needs an attestation source in the
    /// agent configuration.
    pub fn with_allowed_class(mut self, class: PrivacyClass) -> Result<Self, PolicyError> {
        if class > MAX_SUPPORTED_CLASS {
            return Err(PolicyError::ClassNotSupported);
        }
        self.allowed_class = class;
        Ok(self)
    }

    /// The most jobs that run at once.
    pub fn max_concurrency(&self) -> u32 {
        self.max_concurrency
    }

    /// The availability window, when the owner set one.
    pub fn window(&self) -> Option<ScheduleWindow> {
        self.window
    }

    /// The highest privacy class the agent serves.
    pub fn allowed_class(&self) -> PrivacyClass {
        self.allowed_class
    }

    /// The number of jobs that hold a slot now.
    pub fn inflight(&self) -> u32 {
        let free = self
            .slots
            .available_permits()
            .min(self.max_concurrency as usize) as u32;
        self.max_concurrency - free
    }

    /// Admits a job of `class` now, by the system clock. See [`OwnerPolicy::admit_at`].
    pub fn admit(&self, class: PrivacyClass) -> Result<JobPermit, JobFailedReason> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.admit_at(class, now)
    }

    /// Admits a job of `class` at `unix_secs`, or says why not.
    ///
    /// The checks run in a fixed order: the class (`CouldNotOpen`), then the availability
    /// window (`BudgetWindowClosed`), then the concurrency limit (`AtCapacity`). The job holds
    /// its slot until the returned permit is dropped.
    pub fn admit_at(
        &self,
        class: PrivacyClass,
        unix_secs: u64,
    ) -> Result<JobPermit, JobFailedReason> {
        if class > self.allowed_class || class > MAX_SUPPORTED_CLASS {
            return Err(JobFailedReason::CouldNotOpen);
        }
        if let Some(window) = self.window {
            if !window.is_open_at(unix_secs) {
                return Err(JobFailedReason::BudgetWindowClosed);
            }
        }
        match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(permit) => Ok(JobPermit { _permit: permit }),
            Err(TryAcquireError::NoPermits) | Err(TryAcquireError::Closed) => {
                Err(JobFailedReason::AtCapacity)
            }
        }
    }
}

/// One of the owner's concurrency slots. Dropping it frees the slot.
#[derive(Debug)]
pub struct JobPermit {
    _permit: OwnedSemaphorePermit,
}

/// Builds the engine request for a job from its chat request text.
///
/// `model` and `dispatch_max_tokens` come from the job message, not from the text. The text
/// must be a JSON object with a `messages` array. Only the fields in
/// [`ALLOWED_REQUEST_FIELDS`] are read; every other field is dropped. A `model` or `stream`
/// field in the text is checked for its type and then ignored: the job message names the
/// model, and the agent always reads the engine's output as a stream.
///
/// `seed` is an integer from 0 to 2^64 - 1. `logprobs` is a boolean. `top_logprobs` is an
/// integer from 0 to [`MAX_TOP_LOGPROBS_REQUEST`], and it needs `logprobs` set to `true`.
///
/// The result is `Malformed` when the text is not such an object, and `ParametersUnsupported`
/// when an allowed field holds a value the agent does not pass on.
pub fn parse_job_request(
    model: &ModelId,
    prompt_json: &str,
    dispatch_max_tokens: Option<u32>,
) -> Result<BackendRequest, JobFailedReason> {
    let value: Value = serde_json::from_str(prompt_json).map_err(|_| JobFailedReason::Malformed)?;
    job_request_from_value(model, &value, dispatch_max_tokens)
}

/// Builds the engine request from a parsed request value. See [`parse_job_request`].
fn job_request_from_value(
    model: &ModelId,
    value: &Value,
    dispatch_max_tokens: Option<u32>,
) -> Result<BackendRequest, JobFailedReason> {
    let object = value.as_object().ok_or(JobFailedReason::Malformed)?;

    let messages = object
        .get("messages")
        .and_then(Value::as_array)
        .ok_or(JobFailedReason::Malformed)?;
    if messages.is_empty() {
        return Err(JobFailedReason::Malformed);
    }
    let messages = messages
        .iter()
        .map(parse_message)
        .collect::<Result<Vec<_>, _>>()?;

    match object.get("model") {
        None | Some(Value::Null) | Some(Value::String(_)) => {}
        Some(_) => return Err(JobFailedReason::Malformed),
    }
    match object.get("stream") {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(_) => return Err(JobFailedReason::Malformed),
    }

    let temperature = bounded_number(object.get("temperature"), 0.0, 2.0)?;
    let top_p = bounded_number(object.get("top_p"), 0.0, 1.0)?;

    let body_max_tokens = match object.get("max_tokens") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let tokens = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or(JobFailedReason::ParametersUnsupported)?;
            Some(tokens)
        }
    };
    if dispatch_max_tokens == Some(0) {
        return Err(JobFailedReason::ParametersUnsupported);
    }
    let max_tokens = match (dispatch_max_tokens, body_max_tokens) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    let stop = parse_stop(object.get("stop"))?;

    let seed = match object.get("seed") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or(JobFailedReason::ParametersUnsupported)?,
        ),
    };
    let logprobs = match object.get("logprobs") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(wanted)) => *wanted,
        Some(_) => return Err(JobFailedReason::ParametersUnsupported),
    };
    let top_logprobs = match object.get("top_logprobs") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let count = value
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .filter(|n| *n <= MAX_TOP_LOGPROBS_REQUEST)
                .ok_or(JobFailedReason::ParametersUnsupported)?;
            if !logprobs {
                return Err(JobFailedReason::ParametersUnsupported);
            }
            Some(count)
        }
    };

    Ok(BackendRequest {
        model: model.clone(),
        messages,
        temperature,
        top_p,
        max_tokens,
        stop,
        seed,
        logprobs,
        top_logprobs,
    })
}

/// Builds the engine request for a sealed job from its opened request text.
///
/// The rules of [`parse_job_request`] apply, with three more. The text must be UTF-8 JSON, or
/// the result is `Malformed`. No object in the text, at any depth, may have the same key
/// twice, or the result is `Malformed`: a second key must not hide the first one from the
/// checks. And no object in the text, at any depth, may have a `model` key, whatever its
/// value, or the result is `PlaintextCarriesModel`: the job message names the model, and the
/// sealed request is bound to that model.
pub fn parse_sealed_job_request(
    model: &ModelId,
    plaintext: &[u8],
    dispatch_max_tokens: Option<u32>,
) -> Result<BackendRequest, JobFailedReason> {
    let text = std::str::from_utf8(plaintext).map_err(|_| JobFailedReason::Malformed)?;
    let UniqueKeys(value) = serde_json::from_str(text).map_err(|_| JobFailedReason::Malformed)?;
    if has_model_key(&value) {
        return Err(JobFailedReason::PlaintextCarriesModel);
    }
    job_request_from_value(model, &value, dispatch_max_tokens)
}

/// A JSON value in which no object has the same key twice.
struct UniqueKeys(Value);

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(UniqueKeysVisitor)
            .map(UniqueKeys)
    }
}

struct UniqueKeysVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueKeysVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value in which no object has the same key twice")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(UniqueKeys(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(serde::de::Error::custom("an object has the same key twice"));
            }
            let UniqueKeys(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Whether any object in `value` has a `model` key.
fn has_model_key(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.contains_key("model") || object.values().any(has_model_key),
        Value::Array(items) => items.iter().any(has_model_key),
        _ => false,
    }
}

// The request limit and the protocol limit are one number.
const _: () = assert!(MAX_TOP_LOGPROBS_REQUEST as usize == MAX_TOP_LOGPROBS);

fn parse_message(value: &Value) -> Result<ChatMessage, JobFailedReason> {
    let object = value.as_object().ok_or(JobFailedReason::Malformed)?;
    let role = object
        .get("role")
        .and_then(Value::as_str)
        .ok_or(JobFailedReason::Malformed)?;
    if !ALLOWED_ROLES.contains(&role) {
        return Err(JobFailedReason::ParametersUnsupported);
    }
    let content = match object.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => {
            let mut text = String::new();
            for part in parts {
                text.push_str(text_part(part)?);
            }
            text
        }
        _ => return Err(JobFailedReason::Malformed),
    };
    Ok(ChatMessage {
        role: role.to_string(),
        content,
    })
}

/// The text of one `{"type":"text","text":"..."}` content part. Any other part type (an image,
/// audio, a file) is refused.
fn text_part(part: &Value) -> Result<&str, JobFailedReason> {
    let object = part.as_object().ok_or(JobFailedReason::Malformed)?;
    match object.get("type").and_then(Value::as_str) {
        Some("text") => object
            .get("text")
            .and_then(Value::as_str)
            .ok_or(JobFailedReason::Malformed),
        Some(_) => Err(JobFailedReason::ParametersUnsupported),
        None => Err(JobFailedReason::Malformed),
    }
}

fn bounded_number(
    value: Option<&Value>,
    low: f64,
    high: f64,
) -> Result<Option<f64>, JobFailedReason> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = value
                .as_f64()
                .filter(|n| n.is_finite() && *n >= low && *n <= high)
                .ok_or(JobFailedReason::ParametersUnsupported)?;
            Ok(Some(number))
        }
    }
}

fn parse_stop(value: Option<&Value>) -> Result<Vec<String>, JobFailedReason> {
    let sequences: Vec<String> = match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or(JobFailedReason::ParametersUnsupported)?,
        Some(_) => return Err(JobFailedReason::ParametersUnsupported),
    };
    if sequences.len() > MAX_STOP_SEQUENCES
        || sequences
            .iter()
            .any(|s| s.is_empty() || s.len() > MAX_STOP_SEQUENCE_BYTES)
    {
        return Err(JobFailedReason::ParametersUnsupported);
    }
    Ok(sequences)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HOUR: u64 = 3600;
    const DAY: u64 = 24 * HOUR;

    fn model() -> ModelId {
        ModelId::new("test-model").unwrap()
    }

    #[test]
    fn a_policy_needs_at_least_one_slot() {
        assert_eq!(
            OwnerPolicy::new(0).unwrap_err(),
            PolicyError::ZeroConcurrency
        );
        let policy = OwnerPolicy::new(3).unwrap();
        assert_eq!(policy.max_concurrency(), 3);
        assert_eq!(policy.allowed_class(), PrivacyClass::P0);
        assert_eq!(policy.window(), None);
        assert_eq!(policy.inflight(), 0);
    }

    #[test]
    fn a_full_policy_answers_at_capacity_at_once_and_frees_a_slot_on_drop() {
        let policy = OwnerPolicy::new(2).unwrap();
        let first = policy.admit(PrivacyClass::P0).unwrap();
        let second = policy.admit(PrivacyClass::P0).unwrap();
        assert_eq!(policy.inflight(), 2);
        assert_eq!(
            policy.admit(PrivacyClass::P0).unwrap_err(),
            JobFailedReason::AtCapacity
        );
        drop(first);
        assert_eq!(policy.inflight(), 1);
        let third = policy.admit(PrivacyClass::P0).unwrap();
        assert_eq!(
            policy.admit(PrivacyClass::P0).unwrap_err(),
            JobFailedReason::AtCapacity
        );
        drop((second, third));
        assert_eq!(policy.inflight(), 0);
    }

    #[test]
    fn clones_share_one_limit() {
        let policy = OwnerPolicy::new(1).unwrap();
        let clone = policy.clone();
        let _held = policy.admit(PrivacyClass::P0).unwrap();
        assert_eq!(
            clone.admit(PrivacyClass::P0).unwrap_err(),
            JobFailedReason::AtCapacity
        );
        assert_eq!(clone.inflight(), 1);
    }

    #[test]
    fn a_day_window_is_open_from_its_start_hour_to_its_end_hour() {
        let window = ScheduleWindow::new(9, 17).unwrap();
        let policy = OwnerPolicy::new(1).unwrap().with_window(window);
        let at = |hour: u64, secs: u64| 5 * DAY + hour * HOUR + secs;
        for (time, open) in [
            (at(8, 3599), false),
            (at(9, 0), true),
            (at(12, 30), true),
            (at(16, 3599), true),
            (at(17, 0), false),
            (at(0, 0), false),
            (at(23, 0), false),
        ] {
            assert_eq!(window.is_open_at(time), open, "time {time}");
            let result = policy.admit_at(PrivacyClass::P0, time);
            match result {
                Ok(_) => assert!(open),
                Err(reason) => {
                    assert!(!open);
                    assert_eq!(reason, JobFailedReason::BudgetWindowClosed);
                }
            }
        }
    }

    #[test]
    fn a_window_through_midnight_wraps() {
        let window = ScheduleWindow::new(22, 6).unwrap();
        for (hour, open) in [
            (21, false),
            (22, true),
            (23, true),
            (0, true),
            (5, true),
            (6, false),
            (12, false),
        ] {
            assert_eq!(
                window.is_open_at(3 * DAY + hour * HOUR),
                open,
                "hour {hour}"
            );
        }
        let all_day = ScheduleWindow::new(0, 24).unwrap();
        assert!((0..24).all(|h| all_day.is_open_at(h * HOUR)));
        let to_midnight = ScheduleWindow::new(20, 24).unwrap();
        assert!(to_midnight.is_open_at(23 * HOUR + 3599));
        assert!(!to_midnight.is_open_at(DAY));
        let late = ScheduleWindow::new(22, 0).unwrap();
        assert!(late.is_open_at(23 * HOUR));
        assert!(!late.is_open_at(0));
    }

    #[test]
    fn window_values_are_checked() {
        assert!(ScheduleWindow::new(24, 6).is_err());
        assert!(ScheduleWindow::new(3, 25).is_err());
        assert!(ScheduleWindow::new(7, 7).is_err());
        assert_eq!(
            ScheduleWindow::parse("9-17").unwrap(),
            ScheduleWindow::new(9, 17).unwrap()
        );
        assert_eq!(
            ScheduleWindow::parse(" 22 - 6 ").unwrap(),
            ScheduleWindow::new(22, 6).unwrap()
        );
        for bad in [
            "", "9", "9-", "-17", "a-b", "9-17-3", "9:17", "+9-17", "009-17",
        ] {
            assert!(ScheduleWindow::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_closed_window_takes_no_slot_and_the_class_is_checked_first() {
        let policy = OwnerPolicy::new(1)
            .unwrap()
            .with_window(ScheduleWindow::new(9, 17).unwrap());
        assert_eq!(
            policy.admit_at(PrivacyClass::P0, 3 * HOUR).unwrap_err(),
            JobFailedReason::BudgetWindowClosed
        );
        assert_eq!(policy.inflight(), 0);
        assert_eq!(
            policy.admit_at(PrivacyClass::P1, 3 * HOUR).unwrap_err(),
            JobFailedReason::CouldNotOpen
        );
        assert_eq!(
            policy.admit_at(PrivacyClass::P1, 10 * HOUR).unwrap_err(),
            JobFailedReason::CouldNotOpen
        );
        let _held = policy.admit_at(PrivacyClass::P0, 10 * HOUR).unwrap();
        assert_eq!(
            policy.admit_at(PrivacyClass::P0, 3 * HOUR).unwrap_err(),
            JobFailedReason::BudgetWindowClosed
        );
    }

    #[test]
    fn a_p0_policy_refuses_a_p1_job_and_a_p1_policy_admits_both() {
        assert_eq!(MAX_PLAINTEXT_CLASS, PrivacyClass::P0);
        assert_eq!(MAX_SUPPORTED_CLASS, PrivacyClass::P1);
        let p1 = OwnerPolicy::new(1)
            .unwrap()
            .with_allowed_class(PrivacyClass::P1)
            .unwrap();
        assert_eq!(p1.allowed_class(), PrivacyClass::P1);
        let held = p1.admit(PrivacyClass::P1).unwrap();
        assert_eq!(
            p1.admit(PrivacyClass::P0).unwrap_err(),
            JobFailedReason::AtCapacity
        );
        drop(held);
        assert!(p1.admit(PrivacyClass::P0).is_ok());

        let policy = OwnerPolicy::new(2)
            .unwrap()
            .with_allowed_class(PrivacyClass::P0)
            .unwrap();
        assert_eq!(policy.allowed_class(), PrivacyClass::P0);
        assert!(policy.admit(PrivacyClass::P0).is_ok());
        for class in PrivacyClass::ALL {
            if class > PrivacyClass::P0 {
                assert_eq!(
                    policy.admit(class).unwrap_err(),
                    JobFailedReason::CouldNotOpen,
                    "{class}"
                );
            }
        }
        assert_eq!(policy.inflight(), 0, "a refused job takes no slot");
    }

    #[test]
    fn a_sealed_request_must_not_name_a_model_anywhere() {
        let parse = |value: serde_json::Value| {
            parse_sealed_job_request(&model(), value.to_string().as_bytes(), Some(32))
        };
        let request = parse(json!({
            "messages": [{"role": "user", "content": "hi"}],
            "temperature": 0.5,
            "seed": 9
        }))
        .unwrap();
        assert_eq!(request.model, model());
        assert_eq!(request.messages[0].content, "hi");
        assert_eq!(request.max_tokens, Some(32));
        assert_eq!(request.seed, Some(9));

        for carries_model in [
            json!({"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}),
            json!({"model": null, "messages": [{"role": "user", "content": "hi"}]}),
            json!({"model": "", "messages": [{"role": "user", "content": "hi"}]}),
            json!({"messages": [{"role": "user", "content": "hi", "model": "x"}]}),
            json!({"messages": [{"role": "user", "content": [
                {"type": "text", "text": "hi", "model": "x"}
            ]}]}),
            json!({"messages": [{"role": "user", "content": "hi"}], "extra": [{"model": 1}]}),
        ] {
            assert_eq!(
                parse(carries_model.clone()).unwrap_err(),
                JobFailedReason::PlaintextCarriesModel,
                "{carries_model}"
            );
        }
        // The word in text is not a key.
        assert!(parse(json!({"messages": [{"role": "user", "content": "\"model\": x"}]})).is_ok());

        // A key that is in an object twice is refused at every depth, so a second key cannot
        // hide the first one from a check.
        for duplicate in [
            r#"{"messages":[],"model":"evil","model":null}"#,
            r#"{"messages":[{"role":"user","content":"hi"}],"seed":1,"seed":2}"#,
            r#"{"messages":[{"role":"user","content":"hi"}],"messages":[{"role":"user","content":"other"}]}"#,
            r#"{"messages":[{"role":"user","content":"hi","content":"other"}]}"#,
            r#"{"messages":[{"role":"user","content":[{"type":"text","text":"a","text":"b"}]}]}"#,
            r#"{"messages":[{"role":"user","content":"hi"}],"extra":{"a":{"b":1,"b":2}}}"#,
        ] {
            assert_eq!(
                parse_sealed_job_request(&model(), duplicate.as_bytes(), None).unwrap_err(),
                JobFailedReason::Malformed,
                "{duplicate}"
            );
        }
        // Keys that differ only in escapes are one key.
        assert_eq!(
            parse_sealed_job_request(
                &model(),
                br#"{"messages":[{"role":"user","content":"hi"}],"seed":1,"se\u0065d":2}"#,
                None
            )
            .unwrap_err(),
            JobFailedReason::Malformed
        );
        // The same key in two objects is not a duplicate, and numbers keep their type.
        let request = parse_sealed_job_request(
            &model(),
            br#"{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}],"temperature":0.5,"seed":18446744073709551615}"#,
            None,
        )
        .unwrap();
        assert_eq!(request.messages.len(), 2);
        assert_eq!(request.temperature, Some(0.5));
        assert_eq!(request.seed, Some(u64::MAX));

        // Text that is not UTF-8 JSON is malformed, and the plaintext rules still apply.
        for bad in [&b"\xff\xfe"[..], b"not json", b"[]", b""] {
            assert_eq!(
                parse_sealed_job_request(&model(), bad, None).unwrap_err(),
                JobFailedReason::Malformed
            );
        }
        assert_eq!(
            parse(json!({"messages": [{"role": "user", "content": "hi"}], "temperature": 9}))
                .unwrap_err(),
            JobFailedReason::ParametersUnsupported
        );
    }

    #[test]
    fn only_allowed_fields_reach_the_engine_request() {
        let prompt = json!({
            "model": "another-model",
            "messages": [
                {"role": "system", "content": "Be brief.", "name": "sys"},
                {"role": "user", "content": [
                    {"type": "text", "text": "Hello, "},
                    {"type": "text", "text": "world."}
                ], "tool_calls": [{"id": "x"}]}
            ],
            "temperature": 0.5,
            "top_p": 0.9,
            "max_tokens": 200,
            "stream": false,
            "stop": ["\n\n", "END"],
            "seed": 7,
            "logprobs": true,
            "top_logprobs": 5,
            "tools": [{"type": "function", "function": {"name": "run_shell"}}],
            "tool_choice": "auto",
            "functions": [{"name": "exec"}],
            "response_format": {"type": "json_object"},
            "logit_bias": {"1": 100},
            "n": 4,
            "user": "someone",
            "grammar": "root ::= x"
        })
        .to_string();

        let request = parse_job_request(&model(), &prompt, Some(64)).unwrap();
        assert_eq!(request.model, model());
        assert_eq!(
            request.messages,
            vec![
                ChatMessage {
                    role: "system".into(),
                    content: "Be brief.".into()
                },
                ChatMessage {
                    role: "user".into(),
                    content: "Hello, world.".into()
                },
            ]
        );
        assert_eq!(request.temperature, Some(0.5));
        assert_eq!(request.top_p, Some(0.9));
        assert_eq!(request.max_tokens, Some(64));
        assert_eq!(request.stop, vec!["\n\n".to_string(), "END".to_string()]);

        let body = request.to_engine_body(false);
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut allowed = ALLOWED_REQUEST_FIELDS.to_vec();
        allowed.sort_unstable();
        assert_eq!(keys, allowed);
        assert_eq!(body["model"], "test-model");
        assert_eq!(body["stream"], true);
        for message in body["messages"].as_array().unwrap() {
            let mut fields: Vec<&str> = message
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            fields.sort_unstable();
            assert_eq!(fields, ["content", "role"]);
        }
    }

    #[test]
    fn the_seed_and_the_logprob_fields_are_checked_and_passed_on() {
        let parse = |extra: Value| {
            let mut prompt = json!({"messages": [{"role": "user", "content": "hi"}]});
            for (key, value) in extra.as_object().unwrap() {
                prompt[key] = value.clone();
            }
            parse_job_request(&model(), &prompt.to_string(), None)
        };

        let request = parse(json!({"seed": 42, "logprobs": true, "top_logprobs": 20})).unwrap();
        assert_eq!(request.seed, Some(42));
        assert!(request.logprobs);
        assert_eq!(request.top_logprobs, Some(20));
        let body = request.to_engine_body(false);
        assert_eq!(body["seed"], 42);
        assert_eq!(body["logprobs"], true);
        assert_eq!(body["top_logprobs"], 20);

        let request = parse(json!({"seed": u64::MAX, "logprobs": true})).unwrap();
        assert_eq!(request.seed, Some(u64::MAX));
        assert_eq!(request.top_logprobs, None);
        assert!(request.to_engine_body(false).get("top_logprobs").is_none());

        // `logprobs: false` and `null` send no field.
        for extra in [
            json!({"logprobs": false}),
            json!({"logprobs": null, "seed": null, "top_logprobs": null}),
            json!({"logprobs": true, "top_logprobs": 0}),
        ] {
            let request = parse(extra.clone()).unwrap();
            let body = request.to_engine_body(false);
            assert_eq!(body.get("logprobs").is_some(), request.logprobs, "{extra}");
            assert!(body.get("seed").is_none());
        }

        for refused in [
            json!({"logprobs": true, "top_logprobs": 21}),
            json!({"logprobs": true, "top_logprobs": -1}),
            json!({"logprobs": true, "top_logprobs": 2.5}),
            json!({"logprobs": true, "top_logprobs": "5"}),
            json!({"top_logprobs": 5}),
            json!({"logprobs": false, "top_logprobs": 5}),
            json!({"logprobs": 5}),
            json!({"logprobs": "true"}),
            json!({"seed": -1}),
            json!({"seed": 1.5}),
            json!({"seed": "7"}),
        ] {
            assert_eq!(
                parse(refused.clone()).unwrap_err(),
                JobFailedReason::ParametersUnsupported,
                "{refused}"
            );
        }
    }

    #[test]
    fn absent_parameters_stay_absent() {
        let prompt = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
        let request = parse_job_request(&model(), prompt, None).unwrap();
        assert_eq!(request.temperature, None);
        assert_eq!(request.top_p, None);
        assert_eq!(request.max_tokens, None);
        assert!(request.stop.is_empty());
        let body = request.to_engine_body(false);
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["messages", "model", "stream"]);

        let nulls = r#"{"messages":[{"role":"user","content":"hi"}],"temperature":null,"top_p":null,"max_tokens":null,"stop":null,"stream":null,"model":null}"#;
        assert_eq!(parse_job_request(&model(), nulls, None).unwrap(), request);
    }

    #[test]
    fn the_lower_token_limit_wins() {
        let prompt = r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":50}"#;
        let limit = |dispatch| {
            parse_job_request(&model(), prompt, dispatch)
                .unwrap()
                .max_tokens
        };
        assert_eq!(limit(None), Some(50));
        assert_eq!(limit(Some(20)), Some(20));
        assert_eq!(limit(Some(80)), Some(50));
        assert_eq!(
            parse_job_request(&model(), prompt, Some(0)).unwrap_err(),
            JobFailedReason::ParametersUnsupported
        );
    }

    #[test]
    fn a_request_that_is_not_a_chat_request_is_malformed() {
        for prompt in [
            "",
            "not json",
            "[]",
            "\"text\"",
            "{}",
            r#"{"messages":"hi"}"#,
            r#"{"messages":[]}"#,
            r#"{"messages":["hi"]}"#,
            r#"{"messages":[{"content":"hi"}]}"#,
            r#"{"messages":[{"role":7,"content":"hi"}]}"#,
            r#"{"messages":[{"role":"user"}]}"#,
            r#"{"messages":[{"role":"user","content":null}]}"#,
            r#"{"messages":[{"role":"user","content":7}]}"#,
            r#"{"messages":[{"role":"user","content":["hi"]}]}"#,
            r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#,
            r#"{"messages":[{"role":"user","content":[{"type":"text"}]}]}"#,
            r#"{"messages":[{"role":"user","content":"hi"}],"model":7}"#,
            r#"{"messages":[{"role":"user","content":"hi"}],"stream":"yes"}"#,
        ] {
            assert_eq!(
                parse_job_request(&model(), prompt, None).unwrap_err(),
                JobFailedReason::Malformed,
                "{prompt}"
            );
        }
    }

    #[test]
    fn a_value_the_agent_does_not_pass_on_is_unsupported() {
        let with = |extra: Value| {
            let mut body = json!({"messages": [{"role": "user", "content": "hi"}]});
            for (key, value) in extra.as_object().unwrap() {
                body[key] = value.clone();
            }
            parse_job_request(&model(), &body.to_string(), None)
        };
        for extra in [
            json!({"temperature": -0.1}),
            json!({"temperature": 2.5}),
            json!({"temperature": "hot"}),
            json!({"top_p": 1.5}),
            json!({"top_p": -1}),
            json!({"top_p": [0.5]}),
            json!({"max_tokens": 0}),
            json!({"max_tokens": -5}),
            json!({"max_tokens": 1.5}),
            json!({"max_tokens": 5_000_000_000u64}),
            json!({"max_tokens": "many"}),
            json!({"stop": 7}),
            json!({"stop": [7]}),
            json!({"stop": ""}),
            json!({"stop": ["x".repeat(MAX_STOP_SEQUENCE_BYTES + 1)]}),
            json!({"stop": vec!["s"; MAX_STOP_SEQUENCES + 1]}),
        ] {
            assert_eq!(
                with(extra.clone()).unwrap_err(),
                JobFailedReason::ParametersUnsupported,
                "{extra}"
            );
        }
        assert!(with(json!({"temperature": 0})).is_ok());
        assert!(with(json!({"temperature": 2})).is_ok());
        assert!(with(json!({"top_p": 1})).is_ok());
        assert!(with(json!({"stop": "END"})).is_ok());
        assert!(with(json!({"stop": vec!["s"; MAX_STOP_SEQUENCES]})).is_ok());
    }

    #[test]
    fn a_role_or_content_part_outside_plain_chat_is_unsupported() {
        for message in [
            json!({"role": "tool", "content": "result"}),
            json!({"role": "function", "content": "result"}),
            json!({"role": "developer", "content": "x"}),
            json!({"role": "user", "content": [{"type": "image_url", "image_url": {"url": "file:///etc/passwd"}}]}),
            json!({"role": "user", "content": [{"type": "input_audio", "input_audio": {}}]}),
        ] {
            let prompt = json!({"messages": [message]}).to_string();
            assert_eq!(
                parse_job_request(&model(), &prompt, None).unwrap_err(),
                JobFailedReason::ParametersUnsupported,
                "{prompt}"
            );
        }
    }
}
