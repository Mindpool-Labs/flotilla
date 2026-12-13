//! The inference engine behind the agent.
//!
//! [`InferenceBackend`] is the contract between the agent and an engine. [`OpenAiHttpBackend`]
//! implements it for any local server with an OpenAI-compatible HTTP API, such as
//! `llama-server`, vLLM or an MLX server. It sends one chat completion request, reads the
//! server-sent event stream (`data: {...}` events, then `data: [DONE]`), and passes each piece
//! of generated text on as it arrives.
//!
//! A stream is complete only when the engine says so: it sends `data: [DONE]`, or a chunk with
//! a `finish_reason`. A stream that ends with neither is a failure, also when the HTTP status
//! was 200.
//!
//! The request body holds only the fields of a [`BackendRequest`]. A failure is reported with
//! the [`JobFailedReason`] the coordinator needs to decide whether another provider may run
//! the job.
//!
//! [`EngineKind`] names the server behind the URL. The kind selects where the driver reads the
//! context window of a model, and which endpoint it asks for readiness:
//!
//! | kind | context window | readiness |
//! |---|---|---|
//! | `llama-server` | `default_generation_settings.n_ctx` of `/props`, then `meta.n_ctx_train` of the model entry | `/health` |
//! | `vllm` | `max_model_len` of the model entry | `/health` |
//! | `mlx` | `context_length`, `max_context_length` or `context_window` of the model entry, when present | `/health`, then `/v1/models` |
//! | `auto` | the kind is read from the model list; an unknown server gets every field above | `/v1/models` |
//!
//! When a job asks for token log-probabilities, the driver reads
//! `choices[0].logprobs.content` of each chunk and passes the entries on with the text. A job
//! that does not ask gets none, and a job gets at most the alternative tokens it asked for.
//! When a chunk has text and no usable entries, no more entries are sent for that job, so an
//! entry never goes out at the wrong token position.

use std::time::Duration;

use async_trait::async_trait;
use flotilla_protocol::{
    JobFailedReason, ModelId, ModelSpec, TokenLogprob, TopLogprob, MAX_CHUNK_LOGPROBS,
    MAX_TOP_LOGPROBS,
};
use futures_util::{Stream, StreamExt as _};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// The context window reported for a model when the engine does not state one, in tokens.
pub const DEFAULT_CONTEXT_WINDOW: u32 = 4096;

/// The longest server-sent event line the driver accepts, in bytes. The joined `data` lines of
/// one event have the same limit.
pub const MAX_EVENT_LINE_BYTES: usize = 1024 * 1024;

/// The longest error body the driver reads from the engine, in bytes.
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// How long the driver waits for a connection to the engine.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the driver waits for the model list.
const LIST_MODELS_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the driver waits for a readiness answer, and for the engine properties.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest JSON answer the driver reads from a listing or a properties endpoint, in bytes.
const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;

/// The server behind the engine URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EngineKind {
    /// The driver reads the kind from the model list.
    #[default]
    Auto,
    /// `llama-server` from llama.cpp.
    LlamaServer,
    /// The vLLM OpenAI-compatible server.
    Vllm,
    /// An MLX server on Apple silicon.
    Mlx,
}

impl EngineKind {
    /// Every kind, in the order the command line lists them.
    pub const ALL: [EngineKind; 4] = [
        EngineKind::Auto,
        EngineKind::LlamaServer,
        EngineKind::Vllm,
        EngineKind::Mlx,
    ];

    /// The name of the kind on the command line: `auto`, `llama-server`, `vllm` or `mlx`.
    pub fn as_str(self) -> &'static str {
        match self {
            EngineKind::Auto => "auto",
            EngineKind::LlamaServer => "llama-server",
            EngineKind::Vllm => "vllm",
            EngineKind::Mlx => "mlx",
        }
    }

    /// The kind a model list shows, or [`EngineKind::Auto`] when the list does not show one.
    ///
    /// | sign in the list | kind |
    /// |---|---|
    /// | an entry with `owned_by` `vllm`, or with `max_model_len` | `vllm` |
    /// | an entry with `owned_by` `llamacpp`, or with a `meta` object | `llama-server` |
    /// | every model name starts with `mlx-community/` | `mlx` |
    ///
    /// The rows are read in order, and the first row that matches gives the kind. A `meta`
    /// object is a weak sign, so the vLLM signs come first.
    pub fn detect(listing: &Value) -> EngineKind {
        let Some(entries) = listing.get("data").and_then(Value::as_array) else {
            return EngineKind::Auto;
        };
        let owned_by = |entry: &Value, owner: &str| {
            entry
                .get("owned_by")
                .and_then(Value::as_str)
                .is_some_and(|o| o.eq_ignore_ascii_case(owner))
        };
        if entries
            .iter()
            .any(|e| owned_by(e, "vllm") || e.get("max_model_len").is_some())
        {
            return EngineKind::Vllm;
        }
        if entries
            .iter()
            .any(|e| owned_by(e, "llamacpp") || e.get("meta").is_some_and(Value::is_object))
        {
            return EngineKind::LlamaServer;
        }
        let mut ids = entries
            .iter()
            .filter_map(|e| e.get("id").and_then(Value::as_str))
            .peekable();
        if ids.peek().is_some() && ids.all(|id| id.starts_with("mlx-community/")) {
            return EngineKind::Mlx;
        }
        EngineKind::Auto
    }

    /// The fields of a model entry that state its context window, most specific first.
    fn context_window_fields(self) -> &'static [&'static str] {
        match self {
            // The window the engine runs with (`n_ctx`) comes before the window the model was
            // trained with (`n_ctx_train`), because a job cannot use more than the first.
            EngineKind::LlamaServer => &["/meta/n_ctx", "/meta/n_ctx_train"],
            EngineKind::Vllm => &["/max_model_len"],
            EngineKind::Mlx => &["/context_length", "/max_context_length", "/context_window"],
            EngineKind::Auto => &[
                "/meta/n_ctx",
                "/meta/n_ctx_train",
                "/max_model_len",
                "/context_window",
                "/context_length",
                "/max_context_length",
            ],
        }
    }
}

impl std::fmt::Display for EngineKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An engine kind name that is not `auto`, `llama-server`, `vllm` or `mlx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the engine kind must be auto, llama-server, vllm or mlx")]
pub struct EngineKindError;

impl std::str::FromStr for EngineKind {
    type Err = EngineKindError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name = text.trim().to_ascii_lowercase().replace('_', "-");
        match name.as_str() {
            "auto" => Ok(EngineKind::Auto),
            "llama-server" | "llama.cpp" | "llamacpp" | "llama-cpp" => Ok(EngineKind::LlamaServer),
            "vllm" => Ok(EngineKind::Vllm),
            "mlx" | "mlx-lm" => Ok(EngineKind::Mlx),
            _ => Err(EngineKindError),
        }
    }
}

/// One chat message: a role and plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    /// The role: `system`, `user` or `assistant`.
    pub role: String,
    /// The message text.
    pub content: String,
}

/// One chat completion request for the engine. It holds data only: messages and sampling
/// parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct BackendRequest {
    /// The model to run.
    pub model: ModelId,
    /// The chat messages, oldest first.
    pub messages: Vec<ChatMessage>,
    /// The sampling temperature.
    pub temperature: Option<f64>,
    /// The nucleus sampling threshold.
    pub top_p: Option<f64>,
    /// The most tokens to generate.
    pub max_tokens: Option<u32>,
    /// Text at which generation stops.
    pub stop: Vec<String>,
    /// The sampling seed. With the same seed, prompt and parameters, an engine that supports
    /// seeds gives the same output.
    pub seed: Option<u64>,
    /// Whether the engine reports the log-probability of each generated token.
    pub logprobs: bool,
    /// How many of the most likely tokens the engine reports at each position, at most
    /// [`MAX_TOP_LOGPROBS`]. It is sent only with `logprobs`.
    pub top_logprobs: Option<u8>,
}

impl BackendRequest {
    /// The JSON body sent to an OpenAI-compatible engine. `stream` is always `true`.
    ///
    /// With `request_usage`, the body also asks the engine to report token counts on the
    /// stream (`stream_options.include_usage`). That field is set by the agent and never
    /// copied from a job.
    pub fn to_engine_body(&self, request_usage: bool) -> Value {
        let mut body = Map::new();
        body.insert("model".into(), json!(self.model.as_str()));
        body.insert(
            "messages".into(),
            Value::Array(
                self.messages
                    .iter()
                    .map(|m| json!({"role": m.role, "content": m.content}))
                    .collect(),
            ),
        );
        if let Some(temperature) = self.temperature {
            body.insert("temperature".into(), json!(temperature));
        }
        if let Some(top_p) = self.top_p {
            body.insert("top_p".into(), json!(top_p));
        }
        if let Some(max_tokens) = self.max_tokens {
            body.insert("max_tokens".into(), json!(max_tokens));
        }
        if !self.stop.is_empty() {
            body.insert("stop".into(), json!(self.stop));
        }
        if let Some(seed) = self.seed {
            body.insert("seed".into(), json!(seed));
        }
        if self.logprobs {
            body.insert("logprobs".into(), json!(true));
            if let Some(top) = self.top_logprobs {
                let top = usize::from(top).min(MAX_TOP_LOGPROBS);
                body.insert("top_logprobs".into(), json!(top));
            }
        }
        body.insert("stream".into(), json!(true));
        if request_usage {
            body.insert("stream_options".into(), json!({"include_usage": true}));
        }
        Value::Object(body)
    }

    /// How the driver reads token log-probabilities for this request.
    ///
    /// The result is `None` when the request does not ask for them: the driver then reads
    /// none, also when the engine sends them. Otherwise the result is the most alternative
    /// tokens kept at each position: `top_logprobs`, or zero when it is not set, and at most
    /// [`MAX_TOP_LOGPROBS`].
    pub fn logprob_limit(&self) -> Option<usize> {
        self.logprobs
            .then(|| usize::from(self.top_logprobs.unwrap_or(0)).min(MAX_TOP_LOGPROBS))
    }

    /// A rough count of the prompt tokens, for an engine that reports none: one token for
    /// each four bytes of message text, rounded up, plus four for each message.
    pub fn estimate_input_tokens(&self) -> u64 {
        self.messages
            .iter()
            .map(|m| estimate_tokens(m.content.len()) + 4)
            .sum()
    }
}

/// A rough token count for `text_bytes` bytes of text: one token for each four bytes, rounded
/// up.
pub fn estimate_tokens(text_bytes: usize) -> u64 {
    (text_bytes as u64).div_ceil(4)
}

/// One event from a running job.
#[derive(Debug, Clone, PartialEq)]
pub enum BackendEvent {
    /// A piece of generated text.
    Delta {
        /// The text.
        text: String,
        /// The log-probabilities of the tokens of this text, when the job asked for them and
        /// the engine reported them.
        logprobs: Option<Vec<TokenLogprob>>,
    },
    /// Why the engine stopped, for example `stop` or `length`.
    Finish(String),
}

impl BackendEvent {
    /// A piece of generated text with no log-probabilities.
    pub fn delta(text: impl Into<String>) -> Self {
        BackendEvent::Delta {
            text: text.into(),
            logprobs: None,
        }
    }
}

/// The token counts of one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackendUsage {
    /// The number of prompt tokens.
    pub input_tokens: u64,
    /// The number of generated tokens.
    pub output_tokens: u64,
}

/// An engine failure, with the reason the agent reports for it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}: {detail}", .reason.as_str())]
pub struct BackendError {
    /// The reason reported to the coordinator.
    pub reason: JobFailedReason,
    /// What happened, for the agent's log. It holds no prompt and no generated text.
    pub detail: String,
}

impl BackendError {
    /// Builds an error.
    pub fn new(reason: JobFailedReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

/// An inference engine the agent can run chat jobs on.
#[async_trait]
pub trait InferenceBackend: Send + Sync {
    /// Stable local endpoint for P1. In-process drivers can report a fixed local identity.
    fn private_endpoint(&self) -> Option<String> {
        None
    }

    /// The models the engine serves now.
    async fn list_models(&self) -> Result<Vec<ModelSpec>, BackendError>;

    /// Runs one chat job.
    ///
    /// The backend sends each piece of generated text on `tx` in order, and may send one
    /// [`BackendEvent::Finish`]. It returns the token counts when the engine completes.
    ///
    /// `Ok` means the engine reported that the job is complete, or that `cancel` fired. The
    /// agent signs a receipt for an `Ok` result, so an output that stops with no completion
    /// report from the engine must be an `Err`.
    ///
    /// When `cancel` fires, the backend stops the engine at once and returns `Ok` with the
    /// counts of what was generated up to then. It must not wait for the engine to complete,
    /// and it must not wait for room on `tx`.
    async fn run_chat(
        &self,
        req: BackendRequest,
        tx: mpsc::Sender<BackendEvent>,
        cancel: CancellationToken,
    ) -> Result<BackendUsage, BackendError>;
}

/// A backend URL the driver cannot use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineUrlError {
    /// The URL does not start with `http://` or `https://`.
    #[error("the engine URL must start with http:// or https://")]
    Scheme,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built: {0}")]
    Client(String),
}

/// A driver for a local OpenAI-compatible HTTP server.
#[derive(Debug, Clone)]
pub struct OpenAiHttpBackend {
    base_url: String,
    client: reqwest::Client,
    request_usage: bool,
    engine_kind: EngineKind,
}

impl OpenAiHttpBackend {
    /// A driver for the server at `engine_url`, for example `http://127.0.0.1:8080`. A URL
    /// that ends in `/v1` is accepted too.
    ///
    /// The driver connects directly and ignores any proxy setting, because the engine is a
    /// local server.
    pub fn new(engine_url: &str) -> Result<Self, EngineUrlError> {
        let trimmed = engine_url.trim().trim_end_matches('/');
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(EngineUrlError::Scheme);
        }
        let base_url = trimmed.strip_suffix("/v1").unwrap_or(trimmed).to_string();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve("localhost", std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| EngineUrlError::Client(e.to_string()))?;
        Ok(Self {
            base_url,
            client,
            request_usage: false,
            engine_kind: EngineKind::Auto,
        })
    }

    /// Sets the server kind. The default is [`EngineKind::Auto`]: the driver reads the kind
    /// from the model list.
    pub fn with_engine_kind(mut self, engine_kind: EngineKind) -> Self {
        self.engine_kind = engine_kind;
        self
    }

    /// The configured server kind.
    pub fn engine_kind(&self) -> EngineKind {
        self.engine_kind
    }

    /// The server kind in use: the configured kind, or the kind the model list shows when the
    /// configured kind is [`EngineKind::Auto`]. The result is `Auto` for a server the driver
    /// does not recognize.
    pub async fn resolved_engine_kind(&self) -> Result<EngineKind, BackendError> {
        if self.engine_kind != EngineKind::Auto {
            return Ok(self.engine_kind);
        }
        Ok(EngineKind::detect(&self.model_listing().await?))
    }

    /// Checks that the engine is ready to take a job.
    ///
    /// For a named kind, the driver asks `/health`. A server with no such endpoint is asked
    /// for its model list. For [`EngineKind::Auto`], the driver asks for the model list only.
    /// An engine that is still loading its model answers `engine_unavailable`.
    ///
    /// A model list counts only when it is a JSON object with a `data` array. Any other
    /// answer is `engine_unavailable`.
    pub async fn check_ready(&self) -> Result<(), BackendError> {
        if self.engine_kind != EngineKind::Auto {
            let url = format!("{}/health", self.base_url);
            let response = self
                .client
                .get(&url)
                .timeout(PROBE_TIMEOUT)
                .send()
                .await
                .map_err(|e| transport_error(&e))?;
            let status = response.status().as_u16();
            match status {
                200..=299 => return Ok(()),
                404 | 405 | 501 => {}
                _ => {
                    let body = read_error_body(response).await;
                    return Err(BackendError::new(
                        reason_for_status(status, &body),
                        format!("the engine answered the readiness check with HTTP {status}"),
                    ));
                }
            }
        }
        let listing = self.model_listing().await?;
        if !is_model_listing(&listing) {
            return Err(BackendError::new(
                JobFailedReason::EngineUnavailable,
                "the engine's model list has no `data` array",
            ));
        }
        Ok(())
    }

    /// Reads `/v1/models` as JSON.
    async fn model_listing(&self) -> Result<Value, BackendError> {
        let url = format!("{}/v1/models", self.base_url);
        let response = self
            .client
            .get(&url)
            .timeout(LIST_MODELS_TIMEOUT)
            .send()
            .await
            .map_err(|e| transport_error(&e))?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let body = read_error_body(response).await;
            return Err(BackendError::new(
                reason_for_status(status, &body),
                format!("the engine answered the model list with HTTP {status}"),
            ));
        }
        read_json(response).await.ok_or_else(|| {
            BackendError::new(
                JobFailedReason::EngineUnavailable,
                "the engine's model list is not JSON",
            )
        })
    }

    /// The context window of one `llama-server` slot, from `/props`. The result is `None` when
    /// the server does not state it.
    async fn llama_slot_window(&self) -> Option<u32> {
        let url = format!("{}/props", self.base_url);
        let response = self
            .client
            .get(&url)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        parse_llama_props_window(&read_json(response).await?)
    }

    /// Sets whether each request asks the engine to report token counts on the stream
    /// (`stream_options.include_usage`). Some engines report counts only when asked. It is off
    /// by default, so the request body holds only the job's allowed fields.
    pub fn with_usage_request(mut self, request_usage: bool) -> Self {
        self.request_usage = request_usage;
        self
    }

    /// The engine address, without a trailing `/v1`.
    ///
    /// The address is the one the operator gave, so it can hold a user name, a password or a
    /// query. Use [`OpenAiHttpBackend::redacted_url`] for text that is printed or logged.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The engine address for printed text: see [`redact_url`].
    pub fn redacted_url(&self) -> String {
        redact_url(&self.base_url)
    }
}

#[async_trait]
impl InferenceBackend for OpenAiHttpBackend {
    fn private_endpoint(&self) -> Option<String> {
        let url = reqwest::Url::parse(&self.base_url).ok()?;
        let host = url.host_str()?;
        (host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
        .then(|| url.to_string())
    }
    async fn list_models(&self) -> Result<Vec<ModelSpec>, BackendError> {
        let listing = self.model_listing().await?;
        let kind = match self.engine_kind {
            EngineKind::Auto => EngineKind::detect(&listing),
            kind => kind,
        };
        let mut models = parse_model_list(kind, &listing);
        // `/props` describes the one model a `llama-server` has loaded, so it is applied only
        // to a list of one model.
        if kind == EngineKind::LlamaServer && models.len() == 1 {
            if let Some(window) = self.llama_slot_window().await {
                models[0].context_window = window;
            }
        }
        Ok(models)
    }

    async fn run_chat(
        &self,
        req: BackendRequest,
        tx: mpsc::Sender<BackendEvent>,
        cancel: CancellationToken,
    ) -> Result<BackendUsage, BackendError> {
        let input_estimate = req.estimate_input_tokens();
        let no_output = BackendUsage {
            input_tokens: input_estimate,
            output_tokens: 0,
        };

        let url = format!("{}/v1/chat/completions", self.base_url);
        let send = self
            .client
            .post(&url)
            .json(&req.to_engine_body(self.request_usage))
            .send();
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(no_output),
            response = send => response.map_err(|e| transport_error(&e))?,
        };

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let body = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(no_output),
                body = read_error_body(response) => body,
            };
            return Err(BackendError::new(
                reason_for_status(status, &body),
                format!("the engine answered HTTP {status}"),
            ));
        }

        // Dropping the body stream closes the connection, and the engine stops generating.
        let stream = response
            .bytes_stream()
            .map(|item| item.map_err(|e| describe(&e)));
        relay_sse(stream, input_estimate, req.logprob_limit(), &tx, &cancel).await
    }
}

/// Reads a server-sent event stream to its end, sends each piece of text on `tx`, and returns
/// the token counts.
///
/// The stream is complete when the engine sends `data: [DONE]`, or when it ends after a chunk
/// with a `finish_reason`. A stream that ends with neither is an error, also when it is empty.
/// A chunk with the `finish_reason` `error` is an error too.
///
/// `logprob_limit` is [`BackendRequest::logprob_limit`] of the job. With `None`, no token
/// log-probability is read or sent.
///
/// The engine's own counts are used when it reports them, also for a cancelled job. The
/// estimate (`input_estimate` and one token for each four bytes of output) is only for an
/// engine that reports none, and for a job that is cancelled before the engine reports.
async fn relay_sse<S, B>(
    mut stream: S,
    input_estimate: u64,
    logprob_limit: Option<usize>,
    tx: &mpsc::Sender<BackendEvent>,
    cancel: &CancellationToken,
) -> Result<BackendUsage, BackendError>
where
    S: Stream<Item = Result<B, &'static str>> + Unpin,
    B: AsRef<[u8]>,
{
    let mut events = SseEvents {
        logprob_limit,
        ..SseEvents::default()
    };
    let mut relay = Relay {
        input_estimate,
        tx,
        cancel,
        output_bytes: 0,
        reported: None,
        finished: false,
        pending_logprobs: Vec::new(),
        logprobs_enabled: logprob_limit.is_some(),
    };

    loop {
        let item = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(relay.usage()),
            item = stream.next() => item,
        };
        let ended = match item {
            Some(Ok(bytes)) => {
                events.push(bytes.as_ref())?;
                false
            }
            Some(Err(cause)) => {
                return Err(BackendError::new(
                    JobFailedReason::RunFailed,
                    format!("the engine stream broke: {cause}"),
                ))
            }
            None => {
                events.end();
                true
            }
        };
        while let Some(event) = events.next_event()? {
            match relay.deliver(event).await {
                Step::Next => {}
                Step::Done | Step::Stopped => return Ok(relay.usage()),
            }
            if !relay.logprobs_enabled {
                // The entries of the later chunks are not read at all.
                events.logprob_limit = None;
            }
        }
        if ended {
            break;
        }
    }

    if !relay.finished {
        return Err(BackendError::new(
            JobFailedReason::RunFailed,
            "the engine stream ended with no completion marker",
        ));
    }
    Ok(relay.usage())
}

/// What the relay does after one event.
enum Step {
    /// Read the next event.
    Next,
    /// The engine sent `data: [DONE]`.
    Done,
    /// The job was cancelled or abandoned.
    Stopped,
}

/// The state of one relayed stream.
struct Relay<'a> {
    input_estimate: u64,
    tx: &'a mpsc::Sender<BackendEvent>,
    cancel: &'a CancellationToken,
    output_bytes: usize,
    reported: Option<BackendUsage>,
    /// Whether a chunk carried a `finish_reason`.
    finished: bool,
    /// Log-probabilities that arrived with no text yet. They go out with the next text.
    pending_logprobs: Vec<TokenLogprob>,
    /// Whether log-probabilities are passed on for this job. It starts as `true` only for a
    /// job that asked for them, and it never goes back to `true`.
    logprobs_enabled: bool,
}

impl Relay<'_> {
    /// The engine's counts when it reported them, or the estimate.
    fn usage(&self) -> BackendUsage {
        self.reported.unwrap_or(BackendUsage {
            input_tokens: self.input_estimate,
            output_tokens: estimate_tokens(self.output_bytes),
        })
    }

    /// Sends one event to the job, unless the job is cancelled or abandoned first. A cancel
    /// never waits for room in the channel.
    async fn send(&self, event: BackendEvent) -> bool {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => false,
            // The receiver is gone only when the job is abandoned.
            sent = self.tx.send(event) => sent.is_ok(),
        }
    }

    /// Keeps the log-probabilities of one chunk for the next text.
    ///
    /// The entries of a job are passed on in order and with no gap, so a reader can compare
    /// them by position. No more entries are sent for the rest of the job when:
    ///
    /// - an entry cannot be passed on;
    /// - more entries wait than one chunk may carry;
    /// - a chunk has text (`has_text`) and no entries of its own.
    ///
    /// Entries that arrive after such a chunk would be at the wrong position, so they are
    /// never sent. The text is not affected.
    fn keep_logprobs(&mut self, logprobs: ChunkLogprobs, has_text: bool) {
        if !self.logprobs_enabled {
            return;
        }
        match logprobs {
            ChunkLogprobs::Absent if !has_text => {}
            ChunkLogprobs::Entries(entries)
                if self.pending_logprobs.len() + entries.len() <= MAX_CHUNK_LOGPROBS =>
            {
                self.pending_logprobs.extend(entries);
            }
            ChunkLogprobs::Absent | ChunkLogprobs::Entries(_) | ChunkLogprobs::Unusable => {
                tracing::warn!(
                    "the engine sent text with no usable token log-probabilities; no more are sent for this job"
                );
                self.pending_logprobs.clear();
                self.logprobs_enabled = false;
            }
        }
    }

    async fn deliver(&mut self, event: SseEvent) -> Step {
        let (content, finish_reason, usage, logprobs) = match event {
            SseEvent::Skip => return Step::Next,
            SseEvent::Done => return Step::Done,
            SseEvent::Chunk {
                content,
                finish_reason,
                usage,
                logprobs,
            } => (content, finish_reason, usage, logprobs),
        };
        if let Some(usage) = usage {
            self.reported = Some(usage);
        }
        let content = content.filter(|c| !c.is_empty());
        self.keep_logprobs(logprobs, content.is_some());
        if let Some(text) = content {
            let length = text.len();
            let logprobs = (!self.pending_logprobs.is_empty())
                .then(|| std::mem::take(&mut self.pending_logprobs));
            if !self.send(BackendEvent::Delta { text, logprobs }).await {
                return Step::Stopped;
            }
            self.output_bytes += length;
        }
        if let Some(reason) = finish_reason {
            self.finished = true;
            if !self.send(BackendEvent::Finish(reason)).await {
                return Step::Stopped;
            }
        }
        Step::Next
    }
}

fn describe(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "could not connect"
    } else if error.is_body() || error.is_decode() {
        "the body could not be read"
    } else {
        "request failed"
    }
}

fn transport_error(error: &reqwest::Error) -> BackendError {
    BackendError::new(
        JobFailedReason::EngineUnavailable,
        format!("the engine is not reachable: {}", describe(error)),
    )
}

async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Reads a JSON answer of at most [`MAX_LISTING_BYTES`]. The result is `None` for a longer
/// answer, a broken body, or text that is not JSON.
async fn read_json(mut response: reqwest::Response) -> Option<Value> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_LISTING_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

/// Whether `listing` has the shape of an OpenAI-compatible model list: a JSON object with a
/// `data` array.
fn is_model_listing(listing: &Value) -> bool {
    listing.get("data").is_some_and(Value::is_array)
}

/// An engine address that is safe to print: the scheme, the host, the port and the path.
///
/// The user name, the password, the query and the fragment are removed, because each can
/// hold a secret. An address that cannot be read as a URL gives a fixed text, so none of it
/// is printed.
pub fn redact_url(url: &str) -> String {
    const UNREADABLE: &str = "<unreadable engine URL>";
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return UNREADABLE.to_string();
    };
    let Some(host) = parsed.host_str() else {
        return UNREADABLE.to_string();
    };
    let mut out = format!("{}://{host}", parsed.scheme());
    if let Some(port) = parsed.port() {
        out.push_str(&format!(":{port}"));
    }
    out.push_str(parsed.path().trim_end_matches('/'));
    out
}

/// The context window of one slot in the `/props` answer of a `llama-server`.
fn parse_llama_props_window(props: &Value) -> Option<u32> {
    props
        .pointer("/default_generation_settings/n_ctx")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
}

/// Whether an engine error text reports that memory ran out.
fn mentions_out_of_memory(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "out of memory",
        "out-of-memory",
        "outofmemory",
        "insufficient memory",
        "not enough memory",
        "failed to allocate",
        "unable to allocate",
        "cuda oom",
        // Metal reports an allocation above its buffer limit with this text.
        "greater than the maximum allowed buffer size",
        "bad_alloc",
        "oom",
    ]
    .iter()
    .any(|needle| match *needle {
        // The bare word must stand alone, so `room` or `zoom` do not match.
        "oom" => lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "oom"),
        needle => lower.contains(needle),
    })
}

/// Whether an engine error text reports that the engine has no room for one more request.
fn mentions_full_queue(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "queue is full",
        "queue full",
        "queue_full",
        "too many requests",
        "too many concurrent",
        "too many pending",
        "server is busy",
        "server busy",
        "no slot available",
        "no available slot",
        "no free slot",
        "all slots are busy",
        "at capacity",
        "overloaded",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// The reason the agent reports for an HTTP error from the engine.
///
/// The rows are read in order, and the first row that matches gives the reason.
///
/// | engine answer | reason |
/// |---|---|
/// | any error whose body reports that memory ran out, or 507 | `out_of_memory` |
/// | 429, or a 5xx error whose body reports a full request queue | `at_capacity` |
/// | 404 | `model_not_loaded` |
/// | 400, 413, 422 | `parameters_unsupported` |
/// | 401, 403, 408, 502, 503, 504 | `engine_unavailable` |
/// | any other status | `run_failed` |
///
/// The memory texts cover the Metal, CUDA and ROCm messages of the common engines.
pub fn reason_for_status(status: u16, body: &str) -> JobFailedReason {
    if status == 507 || mentions_out_of_memory(body) {
        return JobFailedReason::OutOfMemory;
    }
    if status == 429 || ((500..600).contains(&status) && mentions_full_queue(body)) {
        return JobFailedReason::AtCapacity;
    }
    match status {
        404 => JobFailedReason::ModelNotLoaded,
        400 | 413 | 422 => JobFailedReason::ParametersUnsupported,
        401 | 403 | 408 | 502 | 503 | 504 => JobFailedReason::EngineUnavailable,
        _ => JobFailedReason::RunFailed,
    }
}

/// The reason the agent reports for an error event on the stream.
fn reason_for_stream_error(text: &str) -> JobFailedReason {
    if mentions_out_of_memory(text) {
        JobFailedReason::OutOfMemory
    } else if mentions_full_queue(text) {
        JobFailedReason::AtCapacity
    } else {
        JobFailedReason::RunFailed
    }
}

/// Reads the model list of an OpenAI-compatible server of `kind`. An entry whose identifier is
/// not a valid model identifier is left out. A model with no stated context window gets
/// [`DEFAULT_CONTEXT_WINDOW`].
fn parse_model_list(kind: EngineKind, listing: &Value) -> Vec<ModelSpec> {
    let Some(entries) = listing.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut models: Vec<ModelSpec> = Vec::new();
    for entry in entries {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Ok(model_id) = ModelId::new(id) else {
            tracing::warn!("the engine lists a model whose name is not a valid model identifier");
            continue;
        };
        if models.iter().any(|m| m.model_id == model_id) {
            continue;
        }
        let context_window = kind
            .context_window_fields()
            .iter()
            .filter_map(|field| entry.pointer(field))
            .filter_map(Value::as_u64)
            .find(|n| *n > 0)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
            .unwrap_or(DEFAULT_CONTEXT_WINDOW);
        models.push(ModelSpec {
            model_id,
            context_window,
        });
    }
    models
}

fn line_too_long() -> BackendError {
    BackendError::new(
        JobFailedReason::RunFailed,
        "the engine sent an event line above the size limit",
    )
}

/// Splits a byte stream into lines. A line ends at `\n`; a `\r` before it is removed.
///
/// No line above [`MAX_EVENT_LINE_BYTES`] is accepted, however the engine splits its bytes
/// into reads.
///
/// The work is linear in the bytes of the stream: each byte is searched for a line end one
/// time, and the bytes of the lines already taken are removed one time for each read.
#[derive(Debug, Default)]
struct SseLines {
    buffer: Vec<u8>,
    /// Where the first line not yet taken starts.
    read_pos: usize,
    /// Where the search for the next line end starts. The bytes from `read_pos` up to here
    /// hold no line end.
    scan_pos: usize,
    /// Where the partial line at the end of the buffer starts: one byte after the last line
    /// end, or zero.
    tail_start: usize,
}

impl SseLines {
    /// Adds bytes read from the engine. The caller takes the complete lines before the next
    /// call.
    fn push(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        // The lines taken since the last read are removed in one step.
        if self.read_pos > 0 {
            self.buffer.drain(..self.read_pos);
            self.scan_pos -= self.read_pos;
            self.tail_start -= self.read_pos;
            self.read_pos = 0;
        }
        // The partial line is checked before the bytes are copied. Only the new bytes are
        // searched for its start.
        let tail_start = match bytes.iter().rposition(|b| *b == b'\n') {
            Some(last_end) => self.buffer.len() + last_end + 1,
            None => self.tail_start,
        };
        if self.buffer.len() + bytes.len() - tail_start > MAX_EVENT_LINE_BYTES {
            return Err(line_too_long());
        }
        self.tail_start = tail_start;
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    fn next_line(&mut self) -> Result<Option<Vec<u8>>, BackendError> {
        let Some(offset) = self.buffer[self.scan_pos..]
            .iter()
            .position(|b| *b == b'\n')
        else {
            self.scan_pos = self.buffer.len();
            return Ok(None);
        };
        let end = self.scan_pos + offset;
        let mut line = &self.buffer[self.read_pos..end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        // The length is checked before the line is copied.
        if line.len() > MAX_EVENT_LINE_BYTES {
            return Err(line_too_long());
        }
        let line = line.to_vec();
        self.read_pos = end + 1;
        self.scan_pos = end + 1;
        Ok(Some(line))
    }

    /// Ends the stream: bytes after the last line end become a line.
    fn end(&mut self) {
        if self.read_pos < self.buffer.len() {
            self.buffer.push(b'\n');
            self.tail_start = self.buffer.len();
        }
    }
}

/// Groups the lines of a stream into events.
///
/// An event is the lines up to a blank line. Its payload is the text of its `data` lines,
/// joined with `\n`, as the server-sent event format says. A comment line and a field other
/// than `data` are ignored.
#[derive(Debug, Default)]
struct SseEvents {
    lines: SseLines,
    /// The joined `data` lines of the event that is open now.
    data: Vec<u8>,
    /// Whether the open event has one or more `data` lines.
    has_data: bool,
    ended: bool,
    /// How token log-probabilities are read: see [`BackendRequest::logprob_limit`]. With
    /// `None`, none is read.
    logprob_limit: Option<usize>,
}

impl SseEvents {
    fn push(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        self.lines.push(bytes)
    }

    /// Ends the stream. The lines after the last blank line still make an event, because some
    /// engines close the stream with no final blank line.
    fn end(&mut self) {
        self.lines.end();
        self.ended = true;
    }

    /// The next complete event, or `None` when more bytes are needed.
    fn next_event(&mut self) -> Result<Option<SseEvent>, BackendError> {
        while let Some(line) = self.lines.next_line()? {
            if line.is_empty() {
                if let Some(event) = self.take_event()? {
                    return Ok(Some(event));
                }
                continue;
            }
            let Some(payload) = line.strip_prefix(b"data:") else {
                continue;
            };
            let payload = payload.strip_prefix(b" ").unwrap_or(payload);
            if self.has_data {
                self.data.push(b'\n');
            }
            if self.data.len() + payload.len() > MAX_EVENT_LINE_BYTES {
                return Err(BackendError::new(
                    JobFailedReason::RunFailed,
                    "the engine sent an event above the size limit",
                ));
            }
            self.data.extend_from_slice(payload);
            self.has_data = true;
        }
        if self.ended {
            return self.take_event();
        }
        Ok(None)
    }

    fn take_event(&mut self) -> Result<Option<SseEvent>, BackendError> {
        if !self.has_data {
            return Ok(None);
        }
        self.has_data = false;
        let data = std::mem::take(&mut self.data);
        parse_event_data(&data, self.logprob_limit).map(Some)
    }
}

#[derive(Debug, PartialEq)]
enum SseEvent {
    /// An event with an empty payload.
    Skip,
    /// `data: [DONE]`.
    Done,
    /// One completion chunk.
    Chunk {
        content: Option<String>,
        finish_reason: Option<String>,
        usage: Option<BackendUsage>,
        logprobs: ChunkLogprobs,
    },
}

/// The token log-probabilities of one completion chunk.
#[derive(Debug, PartialEq, Default)]
enum ChunkLogprobs {
    /// The chunk carries none.
    #[default]
    Absent,
    /// One entry for each token of the chunk, in order.
    Entries(Vec<TokenLogprob>),
    /// The chunk carries entries the agent cannot pass on.
    Unusable,
}

/// Reads `logprobs.content` of one choice.
///
/// Each entry must have a token of at most the protocol's token length and a finite
/// log-probability that is not positive. A chunk with any other entry, or with more entries
/// than one protocol chunk may carry, is [`ChunkLogprobs::Unusable`]. An alternative token
/// that breaks a rule is left out, and at most `top_limit` alternatives are kept: the count
/// the job asked for. An engine that sends more does not change what the job gets.
fn parse_chunk_logprobs(choice: Option<&Value>, top_limit: usize) -> ChunkLogprobs {
    let Some(content) = choice
        .and_then(|c| c.pointer("/logprobs/content"))
        .and_then(Value::as_array)
    else {
        return ChunkLogprobs::Absent;
    };
    if content.is_empty() {
        return ChunkLogprobs::Absent;
    }
    if content.len() > MAX_CHUNK_LOGPROBS {
        return ChunkLogprobs::Unusable;
    }
    let mut entries = Vec::with_capacity(content.len());
    for item in content {
        let Some(entry) = parse_token_logprob(item, top_limit) else {
            return ChunkLogprobs::Unusable;
        };
        entries.push(entry);
    }
    ChunkLogprobs::Entries(entries)
}

fn parse_token_logprob(item: &Value, top_limit: usize) -> Option<TokenLogprob> {
    let token = item.get("token")?.as_str()?.to_string();
    let logprob = item.get("logprob")?.as_f64()?;
    let top_logprobs = item
        .get("top_logprobs")
        .and_then(Value::as_array)
        .map(|alternatives| {
            alternatives
                .iter()
                .filter_map(|alternative| {
                    let candidate = TopLogprob {
                        token: alternative.get("token")?.as_str()?.to_string(),
                        logprob: alternative.get("logprob")?.as_f64()?,
                    };
                    candidate.validate().is_ok().then_some(candidate)
                })
                .take(top_limit.min(MAX_TOP_LOGPROBS))
                .collect()
        })
        .unwrap_or_default();
    let entry = TokenLogprob {
        token,
        logprob,
        top_logprobs,
    };
    entry.validate().is_ok().then_some(entry)
}

/// Reads the payload of one event: `[DONE]`, or one completion chunk as JSON.
///
/// An `error` object and the `finish_reason` `error` are failures: the engine did not
/// complete the job. Token log-probabilities are read only with a `logprob_limit`.
fn parse_event_data(
    payload: &[u8],
    logprob_limit: Option<usize>,
) -> Result<SseEvent, BackendError> {
    if payload == b"[DONE]" {
        return Ok(SseEvent::Done);
    }
    if payload.is_empty() {
        return Ok(SseEvent::Skip);
    }
    let value: Value = serde_json::from_slice(payload).map_err(|_| {
        BackendError::new(
            JobFailedReason::RunFailed,
            "the engine sent an event that is not JSON",
        )
    })?;

    if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
        return Err(BackendError::new(
            reason_for_stream_error(&error.to_string()),
            "the engine reported an error on the stream",
        ));
    }

    let choice = value.pointer("/choices/0");
    let content = choice
        .and_then(|c| c.pointer("/delta/content"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if finish_reason
        .as_deref()
        .is_some_and(|reason| reason.trim().eq_ignore_ascii_case("error"))
    {
        return Err(BackendError::new(
            JobFailedReason::RunFailed,
            "the engine ended the stream with the finish reason `error`",
        ));
    }
    let usage = value.get("usage").and_then(|usage| {
        Some(BackendUsage {
            input_tokens: usage.get("prompt_tokens")?.as_u64()?,
            output_tokens: usage.get("completion_tokens")?.as_u64()?,
        })
    });
    Ok(SseEvent::Chunk {
        content,
        finish_reason,
        usage,
        logprobs: logprob_limit
            .map(|top_limit| parse_chunk_logprobs(choice, top_limit))
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{header, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    fn request() -> BackendRequest {
        BackendRequest {
            model: ModelId::new("test-model").unwrap(),
            messages: vec![ChatMessage {
                role: "user".into(),
                content: "Say hello to the world.".into(),
            }],
            temperature: Some(0.2),
            top_p: None,
            max_tokens: Some(32),
            stop: vec!["END".into()],
            seed: None,
            logprobs: false,
            top_logprobs: None,
        }
    }

    // ---- line and event parsing ----

    fn collect_lines(parts: &[&[u8]]) -> Vec<String> {
        let mut lines = SseLines::default();
        let mut out = Vec::new();
        for part in parts {
            lines.push(part).unwrap();
            while let Some(line) = lines.next_line().unwrap() {
                out.push(String::from_utf8(line).unwrap());
            }
        }
        out
    }

    /// Reads one line as a whole event.
    fn parse_event_line(line: &[u8]) -> Result<SseEvent, BackendError> {
        let mut events = SseEvents::default();
        events.push(line)?;
        events.push(b"\n\n")?;
        Ok(events.next_event()?.unwrap_or(SseEvent::Skip))
    }

    #[test]
    fn lines_are_joined_across_reads_and_line_endings_are_removed() {
        assert_eq!(
            collect_lines(&[b"data: {\"a\"", b":1}\r\n\r\nda", b"ta: [DONE]\n", b"tail"]),
            vec!["data: {\"a\":1}", "", "data: [DONE]"]
        );
        assert_eq!(collect_lines(&[b"a\nb\nc\n"]), vec!["a", "b", "c"]);
        assert!(collect_lines(&[b"no line end"]).is_empty());
    }

    #[test]
    fn a_line_above_the_size_limit_fails_the_job() {
        let mut lines = SseLines::default();
        lines.push(&vec![b'x'; MAX_EVENT_LINE_BYTES]).unwrap();
        let error = lines.push(b"x").unwrap_err();
        assert_eq!(error.reason, JobFailedReason::RunFailed);
    }

    #[test]
    fn the_line_limit_does_not_depend_on_how_the_bytes_are_split() {
        let long = vec![b'x'; MAX_EVENT_LINE_BYTES + 1];

        // The line and its end in one read.
        let mut whole = long.clone();
        whole.push(b'\n');
        let mut lines = SseLines::default();
        lines.push(&whole).unwrap();
        assert_eq!(
            lines.next_line().unwrap_err().reason,
            JobFailedReason::RunFailed
        );

        // The long line after a short line, in one read.
        let mut after_short = b"short\n".to_vec();
        after_short.extend_from_slice(&whole);
        let mut lines = SseLines::default();
        lines.push(&after_short).unwrap();
        assert_eq!(lines.next_line().unwrap().unwrap(), b"short");
        assert!(lines.next_line().is_err());

        // A short line, then a partial line above the limit in the same read.
        let mut partial = b"short\n".to_vec();
        partial.extend_from_slice(&long);
        assert!(SseLines::default().push(&partial).is_err());

        // The line end arrives in the read that takes the line above the limit.
        let mut lines = SseLines::default();
        lines.push(&long[..MAX_EVENT_LINE_BYTES]).unwrap();
        lines.push(b"x\n").unwrap();
        assert!(lines.next_line().is_err());

        // A line of exactly the limit is accepted, with either line end.
        for end in ["\n", "\r\n"] {
            let mut exact = vec![b'x'; MAX_EVENT_LINE_BYTES];
            exact.extend_from_slice(end.as_bytes());
            let mut lines = SseLines::default();
            lines.push(&exact).unwrap();
            assert_eq!(
                lines.next_line().unwrap().unwrap().len(),
                MAX_EVENT_LINE_BYTES
            );
        }

        // The whole stream through the relay, in pieces of several sizes.
        let mut event = b"data: ".to_vec();
        event.extend_from_slice(&whole);
        event.push(b'\n');
        for size in [event.len(), 64 * 1024, 4096] {
            let mut events = SseEvents::default();
            let mut failed = false;
            for piece in event.chunks(size) {
                failed = events.push(piece).is_err() || events.next_event().is_err();
                if failed {
                    break;
                }
            }
            assert!(failed, "piece size {size}");
        }
    }

    #[test]
    fn the_data_lines_of_one_event_are_joined_before_decoding() {
        let mut events = SseEvents::default();
        events
            .push(
                concat!(
                    "event: message\n",
                    "data: {\"choices\":[{\"delta\":\n",
                    ": a comment inside the event\n",
                    "data: {\"content\":\"Hi\"},\n",
                    "data:\"finish_reason\":null}]}\n",
                )
                .as_bytes(),
            )
            .unwrap();
        assert_eq!(
            events.next_event().unwrap(),
            None,
            "an event is not decoded before its blank line"
        );
        events.push(b"\r\ndata: [DONE]\n\n").unwrap();
        assert_eq!(
            events.next_event().unwrap(),
            Some(SseEvent::Chunk {
                content: Some("Hi".into()),
                finish_reason: None,
                usage: None,
                logprobs: ChunkLogprobs::Absent
            })
        );
        assert_eq!(events.next_event().unwrap(), Some(SseEvent::Done));
        assert_eq!(events.next_event().unwrap(), None);

        // Blank lines and comments alone make no event.
        let mut events = SseEvents::default();
        events.push(b"\n\n: keep-alive\n\nid: 7\n\n").unwrap();
        assert_eq!(events.next_event().unwrap(), None);

        // The joined payload has the limit of one line.
        let mut events = SseEvents::default();
        let half = format!("data: {}\n", "x".repeat(MAX_EVENT_LINE_BYTES / 2 + 1));
        events.push(half.as_bytes()).unwrap();
        assert_eq!(events.next_event().unwrap(), None);
        events.push(half.as_bytes()).unwrap();
        assert_eq!(
            events.next_event().unwrap_err().reason,
            JobFailedReason::RunFailed
        );

        // At the end of the stream, the open event is still read.
        let mut events = SseEvents::default();
        events.push(b"data: [DONE]").unwrap();
        assert_eq!(events.next_event().unwrap(), None);
        events.end();
        assert_eq!(events.next_event().unwrap(), Some(SseEvent::Done));
        assert_eq!(events.next_event().unwrap(), None);
    }

    #[test]
    fn event_lines_are_classified() {
        assert_eq!(parse_event_line(b"").unwrap(), SseEvent::Skip);
        assert_eq!(parse_event_line(b": keep-alive").unwrap(), SseEvent::Skip);
        assert_eq!(parse_event_line(b"event: message").unwrap(), SseEvent::Skip);
        assert_eq!(parse_event_line(b"data:").unwrap(), SseEvent::Skip);
        assert_eq!(parse_event_line(b"data: [DONE]").unwrap(), SseEvent::Done);
        assert_eq!(parse_event_line(b"data:[DONE]").unwrap(), SseEvent::Done);
        assert_eq!(
            parse_event_line(
                br#"data: {"choices":[{"delta":{"content":"Hi"},"finish_reason":null}]}"#
            )
            .unwrap(),
            SseEvent::Chunk {
                content: Some("Hi".into()),
                finish_reason: None,
                usage: None,
                logprobs: ChunkLogprobs::Absent
            }
        );
        assert_eq!(
            parse_event_line(
                br#"data: {"choices":[{"delta":{"role":"assistant","content":null}}]}"#
            )
            .unwrap(),
            SseEvent::Chunk {
                content: None,
                finish_reason: None,
                usage: None,
                logprobs: ChunkLogprobs::Absent
            }
        );
        assert_eq!(
            parse_event_line(br#"data: {"choices":[{"delta":{},"finish_reason":"length"}]}"#)
                .unwrap(),
            SseEvent::Chunk {
                content: None,
                finish_reason: Some("length".into()),
                usage: None,
                logprobs: ChunkLogprobs::Absent
            }
        );
        assert_eq!(
            parse_event_line(
                br#"data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#
            )
            .unwrap(),
            SseEvent::Chunk {
                content: None,
                finish_reason: None,
                usage: Some(BackendUsage {
                    input_tokens: 11,
                    output_tokens: 7
                }),
                logprobs: ChunkLogprobs::Absent
            }
        );
        assert_eq!(
            parse_event_line(b"data: {not json").unwrap_err().reason,
            JobFailedReason::RunFailed
        );
        assert_eq!(
            parse_event_line(br#"data: {"error":{"message":"slot failed"}}"#)
                .unwrap_err()
                .reason,
            JobFailedReason::RunFailed
        );
        assert_eq!(
            parse_event_line(br#"data: {"error":{"message":"CUDA error: out of memory"}}"#)
                .unwrap_err()
                .reason,
            JobFailedReason::OutOfMemory
        );
    }

    #[test]
    fn http_errors_map_to_typed_reasons() {
        use JobFailedReason::*;
        for (status, body, reason) in [
            (404, "", ModelNotLoaded),
            (
                404,
                r#"{"error":{"message":"model not found"}}"#,
                ModelNotLoaded,
            ),
            (
                503,
                r#"{"error":{"message":"Loading model"}}"#,
                EngineUnavailable,
            ),
            (502, "", EngineUnavailable),
            (504, "", EngineUnavailable),
            (429, "", AtCapacity),
            (503, r#"{"error":{"message":"The request queue is full"}}"#, AtCapacity),
            (500, "Server is busy, too many concurrent requests", AtCapacity),
            (400, "the prompt says the queue is full", ParametersUnsupported),
            (
                500,
                "[METAL] Command buffer execution failed: Insufficient Memory (00000008:kIOGPUCommandBufferCallbackErrorOutOfMemory)",
                OutOfMemory,
            ),
            (
                500,
                "[metal::malloc] Attempting to allocate 21474836480 bytes which is greater than the maximum allowed buffer size of 17179869184 bytes.",
                OutOfMemory,
            ),
            (500, "torch.OutOfMemoryError: CUDA out of memory.", OutOfMemory),
            (500, "RuntimeError: HIP out of memory. Tried to allocate 64.00 MiB", OutOfMemory),
            (503, "queue is full and the allocator is out of memory", OutOfMemory),
            (401, "", EngineUnavailable),
            (400, "bad request", ParametersUnsupported),
            (422, "", ParametersUnsupported),
            (413, "", ParametersUnsupported),
            (500, "internal error", RunFailed),
            (418, "", RunFailed),
            (507, "", OutOfMemory),
            (
                500,
                "CUDA out of memory. Tried to allocate 2.00 GiB",
                OutOfMemory,
            ),
            (503, "ggml: failed to allocate buffer", OutOfMemory),
            (500, "the process was killed (OOM)", OutOfMemory),
            (
                400,
                "insufficient memory for the requested context",
                OutOfMemory,
            ),
            (500, "no room in the zoom buffer", RunFailed),
        ] {
            assert_eq!(reason_for_status(status, body), reason, "{status} {body}");
        }
        for reason in [ModelNotLoaded, EngineUnavailable, OutOfMemory, AtCapacity] {
            assert!(reason.is_retryable());
        }
    }

    #[test]
    fn the_stream_error_reasons_are_typed() {
        use JobFailedReason::*;
        for (text, reason) in [
            (r#"{"message":"slot failed"}"#, RunFailed),
            (r#"{"message":"CUDA error: out of memory"}"#, OutOfMemory),
            (
                r#"{"message":"[METAL] Command buffer execution failed: Insufficient Memory"}"#,
                OutOfMemory,
            ),
            (r#"{"message":"std::bad_alloc"}"#, OutOfMemory),
            (r#"{"message":"the request queue is full"}"#, AtCapacity),
            (r#"{"message":"Too Many Requests"}"#, AtCapacity),
            (r#"{"message":"no slot available"}"#, AtCapacity),
        ] {
            assert_eq!(reason_for_stream_error(text), reason, "{text}");
            let line = format!("data: {{\"error\":{text}}}");
            assert_eq!(
                parse_event_line(line.as_bytes()).unwrap_err().reason,
                reason
            );
        }
    }

    // ---- engine kinds ----

    #[test]
    fn engine_kind_names_parse_and_print() {
        for kind in EngineKind::ALL {
            assert_eq!(kind.as_str().parse::<EngineKind>().unwrap(), kind);
            assert_eq!(kind.to_string(), kind.as_str());
        }
        assert_eq!("LLAMA_SERVER".parse(), Ok(EngineKind::LlamaServer));
        assert_eq!(" llamacpp ".parse(), Ok(EngineKind::LlamaServer));
        assert_eq!("mlx-lm".parse(), Ok(EngineKind::Mlx));
        assert_eq!("ollama".parse::<EngineKind>(), Err(EngineKindError));
        assert_eq!("".parse::<EngineKind>(), Err(EngineKindError));
        assert_eq!(EngineKind::default(), EngineKind::Auto);
    }

    #[test]
    fn the_engine_kind_is_read_from_the_model_list() {
        for (listing, kind) in [
            (
                json!({"data": [{"id": "m", "owned_by": "llamacpp", "meta": {"n_ctx_train": 8192}}]}),
                EngineKind::LlamaServer,
            ),
            (
                json!({"data": [{"id": "m", "meta": {"n_vocab": 32000}}]}),
                EngineKind::LlamaServer,
            ),
            (
                json!({"data": [{"id": "m", "owned_by": "vllm", "max_model_len": 32768}]}),
                EngineKind::Vllm,
            ),
            (
                json!({"data": [{"id": "m", "max_model_len": 4096}]}),
                EngineKind::Vllm,
            ),
            // A vLLM entry with a `meta` object is still a vLLM entry.
            (
                json!({"data": [{"id": "m", "owned_by": "vllm", "meta": {"tags": []}}]}),
                EngineKind::Vllm,
            ),
            (
                json!({"data": [{"id": "m", "max_model_len": 4096, "meta": {}}]}),
                EngineKind::Vllm,
            ),
            (
                json!({"data": [
                    {"id": "a", "meta": {"n_vocab": 32000}},
                    {"id": "b", "owned_by": "VLLM"}
                ]}),
                EngineKind::Vllm,
            ),
            (
                json!({"data": [
                    {"id": "mlx-community/gemma-3-4b-it-4bit"},
                    {"id": "mlx-community/Qwen3-8B-4bit"}
                ]}),
                EngineKind::Mlx,
            ),
            (
                json!({"data": [{"id": "mlx-community/a"}, {"id": "other/b"}]}),
                EngineKind::Auto,
            ),
            (
                json!({"data": [{"id": "m", "owned_by": "someone"}]}),
                EngineKind::Auto,
            ),
            (json!({"data": []}), EngineKind::Auto),
            (json!({}), EngineKind::Auto),
        ] {
            assert_eq!(EngineKind::detect(&listing), kind, "{listing}");
        }
    }

    #[test]
    fn each_engine_kind_reads_its_own_context_window_field() {
        let listing = json!({"data": [
            {"id": "llama", "meta": {"n_ctx_train": 131072}},
            {"id": "llama-run", "meta": {"n_ctx": 8192, "n_ctx_train": 131072}},
            {"id": "vllm", "max_model_len": 32768},
            {"id": "mlx-community/model", "context_length": 16384},
            {"id": "mlx-max", "max_context_length": 2048},
            {"id": "zero", "max_model_len": 0, "meta": {"n_ctx": 0}, "context_length": 0},
            {"id": "huge", "max_model_len": 9_000_000_000u64},
            {"id": "text", "max_model_len": "32768"}
        ]});
        let windows = |kind| -> Vec<u32> {
            parse_model_list(kind, &listing)
                .iter()
                .map(|m| m.context_window)
                .collect()
        };
        const D: u32 = DEFAULT_CONTEXT_WINDOW;
        assert_eq!(
            windows(EngineKind::LlamaServer),
            [131072, 8192, D, D, D, D, D, D]
        );
        assert_eq!(
            windows(EngineKind::Vllm),
            [D, D, 32768, D, D, D, u32::MAX, D]
        );
        assert_eq!(windows(EngineKind::Mlx), [D, D, D, 16384, 2048, D, D, D]);
        assert_eq!(
            windows(EngineKind::Auto),
            [131072, 8192, 32768, 16384, 2048, D, u32::MAX, D]
        );
    }

    #[test]
    fn the_llama_server_slot_window_is_read_from_props() {
        assert_eq!(
            parse_llama_props_window(&json!({
                "default_generation_settings": {"n_ctx": 4096, "params": {"n_predict": -1}},
                "total_slots": 4
            })),
            Some(4096)
        );
        for props in [
            json!({}),
            json!({"default_generation_settings": {}}),
            json!({"default_generation_settings": {"n_ctx": 0}}),
            json!({"default_generation_settings": {"n_ctx": "4096"}}),
            json!({"default_generation_settings": {"n_ctx": -1}}),
        ] {
            assert_eq!(parse_llama_props_window(&props), None, "{props}");
        }
    }

    // ---- token log-probabilities ----

    fn logprob_delta(text: &str, entries: Value) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [{
                "index": 0,
                "delta": {"content": text},
                "logprobs": {"content": entries},
                "finish_reason": null
            }]})
        )
    }

    fn entry(token: &str, logprob: f64) -> TokenLogprob {
        TokenLogprob {
            token: token.into(),
            logprob,
            top_logprobs: Vec::new(),
        }
    }

    #[test]
    fn chunk_log_probabilities_are_read_and_checked() {
        let choice = |logprobs: Value| json!({"delta": {"content": "x"}, "logprobs": logprobs});
        let parse =
            |logprobs: Value| parse_chunk_logprobs(Some(&choice(logprobs)), MAX_TOP_LOGPROBS);

        assert_eq!(
            parse_chunk_logprobs(None, MAX_TOP_LOGPROBS),
            ChunkLogprobs::Absent
        );
        assert_eq!(parse(Value::Null), ChunkLogprobs::Absent);
        assert_eq!(parse(json!({"content": null})), ChunkLogprobs::Absent);
        assert_eq!(parse(json!({"content": []})), ChunkLogprobs::Absent);

        let alternatives: Vec<Value> = (0..25)
            .map(|i| json!({"token": format!("t{i}"), "logprob": -(i as f64), "bytes": [116]}))
            .collect();
        let parsed = parse(json!({"content": [
            {"token": "Hel", "logprob": -0.25, "bytes": [72, 101, 108], "top_logprobs": [
                {"token": "Hel", "logprob": -0.25, "bytes": [72, 101, 108]},
                {"token": "Hi", "logprob": -1.75},
                {"token": "bad", "logprob": 3.0},
                {"token": "none", "logprob": null},
                {"token": "x".repeat(300), "logprob": -2.0},
                {"logprob": -2.0}
            ]},
            {"token": "lo", "logprob": 0.0},
            {"token": "", "logprob": -9999.0, "top_logprobs": alternatives}
        ]}));
        let ChunkLogprobs::Entries(entries) = parsed else {
            panic!("{parsed:?}");
        };
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            TokenLogprob {
                token: "Hel".into(),
                logprob: -0.25,
                top_logprobs: vec![
                    TopLogprob {
                        token: "Hel".into(),
                        logprob: -0.25
                    },
                    TopLogprob {
                        token: "Hi".into(),
                        logprob: -1.75
                    }
                ]
            }
        );
        assert_eq!(entries[1], entry("lo", 0.0));
        assert_eq!(entries[2].top_logprobs.len(), MAX_TOP_LOGPROBS);
        for parsed in &entries {
            parsed.validate().unwrap();
        }

        for unusable in [
            json!([{"token": "a", "logprob": 0.5}]),
            json!([{"token": "a", "logprob": null}]),
            json!([{"token": "a"}]),
            json!([{"logprob": -1.0}]),
            json!([{"token": 7, "logprob": -1.0}]),
            json!([{"token": "x".repeat(257), "logprob": -1.0}]),
            json!([{"token": "ok", "logprob": -1.0}, "text"]),
            Value::Array(vec![
                json!({"token": "a", "logprob": -1.0});
                MAX_CHUNK_LOGPROBS + 1
            ]),
        ] {
            assert_eq!(parse(json!({"content": unusable})), ChunkLogprobs::Unusable);
        }
        assert!(matches!(
            parse(json!({"content": vec![json!({"token": "a", "logprob": -1.0}); MAX_CHUNK_LOGPROBS]})),
            ChunkLogprobs::Entries(entries) if entries.len() == MAX_CHUNK_LOGPROBS
        ));
    }

    #[tokio::test]
    async fn log_probabilities_go_out_with_the_text_in_order() {
        let never = CancellationToken::new();
        let events = [
            // Entries with no text wait for the next text.
            logprob_delta("", json!([{"token": "<s>", "logprob": -0.5}])),
            logprob_delta("Hel", json!([{"token": "Hel", "logprob": -0.25}])),
            // A chunk with no text and no entries, such as a role chunk, changes nothing.
            delta(""),
            logprob_delta(
                "lo, world",
                json!([{"token": "lo,", "logprob": -1.0}, {"token": " world", "logprob": -2.0}]),
            ),
            // Entries after the last text are not sent.
            logprob_delta("", json!([{"token": "</s>", "logprob": -0.125}])),
            finish("stop"),
            DONE.to_string(),
        ];
        let expected = vec![
            BackendEvent::Delta {
                text: "Hel".into(),
                logprobs: Some(vec![entry("<s>", -0.5), entry("Hel", -0.25)]),
            },
            BackendEvent::Delta {
                text: "lo, world".into(),
                logprobs: Some(vec![entry("lo,", -1.0), entry(" world", -2.0)]),
            },
            BackendEvent::Finish("stop".into()),
        ];
        let (result, relayed) = relay_with(whole(&events), false, &never, Some(0)).await;
        assert_eq!(result.unwrap().output_tokens, 3);
        assert_eq!(relayed, expected);

        // The same bytes in small pieces.
        let joined = events.concat();
        for size in [1, 5, 64] {
            let pieces = joined
                .as_bytes()
                .chunks(size)
                .map(|c| Ok(c.to_vec()))
                .collect();
            let (_, relayed) = relay_with(pieces, false, &never, Some(0)).await;
            assert_eq!(relayed, expected, "piece size {size}");
        }
    }

    #[tokio::test]
    async fn text_with_no_log_probabilities_stops_the_entries_for_the_rest_of_the_job() {
        let never = CancellationToken::new();
        let a = || logprob_delta("a", json!([{"token": "a", "logprob": -0.5}]));
        let c = || logprob_delta("c", json!([{"token": "c", "logprob": -0.5}]));
        let waiting = || logprob_delta("", json!([{"token": "<w>", "logprob": -0.5}]));
        let text_only = |logprobs: Value| {
            format!(
                "data: {}\n\n",
                json!({"choices": [{"delta": {"content": "b"}, "logprobs": logprobs}]})
            )
        };
        // Each text chunk in the middle has no usable entries of its own.
        for gap in [
            delta("b"),
            text_only(Value::Null),
            text_only(json!({})),
            text_only(json!({"content": null})),
            text_only(json!({"content": []})),
            text_only(json!({"content": "text"})),
            logprob_delta("b", json!([{"token": "b", "logprob": 1.0}])),
        ] {
            // Entries that wait for a text are dropped too: they do not go out with a later
            // text, where their position would be wrong.
            let events = [
                a(),
                waiting(),
                gap.clone(),
                c(),
                waiting(),
                c(),
                finish("stop"),
            ];
            let (result, relayed) = relay_with(whole(&events), false, &never, Some(0)).await;
            result.unwrap();
            assert_eq!(
                relayed,
                vec![
                    BackendEvent::Delta {
                        text: "a".into(),
                        logprobs: Some(vec![entry("a", -0.5)]),
                    },
                    BackendEvent::delta("b"),
                    BackendEvent::delta("c"),
                    BackendEvent::delta("c"),
                    BackendEvent::Finish("stop".into()),
                ],
                "{gap}"
            );
        }

        // More waiting entries than one chunk carries stop the entries too.
        let many = Value::Array(vec![json!({"token": "t", "logprob": -1.0}); 200]);
        let events = [
            logprob_delta("", many.clone()),
            logprob_delta("", many.clone()),
            logprob_delta("text", json!([{"token": "text", "logprob": -1.0}])),
            finish("stop"),
        ];
        let (result, relayed) = relay_with(whole(&events), false, &never, Some(0)).await;
        result.unwrap();
        assert_eq!(
            relayed,
            vec![
                BackendEvent::delta("text"),
                BackendEvent::Finish("stop".into())
            ]
        );
    }

    #[tokio::test]
    async fn log_probabilities_follow_the_settings_of_the_job() {
        let never = CancellationToken::new();
        let alternatives: Vec<Value> = (0..5)
            .map(|i| json!({"token": format!("t{i}"), "logprob": -f64::from(i)}))
            .collect();
        let events = [
            logprob_delta(
                "Hi",
                json!([{"token": "Hi", "logprob": -0.5, "top_logprobs": alternatives}]),
            ),
            // Entries the agent could not pass on. A job that did not ask never reads them.
            logprob_delta("!", json!([{"token": "!", "logprob": 1.0}])),
            finish("stop"),
        ];

        // A job that did not ask for log-probabilities gets none, also when the engine
        // sends them.
        let (result, relayed) = relay_with(whole(&events), false, &never, None).await;
        result.unwrap();
        assert_eq!(
            relayed,
            vec![
                BackendEvent::delta("Hi"),
                BackendEvent::delta("!"),
                BackendEvent::Finish("stop".into())
            ]
        );

        // A job gets at most the alternatives it asked for.
        for (limit, kept) in [(0, 0), (2, 2), (5, 5), (MAX_TOP_LOGPROBS, 5)] {
            let (result, relayed) = relay_with(whole(&events), false, &never, Some(limit)).await;
            result.unwrap();
            let BackendEvent::Delta {
                logprobs: Some(entries),
                ..
            } = &relayed[0]
            else {
                panic!("limit {limit}: {relayed:?}");
            };
            assert_eq!(entries.len(), 1);
            let names: Vec<&str> = entries[0]
                .top_logprobs
                .iter()
                .map(|t| t.token.as_str())
                .collect();
            assert_eq!(
                names,
                ["t0", "t1", "t2", "t3", "t4"][..kept],
                "limit {limit}"
            );
            assert_eq!(relayed[1], BackendEvent::delta("!"));
        }

        // The limit comes from the request.
        let mut req = request();
        assert_eq!(req.logprob_limit(), None);
        req.top_logprobs = Some(3);
        assert_eq!(
            req.logprob_limit(),
            None,
            "`top_logprobs` alone asks nothing"
        );
        req.logprobs = true;
        assert_eq!(req.logprob_limit(), Some(3));
        req.top_logprobs = None;
        assert_eq!(req.logprob_limit(), Some(0));
        req.top_logprobs = Some(u8::MAX);
        assert_eq!(req.logprob_limit(), Some(MAX_TOP_LOGPROBS));

        // The parser itself reads nothing with no limit.
        let payload = events[0].trim().strip_prefix("data: ").unwrap().as_bytes();
        assert!(matches!(
            parse_event_data(payload, None).unwrap(),
            SseEvent::Chunk {
                logprobs: ChunkLogprobs::Absent,
                ..
            }
        ));
        assert!(matches!(
            parse_event_data(payload, Some(1)).unwrap(),
            SseEvent::Chunk {
                logprobs: ChunkLogprobs::Entries(entries),
                ..
            } if entries[0].top_logprobs.len() == 1
        ));
    }

    #[test]
    fn the_engine_body_carries_the_seed_and_the_logprob_request() {
        let mut req = request();
        req.seed = Some(u64::MAX);
        req.logprobs = true;
        req.top_logprobs = Some(200);
        let body = req.to_engine_body(false);
        assert_eq!(body["seed"], json!(u64::MAX));
        assert_eq!(body["logprobs"], json!(true));
        assert_eq!(body["top_logprobs"], json!(MAX_TOP_LOGPROBS));

        // `top_logprobs` is not sent without `logprobs`.
        req.logprobs = false;
        let body = req.to_engine_body(false);
        assert!(body.get("logprobs").is_none());
        assert!(body.get("top_logprobs").is_none());

        let allowed = crate::guardrails::ALLOWED_REQUEST_FIELDS;
        req.logprobs = true;
        assert!(req
            .to_engine_body(false)
            .as_object()
            .unwrap()
            .keys()
            .all(|key| allowed.contains(&key.as_str())));
    }

    #[test]
    fn the_engine_body_holds_only_request_fields() {
        let body = request().to_engine_body(false);
        assert_eq!(
            body,
            json!({
                "model": "test-model",
                "messages": [{"role": "user", "content": "Say hello to the world."}],
                "temperature": 0.2,
                "max_tokens": 32,
                "stop": ["END"],
                "stream": true
            })
        );
        let with_usage = request().to_engine_body(true);
        assert_eq!(with_usage["stream_options"], json!({"include_usage": true}));
    }

    #[test]
    fn token_estimates_round_up() {
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(4), 1);
        assert_eq!(estimate_tokens(5), 2);
        // 23 bytes of text -> 6 tokens, plus 4 for the message.
        assert_eq!(request().estimate_input_tokens(), 10);
    }

    #[test]
    fn model_lists_are_read_from_common_engines() {
        let listing = json!({
            "object": "list",
            "data": [
                {"id": "llama-3.1-8b", "meta": {"n_ctx_train": 131072}},
                {"id": "small-window", "meta": {"n_ctx_train": 131072, "n_ctx": 4096}},
                {"id": "window-first", "meta": {"n_ctx": 16384, "n_ctx_train": 8192}},
                {"id": "served-by-vllm", "max_model_len": 32768},
                {"id": "plain"},
                {"id": "has space"},
                {"id": "plain"},
                {"object": "model"}
            ]
        });
        let models = parse_model_list(EngineKind::Auto, &listing);
        let summary: Vec<(&str, u32)> = models
            .iter()
            .map(|m| (m.model_id.as_str(), m.context_window))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("llama-3.1-8b", 131072),
                ("small-window", 4096),
                ("window-first", 16384),
                ("served-by-vllm", 32768),
                ("plain", DEFAULT_CONTEXT_WINDOW)
            ]
        );
        assert!(parse_model_list(EngineKind::Auto, &json!({})).is_empty());
    }

    #[test]
    fn the_engine_url_is_checked_and_normalized() {
        assert_eq!(
            OpenAiHttpBackend::new("http://127.0.0.1:8080/")
                .unwrap()
                .base_url(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            OpenAiHttpBackend::new("http://127.0.0.1:8080/v1/")
                .unwrap()
                .base_url(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            OpenAiHttpBackend::new("127.0.0.1:8080").unwrap_err(),
            EngineUrlError::Scheme
        );
        assert_eq!(
            OpenAiHttpBackend::new("ws://127.0.0.1:8080").unwrap_err(),
            EngineUrlError::Scheme
        );
    }

    // ---- the event stream, read from memory ----

    type Piece = Result<Vec<u8>, &'static str>;

    /// Runs `relay_sse` over `pieces`. With `hang`, the stream stays open after the last
    /// piece, as an engine that is still generating does.
    async fn relay(
        pieces: Vec<Piece>,
        hang: bool,
        cancel: &CancellationToken,
    ) -> (Result<BackendUsage, BackendError>, Vec<BackendEvent>) {
        relay_with(pieces, hang, cancel, None).await
    }

    /// As `relay`, for a job with the given `BackendRequest::logprob_limit`.
    async fn relay_with(
        pieces: Vec<Piece>,
        hang: bool,
        cancel: &CancellationToken,
        logprob_limit: Option<usize>,
    ) -> (Result<BackendUsage, BackendError>, Vec<BackendEvent>) {
        let (tx, mut rx) = mpsc::channel(64);
        let tail = futures_util::stream::unfold(hang, |hang| async move {
            if hang {
                std::future::pending::<()>().await;
            }
            None::<(Piece, bool)>
        });
        let stream = Box::pin(futures_util::stream::iter(pieces).chain(tail));
        let result = relay_sse(stream, 10, logprob_limit, &tx, cancel).await;
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        (result, events)
    }

    fn whole(events: &[String]) -> Vec<Piece> {
        events.iter().map(|e| Ok(e.clone().into_bytes())).collect()
    }

    #[tokio::test]
    async fn events_are_relayed_in_order_with_the_engine_token_counts() {
        let events = [
            format!(
                "data: {}\n\n",
                json!({"choices": [{"delta": {"role": "assistant", "content": ""}}]})
            ),
            delta("Hel"),
            delta("lo"),
            ": keep-alive\n\n".to_string(),
            delta(", world"),
            finish("stop"),
            usage(12, 3),
            DONE.to_string(),
            delta("after the end"),
        ];
        let expected = vec![
            BackendEvent::delta("Hel"),
            BackendEvent::delta("lo"),
            BackendEvent::delta(", world"),
            BackendEvent::Finish("stop".into()),
        ];
        let counts = BackendUsage {
            input_tokens: 12,
            output_tokens: 3,
        };

        let (result, relayed) = relay(whole(&events), false, &CancellationToken::new()).await;
        assert_eq!(result.unwrap(), counts);
        assert_eq!(relayed, expected);

        // The same bytes in pieces of every small size, and with CRLF line ends.
        let joined = events.concat();
        for text in [joined.clone(), joined.replace('\n', "\r\n")] {
            for size in [1, 2, 3, 7, 64] {
                let pieces = text
                    .as_bytes()
                    .chunks(size)
                    .map(|c| Ok(c.to_vec()))
                    .collect();
                let (result, relayed) = relay(pieces, false, &CancellationToken::new()).await;
                assert_eq!(result.unwrap(), counts, "piece size {size}");
                assert_eq!(relayed, expected, "piece size {size}");
            }
        }
    }

    #[tokio::test]
    async fn counts_are_estimated_only_when_the_engine_reports_none() {
        let events = [delta("12345678"), delta("9"), finish("length")];
        let (result, relayed) = relay(whole(&events), false, &CancellationToken::new()).await;
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: 10,
                output_tokens: 3
            }
        );
        assert_eq!(relayed.last(), Some(&BackendEvent::Finish("length".into())));

        // `[DONE]` alone completes a stream with no output.
        let (result, relayed) =
            relay(whole(&[DONE.to_string()]), false, &CancellationToken::new()).await;
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: 10,
                output_tokens: 0
            }
        );
        assert!(relayed.is_empty());
    }

    #[tokio::test]
    async fn a_stream_that_ends_with_no_completion_marker_fails() {
        let never = CancellationToken::new();
        let truncated = "no completion marker";

        // An empty stream.
        let (result, relayed) = relay(Vec::new(), false, &never).await;
        let error = result.unwrap_err();
        assert_eq!(error.reason, JobFailedReason::RunFailed);
        assert!(error.detail.contains(truncated), "{}", error.detail);
        assert!(relayed.is_empty());

        // Only comments and blank lines.
        let (result, _) = relay(whole(&[": keep-alive\n\n".to_string()]), false, &never).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);

        // Text, and also token counts, but no `finish_reason` and no `[DONE]`.
        for events in [
            vec![delta("abcd")],
            vec![delta("abcd"), usage(5, 1)],
            vec![delta("abcd"), "data: [DONE".to_string()],
        ] {
            let (result, relayed) = relay(whole(&events), false, &never).await;
            assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);
            assert_eq!(relayed, vec![BackendEvent::delta("abcd")]);
        }

        // Either marker alone completes the stream, also with no final line end.
        for events in [
            vec![delta("abcd"), finish("stop")],
            vec![delta("abcd"), DONE.to_string()],
            vec![delta("abcd"), "data: [DONE]".to_string()],
            vec![delta("abcd"), finish("stop").trim_end().to_string()],
        ] {
            let (result, _) = relay(whole(&events), false, &never).await;
            assert_eq!(result.unwrap().output_tokens, 1, "{events:?}");
        }
    }

    #[tokio::test]
    async fn a_cancel_keeps_the_token_counts_the_engine_reported() {
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(64);
        let pieces = whole(&[delta("abcd"), usage(12, 7)]);
        let task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let tail = futures_util::stream::pending::<Piece>();
                let stream = Box::pin(futures_util::stream::iter(pieces).chain(tail));
                relay_sse(stream, 10, None, &tx, &cancel).await
            })
        };
        assert_eq!(rx.recv().await, Some(BackendEvent::delta("abcd")));
        // The counts are read before the stream waits for more bytes.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: 12,
                output_tokens: 7
            }
        );
    }

    #[tokio::test]
    async fn a_cancel_releases_a_relay_that_waits_to_send_the_finish_reason() {
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel(1);
        let pieces = whole(&[delta("abcd"), finish("stop"), DONE.to_string()]);
        let task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                relay_sse(
                    Box::pin(futures_util::stream::iter(pieces)),
                    10,
                    None,
                    &tx,
                    &cancel,
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !task.is_finished(),
            "the relay waits for room in the channel"
        );
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay returns soon after cancel")
            .unwrap();
        assert_eq!(result.unwrap().output_tokens, 1);
        drop(rx);
    }

    #[tokio::test]
    async fn a_cancel_ends_an_open_stream_at_once_with_the_counts_so_far() {
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(64);
        let pieces = whole(&[delta("abcd"), delta("efgh")]);
        let task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let tail = futures_util::stream::pending::<Piece>();
                let stream = Box::pin(futures_util::stream::iter(pieces).chain(tail));
                relay_sse(stream, 10, None, &tx, &cancel).await
            })
        };
        assert_eq!(rx.recv().await, Some(BackendEvent::delta("abcd")));
        assert_eq!(rx.recv().await, Some(BackendEvent::delta("efgh")));
        assert!(!task.is_finished());
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay returns soon after cancel")
            .unwrap();
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: 10,
                output_tokens: 2
            }
        );

        // A token that is cancelled before the first read gives no output.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let (result, relayed) = relay(whole(&[delta("abcd")]), true, &cancelled).await;
        assert_eq!(result.unwrap().output_tokens, 0);
        assert!(relayed.is_empty());
    }

    #[tokio::test]
    async fn a_cancel_releases_a_relay_that_waits_on_a_full_channel() {
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel(1);
        let pieces = whole(&[delta("abcd"), delta("efgh"), delta("ijkl")]);
        let task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                relay_sse(
                    Box::pin(futures_util::stream::iter(pieces)),
                    10,
                    None,
                    &tx,
                    &cancel,
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !task.is_finished(),
            "the relay waits for room in the channel"
        );
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.unwrap().output_tokens,
            1,
            "only the first piece was passed on"
        );
        drop(rx);
    }

    #[tokio::test]
    async fn a_broken_stream_or_an_error_event_fails_the_job() {
        let never = CancellationToken::new();
        let mut pieces = whole(&[delta("partial")]);
        pieces.push(Err("the body could not be read"));
        let (result, relayed) = relay(pieces, false, &never).await;
        let error = result.unwrap_err();
        assert_eq!(error.reason, JobFailedReason::RunFailed);
        assert!(error.detail.contains("the body could not be read"));
        assert_eq!(relayed, vec![BackendEvent::delta("partial")]);

        let oom = format!(
            "data: {}\n\n",
            json!({"error": {"message": "out of memory"}})
        );
        let (result, relayed) = relay(whole(&[delta("partial"), oom]), false, &never).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::OutOfMemory);
        assert_eq!(relayed, vec![BackendEvent::delta("partial")]);

        let (result, _) = relay(whole(&["data: {broken\n".to_string()]), false, &never).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);
    }

    #[tokio::test]
    async fn the_finish_reason_error_fails_the_job() {
        let never = CancellationToken::new();
        for reason in ["error", "ERROR", " Error "] {
            let events = [delta("partial"), finish(reason), DONE.to_string()];
            let (result, relayed) = relay(whole(&events), false, &never).await;
            let error = result.unwrap_err();
            assert_eq!(error.reason, JobFailedReason::RunFailed, "{reason:?}");
            assert!(error.detail.contains("finish reason"));
            // No finish event goes out, so the job is not reported as complete.
            assert_eq!(relayed, vec![BackendEvent::delta("partial")]);
        }

        // The text of the failing chunk is not sent.
        let last = format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": {"content": "x"}, "finish_reason": "error"}]})
        );
        let (result, relayed) = relay(whole(&[last]), false, &never).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);
        assert!(relayed.is_empty());

        // Any other reason completes the job.
        for reason in ["stop", "length", "content_filter", "errors"] {
            let (result, relayed) = relay(whole(&[finish(reason)]), false, &never).await;
            result.unwrap();
            assert_eq!(relayed, vec![BackendEvent::Finish(reason.into())]);
        }
    }

    #[test]
    fn many_short_lines_and_one_long_line_are_read_in_linear_time() {
        // One read with many lines, then a long line that arrives in small reads. A reader
        // that searches or moves the whole buffer for each line, or for each read, takes
        // minutes here.
        let started = std::time::Instant::now();
        let mut lines = SseLines::default();
        let count = 400_000;
        lines.push(&b"data: x\n".repeat(count)).unwrap();
        let mut seen = 0;
        while let Some(line) = lines.next_line().unwrap() {
            assert_eq!(line, b"data: x");
            seen += 1;
        }
        assert_eq!(seen, count);

        let piece = [b'y'; 16];
        for _ in 0..MAX_EVENT_LINE_BYTES / piece.len() {
            lines.push(&piece).unwrap();
            assert_eq!(lines.next_line().unwrap(), None);
        }
        assert_eq!(lines.scan_pos, MAX_EVENT_LINE_BYTES);
        assert_eq!(lines.read_pos, 0, "the lines taken before are removed");
        lines.push(b"\r\nnext").unwrap();
        assert_eq!(
            lines.next_line().unwrap().unwrap().len(),
            MAX_EVENT_LINE_BYTES
        );
        assert_eq!(lines.next_line().unwrap(), None);
        lines.end();
        assert_eq!(lines.next_line().unwrap().unwrap(), b"next");
        assert_eq!(lines.next_line().unwrap(), None);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the line reader is not linear"
        );
    }

    #[test]
    fn a_model_list_needs_a_data_array() {
        for listing in [
            json!({"data": []}),
            json!({"object": "list", "data": [{"id": "m"}]}),
        ] {
            assert!(is_model_listing(&listing), "{listing}");
        }
        for listing in [
            json!({}),
            json!({"data": null}),
            json!({"data": {}}),
            json!({"data": "m"}),
            json!({"models": []}),
            json!([]),
            json!([{"id": "m"}]),
            json!("ok"),
            Value::Null,
        ] {
            assert!(!is_model_listing(&listing), "{listing}");
        }
    }

    #[test]
    fn a_printed_engine_url_holds_no_credentials() {
        for (url, printed) in [
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            (
                "https://engine.example/base/v1",
                "https://engine.example/base/v1",
            ),
            ("http://user:secret@127.0.0.1:8080", "http://127.0.0.1:8080"),
            (
                "http://user@127.0.0.1:8080/base",
                "http://127.0.0.1:8080/base",
            ),
            ("http://:secret@host.example", "http://host.example"),
            (
                "https://user:secret@host.example:8443/v1?api_key=secret#secret",
                "https://host.example:8443/v1",
            ),
            ("http://host.example?token=secret", "http://host.example"),
            ("http://host.example/#secret", "http://host.example"),
            ("http://user:secret@[::1]:8080/x", "http://[::1]:8080/x"),
            ("http://user:se%40cret@host.example", "http://host.example"),
            // An address that is not a URL is not printed at all.
            (
                "http://user:se/cret@host.example",
                "<unreadable engine URL>",
            ),
            (
                "http://user:se?cret@host.example",
                "<unreadable engine URL>",
            ),
            ("http://", "<unreadable engine URL>"),
            ("secret", "<unreadable engine URL>"),
        ] {
            let redacted = redact_url(url);
            assert_eq!(redacted, printed, "{url}");
            assert!(!redacted.contains("secret") && !redacted.contains("cret"));
        }
        let backend = OpenAiHttpBackend::new("http://user:secret@127.0.0.1:8080/v1/").unwrap();
        assert_eq!(backend.redacted_url(), "http://127.0.0.1:8080");
    }

    // ---- a loopback OpenAI-compatible server ----
    //
    // These tests bind a TCP port on 127.0.0.1.

    #[derive(Clone)]
    enum Reply {
        /// Server-sent events, written as given.
        Sse(Vec<String>),
        /// Server-sent events, then the connection stays open and carries only comment lines.
        SseThenHang(Vec<String>),
        /// An error status and body.
        Error(u16, String),
    }

    #[derive(Clone)]
    struct Mock {
        reply: Reply,
        bodies: Arc<Mutex<Vec<Value>>>,
        dropped: Arc<AtomicBool>,
    }

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn delta(text: &str) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [{"index": 0, "delta": {"content": text}, "finish_reason": null}]})
        )
    }

    fn finish(reason: &str) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [{"index": 0, "delta": {}, "finish_reason": reason}]})
        )
    }

    fn usage(prompt: u64, completion: u64) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [], "usage": {"prompt_tokens": prompt, "completion_tokens": completion}})
        )
    }

    const DONE: &str = "data: [DONE]\n\n";

    async fn chat(State(mock): State<Mock>, Json(body): Json<Value>) -> Response {
        mock.bodies.lock().unwrap().push(body);
        let (events, hang) = match mock.reply.clone() {
            Reply::Error(status, body) => {
                return (StatusCode::from_u16(status).unwrap(), body).into_response()
            }
            Reply::Sse(events) => (events, false),
            Reply::SseThenHang(events) => (events, true),
        };
        let flag = DropFlag(mock.dropped.clone());
        let stream = futures_util::stream::unfold(
            (events.into_iter(), hang, flag),
            |(mut events, hang, flag)| async move {
                match events.next() {
                    Some(event) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Some((Ok::<_, std::io::Error>(event), (events, hang, flag)))
                    }
                    // An engine that is still generating: the stream stays open and carries
                    // a comment line now and then, so the server sees a closed connection
                    // on its next write.
                    None if hang => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let comment = ": keep-alive\n\n".to_string();
                        Some((Ok::<_, std::io::Error>(comment), (events, hang, flag)))
                    }
                    None => None,
                }
            },
        );
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            axum::body::Body::from_stream(stream),
        )
            .into_response()
    }

    async fn models() -> Json<Value> {
        Json(json!({"object": "list", "data": [
            {"id": "test-model", "meta": {"n_ctx_train": 8192}},
            {"id": "second-model"}
        ]}))
    }

    /// Serves one engine: a model list, and optionally `/props` and `/health`.
    async fn serve_engine(
        listing: Value,
        props: Option<Value>,
        health: Option<(u16, &'static str)>,
    ) -> OpenAiHttpBackend {
        let mut app = Router::new().route(
            "/v1/models",
            get(move || {
                let listing = listing.clone();
                async move { Json(listing) }
            }),
        );
        if let Some(props) = props {
            app = app.route(
                "/props",
                get(move || {
                    let props = props.clone();
                    async move { Json(props) }
                }),
            );
        }
        if let Some((status, body)) = health {
            app = app.route(
                "/health",
                get(move || async move { (StatusCode::from_u16(status).unwrap(), body) }),
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        OpenAiHttpBackend::new(&format!("http://{address}")).unwrap()
    }

    fn spec(id: &str, context_window: u32) -> ModelSpec {
        ModelSpec {
            model_id: ModelId::new(id).unwrap(),
            context_window,
        }
    }

    #[tokio::test]
    async fn a_llama_server_reports_the_window_of_one_slot() {
        let listing = json!({"object": "list", "data": [
            {"id": "gemma", "owned_by": "llamacpp", "meta": {"n_ctx_train": 131072}}
        ]});
        let props = json!({"default_generation_settings": {"n_ctx": 8192}, "total_slots": 2});

        // The kind is read from the list, and `/props` gives the window in use.
        let backend = serve_engine(listing.clone(), Some(props.clone()), None).await;
        assert_eq!(backend.engine_kind(), EngineKind::Auto);
        assert_eq!(
            backend.resolved_engine_kind().await.unwrap(),
            EngineKind::LlamaServer
        );
        assert_eq!(backend.list_models().await.unwrap(), [spec("gemma", 8192)]);

        // With no `/props`, the list gives the window.
        let backend = serve_engine(listing.clone(), None, None)
            .await
            .with_engine_kind(EngineKind::LlamaServer);
        assert_eq!(
            backend.list_models().await.unwrap(),
            [spec("gemma", 131072)]
        );

        // Another kind does not ask `/props`.
        let backend = serve_engine(listing, Some(props), None)
            .await
            .with_engine_kind(EngineKind::Vllm);
        assert_eq!(
            backend.resolved_engine_kind().await.unwrap(),
            EngineKind::Vllm
        );
        assert_eq!(
            backend.list_models().await.unwrap(),
            [spec("gemma", DEFAULT_CONTEXT_WINDOW)]
        );
    }

    #[tokio::test]
    async fn vllm_and_mlx_lists_give_their_windows() {
        let backend = serve_engine(
            json!({"object": "list", "data": [
                {"id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768}
            ]}),
            None,
            None,
        )
        .await;
        assert_eq!(
            backend.resolved_engine_kind().await.unwrap(),
            EngineKind::Vllm
        );
        assert_eq!(
            backend.list_models().await.unwrap(),
            [spec("Qwen/Qwen3-8B", 32768)]
        );

        let backend = serve_engine(
            json!({"object": "list", "data": [
                {"id": "mlx-community/gemma-3-4b-it-4bit", "object": "model"},
                {"id": "mlx-community/with-window", "context_length": 16384}
            ]}),
            None,
            None,
        )
        .await;
        assert_eq!(
            backend.resolved_engine_kind().await.unwrap(),
            EngineKind::Mlx
        );
        assert_eq!(
            backend.list_models().await.unwrap(),
            [
                spec("mlx-community/gemma-3-4b-it-4bit", DEFAULT_CONTEXT_WINDOW),
                spec("mlx-community/with-window", 16384)
            ]
        );
    }

    #[tokio::test]
    async fn readiness_is_read_from_health_or_from_the_model_list() {
        let listing = json!({"object": "list", "data": [{"id": "m"}]});

        let ready = serve_engine(listing.clone(), None, Some((200, r#"{"status":"ok"}"#))).await;
        for kind in EngineKind::ALL {
            ready
                .clone()
                .with_engine_kind(kind)
                .check_ready()
                .await
                .unwrap();
        }

        // A server that is loading its model is not ready. `auto` asks the model list only.
        let loading = serve_engine(
            listing.clone(),
            None,
            Some((503, r#"{"error":{"message":"Loading model","code":503}}"#)),
        )
        .await;
        for kind in [EngineKind::LlamaServer, EngineKind::Vllm, EngineKind::Mlx] {
            let error = loading
                .clone()
                .with_engine_kind(kind)
                .check_ready()
                .await
                .unwrap_err();
            assert_eq!(error.reason, JobFailedReason::EngineUnavailable);
            assert!(
                !error.detail.contains("Loading"),
                "the detail holds no engine body"
            );
        }
        loading.check_ready().await.unwrap();

        // A model list with no `data` array is not a ready engine.
        for bad in [json!({}), json!({"data": "m"}), json!([])] {
            let engine = serve_engine(bad.clone(), None, None).await;
            for kind in [EngineKind::Auto, EngineKind::Mlx] {
                let error = engine
                    .clone()
                    .with_engine_kind(kind)
                    .check_ready()
                    .await
                    .unwrap_err();
                assert_eq!(error.reason, JobFailedReason::EngineUnavailable, "{bad}");
            }
        }

        // A server with no `/health` is asked for its model list.
        let no_health = serve_engine(listing, None, None).await;
        no_health
            .with_engine_kind(EngineKind::Mlx)
            .check_ready()
            .await
            .unwrap();

        // An engine that is not listening is not ready.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        for kind in EngineKind::ALL {
            let backend = OpenAiHttpBackend::new(&format!("http://{address}"))
                .unwrap()
                .with_engine_kind(kind);
            assert_eq!(
                backend.check_ready().await.unwrap_err().reason,
                JobFailedReason::EngineUnavailable
            );
        }
    }

    #[tokio::test]
    async fn the_loopback_stream_carries_log_probabilities() {
        let (backend, mock) = serve(Reply::Sse(vec![
            logprob_delta(
                "Hi",
                json!([{"token": "Hi", "logprob": -0.5, "top_logprobs": [
                    {"token": "Hi", "logprob": -0.5}, {"token": "Hey", "logprob": -1.5}
                ]}]),
            ),
            finish("stop"),
            DONE.to_string(),
        ]))
        .await;
        let mut req = request();
        req.seed = Some(7);
        req.logprobs = true;
        req.top_logprobs = Some(2);
        let (tx, mut rx) = mpsc::channel(64);
        backend
            .run_chat(req.clone(), tx, CancellationToken::new())
            .await
            .unwrap();
        let BackendEvent::Delta { text, logprobs } = rx.recv().await.unwrap() else {
            panic!("not a delta");
        };
        assert_eq!(text, "Hi");
        let logprobs = logprobs.unwrap();
        assert_eq!(logprobs.len(), 1);
        assert_eq!(logprobs[0].top_logprobs.len(), 2);

        let bodies = mock.bodies.lock().unwrap();
        assert_eq!(bodies[0]["seed"], 7);
        assert_eq!(bodies[0]["logprobs"], true);
        assert_eq!(bodies[0]["top_logprobs"], 2);
    }

    async fn serve(reply: Reply) -> (OpenAiHttpBackend, Mock) {
        let mock = Mock {
            reply,
            bodies: Arc::new(Mutex::new(Vec::new())),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(chat))
            .route("/v1/models", get(models))
            .with_state(mock.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let backend = OpenAiHttpBackend::new(&format!("http://{address}")).unwrap();
        (backend, mock)
    }

    async fn run(
        backend: &OpenAiHttpBackend,
        cancel: CancellationToken,
    ) -> (Result<BackendUsage, BackendError>, Vec<BackendEvent>) {
        let (tx, mut rx) = mpsc::channel(64);
        let result = backend.run_chat(request(), tx, cancel).await;
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        (result, events)
    }

    #[tokio::test]
    async fn a_stream_is_relayed_in_order_with_the_engine_token_counts() {
        let (backend, mock) = serve(Reply::Sse(vec![
            format!(
                "data: {}\n\n",
                json!({"choices": [{"delta": {"role": "assistant", "content": ""}}]})
            ),
            delta("Hel"),
            delta("lo"),
            ": keep-alive\n\n".to_string(),
            delta(", world"),
            finish("stop"),
            usage(12, 3),
            DONE.to_string(),
        ]))
        .await;

        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: 12,
                output_tokens: 3
            }
        );
        assert_eq!(
            events,
            vec![
                BackendEvent::delta("Hel"),
                BackendEvent::delta("lo"),
                BackendEvent::delta(", world"),
                BackendEvent::Finish("stop".into()),
            ]
        );

        let bodies = mock.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0], request().to_engine_body(false));
        let allowed = crate::guardrails::ALLOWED_REQUEST_FIELDS;
        assert!(bodies[0]
            .as_object()
            .unwrap()
            .keys()
            .all(|key| allowed.contains(&key.as_str())));
    }

    #[tokio::test]
    async fn token_counts_are_estimated_only_when_the_engine_reports_none() {
        let (backend, _mock) = serve(Reply::Sse(vec![
            delta("12345678"),
            delta("9"),
            finish("length"),
            DONE.to_string(),
        ]))
        .await;
        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: request().estimate_input_tokens(),
                output_tokens: 3
            }
        );
        assert_eq!(events.last(), Some(&BackendEvent::Finish("length".into())));
    }

    #[tokio::test]
    async fn an_http_200_stream_with_no_completion_marker_fails() {
        let (backend, _mock) = serve(Reply::Sse(vec![delta("abcd"), usage(5, 1)])).await;
        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);
        assert_eq!(events, vec![BackendEvent::delta("abcd")]);

        // An empty body with status 200.
        let (backend, _mock) = serve(Reply::Sse(Vec::new())).await;
        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::RunFailed);
        assert!(events.is_empty());

        // A `finish_reason` with no `[DONE]` completes the stream.
        let (backend, _mock) = serve(Reply::Sse(vec![delta("abcd"), finish("stop")])).await;
        let (result, _) = run(&backend, CancellationToken::new()).await;
        assert_eq!(result.unwrap().output_tokens, 1);
    }

    #[tokio::test]
    async fn the_usage_request_is_an_agent_field() {
        let (backend, mock) = serve(Reply::Sse(vec![DONE.to_string()])).await;
        let backend = backend.with_usage_request(true);
        let (result, _) = run(&backend, CancellationToken::new()).await;
        result.unwrap();
        let bodies = mock.bodies.lock().unwrap();
        assert_eq!(bodies[0]["stream_options"], json!({"include_usage": true}));
    }

    #[tokio::test]
    async fn engine_http_errors_become_typed_reasons() {
        for (status, body, reason) in [
            (404, "model not found", JobFailedReason::ModelNotLoaded),
            (503, "Loading model", JobFailedReason::EngineUnavailable),
            (429, "slow down", JobFailedReason::AtCapacity),
            (
                503,
                "the request queue is full",
                JobFailedReason::AtCapacity,
            ),
            (
                500,
                "CUDA out of memory. Tried to allocate 20.00 MiB",
                JobFailedReason::OutOfMemory,
            ),
            (400, "bad sampler", JobFailedReason::ParametersUnsupported),
            (500, "boom", JobFailedReason::RunFailed),
        ] {
            let (backend, _mock) = serve(Reply::Error(status, body.to_string())).await;
            let (result, events) = run(&backend, CancellationToken::new()).await;
            let error = result.unwrap_err();
            assert_eq!(error.reason, reason, "{status} {body}");
            assert!(
                !error.detail.contains(body),
                "the detail holds no engine body"
            );
            assert!(events.is_empty());
        }
    }

    #[tokio::test]
    async fn an_error_on_the_stream_fails_the_job() {
        let (backend, _mock) = serve(Reply::Sse(vec![
            delta("partial"),
            format!(
                "data: {}\n\n",
                json!({"error": {"message": "out of memory"}})
            ),
        ]))
        .await;
        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(result.unwrap_err().reason, JobFailedReason::OutOfMemory);
        assert_eq!(events, vec![BackendEvent::delta("partial")]);
    }

    #[tokio::test]
    async fn an_engine_that_is_not_listening_is_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let backend = OpenAiHttpBackend::new(&format!("http://{address}")).unwrap();
        let (result, events) = run(&backend, CancellationToken::new()).await;
        assert_eq!(
            result.unwrap_err().reason,
            JobFailedReason::EngineUnavailable
        );
        assert!(events.is_empty());
        assert_eq!(
            backend.list_models().await.unwrap_err().reason,
            JobFailedReason::EngineUnavailable
        );
    }

    #[tokio::test]
    async fn cancel_stops_the_engine_stream_at_once() {
        let (backend, mock) = serve(Reply::SseThenHang(vec![delta("abcd"), delta("efgh")])).await;
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(64);
        let task = {
            let backend = backend.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move { backend.run_chat(request(), tx, cancel).await })
        };

        assert_eq!(rx.recv().await, Some(BackendEvent::delta("abcd")));
        assert_eq!(rx.recv().await, Some(BackendEvent::delta("efgh")));
        cancel.cancel();

        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("run_chat returns soon after cancel")
            .unwrap();
        assert_eq!(
            result.unwrap(),
            BackendUsage {
                input_tokens: request().estimate_input_tokens(),
                output_tokens: 2
            }
        );

        // The engine sees the connection close.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !mock.dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the engine connection closes after cancel");
    }

    #[tokio::test]
    async fn cancel_before_the_request_returns_with_no_output() {
        let (backend, _mock) = serve(Reply::SseThenHang(vec![])).await;
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (result, events) = run(&backend, cancel).await;
        assert_eq!(result.unwrap().output_tokens, 0);
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn the_model_list_is_read_from_the_engine() {
        let (backend, _mock) = serve(Reply::Sse(vec![])).await;
        let models = backend.list_models().await.unwrap();
        assert_eq!(
            models,
            vec![
                ModelSpec {
                    model_id: ModelId::new("test-model").unwrap(),
                    context_window: 8192
                },
                ModelSpec {
                    model_id: ModelId::new("second-model").unwrap(),
                    context_window: DEFAULT_CONTEXT_WINDOW
                },
            ]
        );
    }
}
