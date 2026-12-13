//! The Flotilla provider agent.
//!
//! The agent runs on hardware its owner controls. It drives a local inference engine, opens
//! one outbound WebSocket to a coordinator, runs the chat jobs the coordinator sends, and
//! signs a receipt for each completed job.
//!
//! | module | contents |
//! |---|---|
//! | [`key`] | the provider signing key on disk |
//! | [`backend`] | the engine contract and the driver for OpenAI-compatible HTTP servers |
//! | [`profiler`] | the hardware of the machine and the measured rate of the engine |
//! | [`guardrails`] | the owner's limits and the data-only request filter |
//! | [`attestation`] | the SEV-SNP and NVIDIA confidential-computing evidence of a P1 session |
//! | [`sealed`] | the in-memory HPKE job key and the sealed chunk plaintext of a P1 job |
//! | [`client`] | the coordinator session: registration, heartbeats, jobs, reconnect |
//!
//! The library form lets a program or a test run an agent in-process:
//!
//! ```no_run
//! use std::sync::Arc;
//! use flotilla_agent::{
//!     load_or_generate_key, run_agent, AgentConfig, OpenAiHttpBackend, OwnerPolicy,
//! };
//! use tokio_util::sync::CancellationToken;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let key = Arc::new(load_or_generate_key("provider.key".as_ref())?);
//! let backend = Arc::new(OpenAiHttpBackend::new("http://127.0.0.1:8080")?);
//! // A `ws://` URL is accepted for a loopback host only. Use `wss://` for any other host.
//! let config = AgentConfig::new("ws://127.0.0.1:9000/ws/provider", OwnerPolicy::new(1)?);
//! let shutdown = CancellationToken::new();
//! run_agent(config, key, backend, shutdown).await?;
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attestation;
pub mod backend;
pub mod client;
pub mod guardrails;
pub mod key;
pub mod profiler;
pub mod sealed;

#[cfg(any(test, feature = "test-pki"))]
pub use attestation::TestPkiAttestationSource;
pub use attestation::{
    check_bundle_binding, AttestationSource, AttestationSourceError, DirectoryAttestationSource,
    LinuxSevSnpNvidiaCc,
};

pub use backend::{
    BackendError, BackendEvent, BackendRequest, BackendUsage, ChatMessage, EngineKind,
    EngineKindError, EngineUrlError, InferenceBackend, OpenAiHttpBackend, DEFAULT_CONTEXT_WINDOW,
};
pub use client::{run_agent, run_session, AgentConfig, Backoff, SessionError};
pub use guardrails::{
    parse_job_request, parse_sealed_job_request, JobPermit, OwnerPolicy, PolicyError,
    ScheduleWindow, ALLOWED_REQUEST_FIELDS, MAX_PLAINTEXT_CLASS, MAX_SUPPORTED_CLASS,
};
pub use key::{load_key, load_or_generate_key, KeyFileError};
pub use profiler::{
    detect_hardware, probe_engine_tps, Accelerator, AcceleratorKind, EngineThroughput,
    HardwareProfile, ProbeOutputs, RateEstimate,
};
pub use sealed::{JobKey, SealedChunkPlaintext};
