//! Flotilla verifiable bounties: a standalone coordinator for sponsor-funded, verifier-graded
//! technical tasks, settled through the bounty vault's cumulative USDC payout root.
//!
//! | module | contents |
//! |---|---|
//! | [`service`] | the atomic SQLite ledger: campaigns, deposits, tasks, leases, awards, epochs |
//! | [`verifier`] | the host-measured verifier harness and a deterministic test verifier |
//! | [`bundler`] | the epoch bundle schema, the epoch tree, and the deferred holdback replay |
//! | [`request`] | signed sponsor and contributor requests |
//! | [`api`] | the HTTP request and response bodies |
//! | [`http`] | the HTTP router |
//!
//! The crate shares no code with the inference coordinator or the provider agent.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod bundler;
pub mod http;
pub mod request;
pub mod serde_util;
pub mod service;
pub mod verifier;

pub use bundler::{
    replay_payouts, EpochRecords, ForfeitLine, Manifest, PayoutProofEntry, PayoutProofs,
    ReceiptLine, RefundLine,
};
pub use service::{
    BountyConfig, BountyService, Clock, ManualClock, ServiceError, ServiceParts, SystemClock,
};
pub use verifier::{
    IsolatedProcessVerifier, MockVerifier, VerificationOutcome, VerificationRequest, VerifierError,
    VerifierRunner,
};
