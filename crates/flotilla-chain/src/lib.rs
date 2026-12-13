//! Flotilla EVM settlement client, streaming bundle verifier, and guardian watcher.
//!
//! | module | contents |
//! |---|---|
//! | [`abi`] | compile-time ABI bindings for the settlement contract and the ERC-20 token |
//! | [`key`] | the private key file loader for signing accounts |
//! | [`client`] | the JSON-RPC settlement client and the [`SettlementChain`] trait |
//! | [`bundle`] | the streaming verifier for published epoch bundles |
//! | [`watcher`] | the credential-free guardian watcher and its checkpoint |
//! | [`lane`] | the settlement lanes and their signing domains |
//! | [`bounty_bundle`] | the streaming verifier for published bounty epoch bundles |
//! | [`bounty_watcher`] | the credential-free guardian watcher for the bounty lane |
//!
//! Every chain operation goes through native JSON-RPC calls with ABI types checked at compile
//! time. No step starts a subprocess.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod abi;
pub mod bounty_bundle;
pub mod bounty_watcher;
pub mod bundle;
pub mod client;
pub mod key;
pub mod lane;
mod util;
pub mod watcher;

#[cfg(test)]
pub(crate) mod testutil;

pub use abi::{FlotillaBountySettlement, FlotillaSettlement, IERC20};
pub use bounty_bundle::{
    check_bounty_publication, find_bounty_receipt, recompute_bounty, BountyBundleError,
    BountyInclusion, BountyParams, BountyPolicy, BountyRecomputed,
};
pub use bounty_watcher::{BountyWatchConfig, BountyWatcher};
pub use bundle::{
    check_publication, find_receipt, recompute, verify_bundle, BundleError, EpochSummary, Manifest,
    ModelRate, PayoutProofEntry, PayoutProofs, PricingError, PricingPolicy, ProofsIssue,
    ReceiptInclusion, ReceiptLine, Recomputed, VerifyParams, MAX_LINE_BYTES,
};
pub use client::{
    scan_posted_roots, verify_chunk_logs, BlockRef, BountyChain, CampaignFundedLog, ChainError,
    EpochAnchorView, FundOutcome, PendingRootView, PostedRootLog, SettlementChain,
    SettlementClient, TxOutcome,
};
pub use key::{load_secret_key, load_signer, KeyFileError, SecretKey};
pub use lane::{ensure_lane, Lane, LaneError};
pub use watcher::{
    Checkpoint, PendingRootReport, PostedRootReport, VetoWindow, WatchConfig, WatchError,
    WatchFinding, WatchReport, Watcher, DEFAULT_CHUNK_SIZE,
};
