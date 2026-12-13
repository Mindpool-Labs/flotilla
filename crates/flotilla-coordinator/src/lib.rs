//! The Flotilla coordinator: an OpenAI-compatible HTTP API in front of a hub of provider
//! WebSocket sessions, with a SQLite credits ledger.
//!
//! ```text
//! consumer --HTTP/SSE--> api --schedule--> hub --WebSocket--> provider
//!                         |                  <-- chunks, signed receipt
//!                         +--countersign, record--> ledger_store (SQLite)
//! ```
//!
//! | module | contents |
//! |---|---|
//! | [`api`] | `/healthz`, `/v1/models`, `/v1/receipts/{job_hash}`, `/v1/epochs/{epoch}`, `/v1/chat/completions`, `/v1/batches`, `/v1/canaries` |
//! | [`sealed`] | the P1 relay: `/v1/sealed/providers` and `/v1/sealed/chat/completions` |
//! | [`hub`] | provider registration, P1 attestation admission, live sessions, in-flight jobs and their rules |
//! | [`ledger_store`] | API keys, recorded receipts, provider balances, holdback lots, canary audits, batches and epoch summaries |
//! | [`batches`] | the `/v1/batches` lane: submission, owner-only reads, cancel, and the background worker |
//! | [`canary`] | the spot-checker: canary jobs, verdicts, holdback forfeiture and quarantine |
//! | [`bundler`] | the epoch bundle: receipts, manifest and cumulative payout proofs, as files |
//! | [`key`] | the coordinator's key file |
//!
//! Integration tests start a whole coordinator on an ephemeral port:
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use flotilla_coordinator::{run_server, CoordinatorConfig, CoordinatorState};
//! use flotilla_coordinator::ledger_store::LedgerStore;
//! # let key = flotilla_protocol::SigningKey::from_bytes(&[1; 32])?;
//! let state = CoordinatorState::new(CoordinatorConfig::default(), key, LedgerStore::open_in_memory()?)?;
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
//! tokio::spawn(run_server(listener, state, std::future::pending()));
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod batches;
pub mod bundler;
pub mod canary;
pub mod hub;
pub mod key;
pub mod ledger_store;
pub mod sealed;

#[cfg(test)]
mod inprocess_batch_canary_tests;
#[cfg(test)]
mod inprocess_sealed_tests;
#[cfg(test)]
mod inprocess_tests;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flotilla_protocol::ledger::{ModelPrice, BPS_DENOMINATOR};
use flotilla_protocol::{
    Address, AttestationPolicy, Eip712Domain, ModelId, PrivacyClass, SigningKey,
};

use crate::hub::Hub;
use crate::ledger_store::{LedgerStore, DEFAULT_HOLDBACK_WINDOW_SECS, MAX_HOLDBACK_WINDOW_SECS};

/// The highest privacy class this coordinator can accept for any session or job.
///
/// P1 needs a hardware attestation policy ([`CoordinatorConfig::attestation_policy`]). Without
/// one, the ceiling is P0: a configuration with a higher ceiling is refused, and a session that
/// claims P1 is accepted at P0. P1 jobs run only through the sealed relay ([`sealed`]).
pub const MAX_SUPPORTED_CLASS: PrivacyClass = PrivacyClass::P1;

/// The highest privacy class of a job whose prompt the coordinator sees in plaintext.
///
/// `/v1/chat/completions`, `/v1/batches` and canaries dispatch plaintext prompts, so they run at
/// P0 only. A P1 job is sealed by the consumer and goes through [`sealed`].
pub const MAX_PLAINTEXT_CLASS: PrivacyClass = PrivacyClass::P0;

/// Everything a coordinator is configured with.
#[derive(Debug, Clone)]
pub struct CoordinatorConfig {
    /// The EIP-712 chain identifier.
    pub chain_id: u64,
    /// The EIP-712 verifying contract.
    pub verifying_contract: Address,
    /// The coordinator fee, in basis points of each job's amount.
    pub fee_bps: u64,
    /// The account that earns the coordinator fee in the cumulative payout tree. The zero
    /// address earns nothing: fees then stay out of the tree.
    pub fee_address: Address,
    /// The provider holdback, in basis points of each job's credit after the fee.
    pub holdback_bps: u64,
    /// How long each receipt's holdback stays locked before it can be released, in seconds.
    /// Seven days by default.
    pub holdback_window_secs: u64,
    /// The price of each model the coordinator serves. A model with no price is refused.
    pub prices: Vec<ModelPrice>,
    /// The highest class the coordinator accepts for any session. At most
    /// [`MAX_SUPPORTED_CLASS`]; P1 needs an [`Self::attestation_policy`].
    pub max_accepted_class: PrivacyClass,
    /// The hardware attestation policy a P1 provider must meet. When it is set, every P1
    /// `register` must carry an attestation that verifies under it, or the session is refused.
    /// When it is not set, a P1 claim is accepted at P0.
    pub attestation_policy: Option<AttestationPolicy>,
    /// The heartbeat interval the coordinator sets for each session, in seconds.
    pub heartbeat_interval_secs: u64,
    /// How long a server nonce stays good for one `register`.
    pub nonce_ttl: Duration,
    /// How long a session may send no frame at all before the coordinator closes it.
    pub session_idle_timeout: Duration,
    /// How long a job may wait for its first chunk.
    pub prefill_timeout: Duration,
    /// How long a job may wait between two chunks.
    pub inter_chunk_timeout: Duration,
    /// How long the coordinator waits for a provider to end a cancelled job.
    pub cancel_grace: Duration,
    /// How long a provider cools down after a fault or a hang.
    pub fault_cooldown: Duration,
    /// The most dispatch attempts for one request. At most 3.
    pub max_attempts: u32,
    /// The length of a settlement epoch, in seconds.
    pub epoch_length_secs: u64,
    /// The largest request body, in bytes.
    pub max_request_bytes: usize,
    /// The most completion bytes one job may stream. A job that streams more is cancelled and
    /// fails with `502`.
    pub max_response_bytes: usize,
    /// The completion length the scheduler assumes when a request sets no `max_tokens`.
    pub default_output_tokens_estimate: u64,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            chain_id: 137,
            verifying_contract: [0u8; 20],
            fee_bps: 0,
            fee_address: [0u8; 20],
            holdback_bps: 0,
            holdback_window_secs: DEFAULT_HOLDBACK_WINDOW_SECS,
            prices: Vec::new(),
            max_accepted_class: PrivacyClass::P0,
            attestation_policy: None,
            heartbeat_interval_secs: 10,
            nonce_ttl: Duration::from_secs(30),
            session_idle_timeout: Duration::from_secs(60),
            prefill_timeout: Duration::from_secs(120),
            inter_chunk_timeout: Duration::from_secs(30),
            cancel_grace: Duration::from_secs(10),
            fault_cooldown: Duration::from_secs(15),
            max_attempts: 3,
            epoch_length_secs: 3600,
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
            default_output_tokens_estimate: 256,
        }
    }
}

impl CoordinatorConfig {
    /// The highest class a session may be accepted at: [`Self::max_accepted_class`] when an
    /// attestation policy is set, and P0 otherwise.
    pub fn session_class_ceiling(&self) -> PrivacyClass {
        if self.attestation_policy.is_some() {
            self.max_accepted_class.min(MAX_SUPPORTED_CLASS)
        } else {
            PrivacyClass::P0
        }
    }

    /// The EIP-712 domain every signature is over.
    pub fn domain(&self) -> Eip712Domain {
        Eip712Domain {
            chain_id: self.chain_id,
            verifying_contract: self.verifying_contract,
        }
    }

    /// Checks the configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.fee_bps > BPS_DENOMINATOR {
            return Err(ConfigError::Invalid("fee_bps must be at most 10000"));
        }
        if self.holdback_bps > BPS_DENOMINATOR {
            return Err(ConfigError::Invalid("holdback_bps must be at most 10000"));
        }
        if self.holdback_window_secs > MAX_HOLDBACK_WINDOW_SECS {
            return Err(ConfigError::Invalid(
                "holdback_window_secs must be at most one hundred years",
            ));
        }
        if self.max_accepted_class > MAX_SUPPORTED_CLASS {
            return Err(ConfigError::Invalid(
                "max_accepted_class is above the highest supported class",
            ));
        }
        if self.max_accepted_class > PrivacyClass::P0 && self.attestation_policy.is_none() {
            return Err(ConfigError::Invalid(
                "max_accepted_class p1 needs an attestation policy",
            ));
        }
        if let Some(policy) = &self.attestation_policy {
            policy
                .check()
                .map_err(|_| ConfigError::Invalid("the attestation policy has an empty list"))?;
        }
        if self.max_response_bytes == 0 {
            return Err(ConfigError::Invalid("max_response_bytes must not be zero"));
        }
        if !(1..=3).contains(&self.max_attempts) {
            return Err(ConfigError::Invalid("max_attempts must be 1, 2 or 3"));
        }
        if self.heartbeat_interval_secs == 0 || self.epoch_length_secs == 0 {
            return Err(ConfigError::Invalid(
                "the heartbeat interval and the epoch length must not be zero",
            ));
        }
        let timeouts = [
            self.nonce_ttl,
            self.session_idle_timeout,
            self.prefill_timeout,
            self.inter_chunk_timeout,
            self.cancel_grace,
        ];
        if timeouts.iter().any(Duration::is_zero) {
            return Err(ConfigError::Invalid("timeouts must not be zero"));
        }
        let mut seen = std::collections::HashSet::new();
        if !self.prices.iter().all(|p| seen.insert(&p.model_id)) {
            return Err(ConfigError::Invalid("a model is priced twice"));
        }
        Ok(())
    }
}

/// A configuration the coordinator cannot run with.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A value is out of range.
    #[error("invalid configuration: {0}")]
    Invalid(&'static str),
}

struct StateInner {
    config: CoordinatorConfig,
    key: Arc<SigningKey>,
    ledger: Arc<LedgerStore>,
    hub: Arc<Hub>,
    prices: BTreeMap<ModelId, ModelPrice>,
    batch_wake: Arc<tokio::sync::Notify>,
}

/// The shared state of a running coordinator. Cheap to clone.
#[derive(Clone)]
pub struct CoordinatorState {
    inner: Arc<StateInner>,
}

impl std::fmt::Debug for CoordinatorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatorState")
            .field("coordinator", &hex::encode(self.coordinator_address()))
            .finish_non_exhaustive()
    }
}

impl CoordinatorState {
    /// Builds the state from a checked configuration, the coordinator key and the ledger.
    pub fn new(
        config: CoordinatorConfig,
        key: SigningKey,
        ledger: LedgerStore,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        let mut ledger = ledger;
        ledger
            .set_holdback_window_secs(config.holdback_window_secs)
            .map_err(|_| ConfigError::Invalid("holdback_window_secs is out of range"))?;
        let key = Arc::new(key);
        let hub = Arc::new(Hub::new(&config, Arc::clone(&key)));
        let prices = config
            .prices
            .iter()
            .map(|p| (p.model_id.clone(), p.clone()))
            .collect();
        Ok(Self {
            inner: Arc::new(StateInner {
                config,
                key,
                ledger: Arc::new(ledger),
                hub,
                prices,
                batch_wake: Arc::new(tokio::sync::Notify::new()),
            }),
        })
    }

    /// Wakes the batch worker: a batch was stored, or a batch item ended.
    pub(crate) fn batch_wake(&self) -> &Arc<tokio::sync::Notify> {
        &self.inner.batch_wake
    }

    /// The configuration.
    pub fn config(&self) -> &CoordinatorConfig {
        &self.inner.config
    }

    /// The coordinator's account.
    pub fn coordinator_address(&self) -> Address {
        self.inner.key.address()
    }

    /// The EIP-712 domain every signature is over.
    pub fn domain(&self) -> Eip712Domain {
        self.inner.config.domain()
    }

    /// The ledger.
    pub fn ledger(&self) -> &Arc<LedgerStore> {
        &self.inner.ledger
    }

    /// The provider hub.
    pub fn hub(&self) -> &Arc<Hub> {
        &self.inner.hub
    }

    /// The price of a model, if it is priced.
    pub fn price(&self, model: &ModelId) -> Option<&ModelPrice> {
        self.inner.prices.get(model)
    }

    /// Every priced model, sorted by identifier.
    pub fn prices(&self) -> impl Iterator<Item = &ModelPrice> {
        self.inner.prices.values()
    }

    pub(crate) fn key(&self) -> &SigningKey {
        &self.inner.key
    }
}

/// The coordinator's HTTP and WebSocket routes.
pub fn build_router(state: CoordinatorState) -> axum::Router {
    api::router(state)
}

/// Serves the coordinator on `listener` until `shutdown` completes.
pub async fn run_server<F>(
    listener: tokio::net::TcpListener,
    state: CoordinatorState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown)
        .await
}

/// Starts a task that releases matured holdback lots every `interval`, at once and then
/// periodically. The task runs until the runtime stops or the handle is aborted.
pub fn spawn_holdback_releaser(
    state: CoordinatorState,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval.max(Duration::from_secs(1)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let ledger = Arc::clone(state.ledger());
            match tokio::task::spawn_blocking(move || ledger.release_matured_holdbacks(unix_now()))
                .await
            {
                Ok(Ok(r)) if r.lots > 0 => tracing::info!(
                    lots = r.lots,
                    released_micro_usd = r.released_micro_usd,
                    "released matured holdback"
                ),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::error!(error = %e, "could not release matured holdback"),
                Err(e) => tracing::error!(error = %e, "the ledger task failed"),
            }
        }
    })
}

/// The current time in Unix seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_configuration_is_valid() {
        CoordinatorConfig::default().validate().unwrap();
    }

    #[test]
    fn refuses_out_of_range_values() {
        let bad = [
            CoordinatorConfig {
                fee_bps: 10_001,
                ..Default::default()
            },
            CoordinatorConfig {
                holdback_bps: 10_001,
                ..Default::default()
            },
            CoordinatorConfig {
                max_attempts: 4,
                ..Default::default()
            },
            CoordinatorConfig {
                max_attempts: 0,
                ..Default::default()
            },
            CoordinatorConfig {
                heartbeat_interval_secs: 0,
                ..Default::default()
            },
            CoordinatorConfig {
                prefill_timeout: Duration::ZERO,
                ..Default::default()
            },
            CoordinatorConfig {
                max_response_bytes: 0,
                ..Default::default()
            },
            CoordinatorConfig {
                holdback_window_secs: MAX_HOLDBACK_WINDOW_SECS + 1,
                ..Default::default()
            },
        ];
        for config in bad {
            assert!(config.validate().is_err(), "{config:?}");
        }
    }

    #[test]
    fn refuses_a_class_ceiling_above_p0() {
        let config = CoordinatorConfig {
            max_accepted_class: PrivacyClass::P1,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let key = SigningKey::from_bytes(&[1; 32]).unwrap();
        let ledger = LedgerStore::open_in_memory().unwrap();
        assert!(CoordinatorState::new(config, key, ledger).is_err());
    }

    fn test_policy() -> AttestationPolicy {
        let now = unix_now();
        flotilla_protocol::attestation::test_pki::TestAttestation::new(
            flotilla_protocol::P1Binding {
                xwing_pubkey_hash: None,
                provider: [1; 20],
                hpke_pubkey: [2; 32],
                session_id: [3; 32],
                session_nonce: [4; 32],
            },
            now,
        )
        .policy
    }

    #[test]
    fn a_p1_ceiling_with_an_attestation_policy_is_valid() {
        let config = CoordinatorConfig {
            max_accepted_class: PrivacyClass::P1,
            attestation_policy: Some(test_policy()),
            ..Default::default()
        };
        config.validate().unwrap();
        assert_eq!(config.session_class_ceiling(), PrivacyClass::P1);
        let key = SigningKey::from_bytes(&[1; 32]).unwrap();
        let ledger = LedgerStore::open_in_memory().unwrap();
        assert!(CoordinatorState::new(config, key, ledger).is_ok());
    }

    #[test]
    fn the_session_ceiling_is_p0_without_a_policy() {
        let mut config = CoordinatorConfig {
            max_accepted_class: PrivacyClass::P1,
            ..Default::default()
        };
        assert_eq!(config.session_class_ceiling(), PrivacyClass::P0);
        config.max_accepted_class = PrivacyClass::P0;
        config.attestation_policy = Some(test_policy());
        config.validate().unwrap();
        assert_eq!(config.session_class_ceiling(), PrivacyClass::P0);
    }

    #[test]
    fn refuses_an_attestation_policy_with_an_empty_list() {
        let mut policy = test_policy();
        policy.allowed_sev_measurements.clear();
        let config = CoordinatorConfig {
            max_accepted_class: PrivacyClass::P1,
            attestation_policy: Some(policy),
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn the_default_holdback_window_is_seven_days_and_reaches_the_ledger() {
        assert_eq!(CoordinatorConfig::default().holdback_window_secs, 604_800);
        let config = CoordinatorConfig {
            holdback_window_secs: 60,
            ..Default::default()
        };
        let key = SigningKey::from_bytes(&[1; 32]).unwrap();
        let state =
            CoordinatorState::new(config, key, LedgerStore::open_in_memory().unwrap()).unwrap();
        assert_eq!(state.ledger().holdback_window_secs(), 60);
    }

    #[test]
    fn the_default_fee_address_is_the_zero_address() {
        assert_eq!(CoordinatorConfig::default().fee_address, [0u8; 20]);
    }

    #[test]
    fn the_default_response_cap_is_four_mebibytes() {
        assert_eq!(
            CoordinatorConfig::default().max_response_bytes,
            4 * 1024 * 1024
        );
    }

    #[test]
    fn refuses_a_model_priced_twice() {
        let price = ModelPrice {
            model_id: ModelId::new("m").unwrap(),
            input_micro_usd_per_million: 1,
            output_micro_usd_per_million: 1,
        };
        let config = CoordinatorConfig {
            prices: vec![price.clone(), price],
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }
}
