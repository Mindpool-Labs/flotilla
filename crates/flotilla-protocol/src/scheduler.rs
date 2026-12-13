//! Provider eligibility and ETA scoring.
//!
//! The scheduler is a pure function of what the coordinator knows about each live session. It
//! reads no clock: the age of each session's last heartbeat is an input. It draws no
//! randomness: the tie-band pick takes the random value as an argument.
//!
//! ## Eligibility
//!
//! A session is a candidate only if all of these hold:
//!
//! | rule | why |
//! |---|---|
//! | `accepted_class >= req.privacy_class` | a job never runs below its class |
//! | the session serves `req.model` | |
//! | the provider is not cooling down | after a fault or a hang |
//! | `inflight_jobs < max_concurrency` | the owner's limit |
//! | the provider is not excluded | an earlier attempt of this job failed there |
//!
//! ## ETA
//!
//! ```text
//! run_ms   = input * 1000 / prefill_tps + output * 1000 / decode_tps
//! busy_ms  = run_ms * (max_concurrency + inflight_jobs) / max_concurrency
//! wait_ms  = queue_depth * job_ms / max_concurrency     (job_ms = avg_job_ms or run_ms)
//! eta_ms   = (busy_ms + wait_ms) * (1 + health_penalty), at least 1
//! ```
//!
//! `health_penalty` is in `[0, 1]`. A fresh heartbeat sets it from memory pressure and thermal
//! throttling. A stale heartbeat (older than three intervals) sets it to the neutral midpoint
//! `0.5`, and the measured decode rate is not used. A stale session stays eligible: a provider
//! that is busy streaming may be late with its heartbeat, and its chunks prove it is alive.

use crate::types::{Address, Bytes32, ModelId, PrivacyClass};
use crate::wire::{CapabilityProfile, Heartbeat, ModelSpec};

/// The penalty a session with a stale heartbeat gets: the midpoint of `[0, 1]`.
pub const NEUTRAL_HEALTH_PENALTY: f64 = 0.5;

/// The number of heartbeat intervals after which a heartbeat is stale.
pub const STALE_HEARTBEAT_INTERVALS: u64 = 3;

/// The lowest rate the scheduler assumes, in tokens per second. A reported rate below it, or one
/// that is not finite, counts as this rate.
pub const MIN_RATE_TPS: f64 = 1.0;

/// The width of the tie band, in percent of the lowest ETA.
pub const TIE_BAND_PERCENT: u64 = 10;

/// What the coordinator knows about one live provider session.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderSnapshot {
    /// The provider account.
    pub provider: Address,
    /// The session identifier.
    pub session_id: Bytes32,
    /// The highest class the coordinator accepted for this session.
    pub accepted_class: PrivacyClass,
    /// The models the session serves.
    pub models: Vec<ModelSpec>,
    /// The provider's reported hardware.
    pub profile: CapabilityProfile,
    /// The last heartbeat. Before the first one, the coordinator passes the default.
    pub heartbeat: Heartbeat,
    /// Seconds since the last heartbeat (or since registration, before the first one).
    pub last_heartbeat_age_secs: u64,
    /// The heartbeat interval the coordinator set for this session, in seconds.
    pub heartbeat_interval_secs: u64,
    /// Whether the provider is cooling down after a fault or a hang.
    pub cooldown_active: bool,
    /// The provider's mean job duration over recent jobs, in milliseconds, if known.
    pub avg_job_ms: Option<u64>,
}

/// The job to place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRequest {
    /// The model to run.
    pub model: ModelId,
    /// The job's privacy class.
    pub privacy_class: PrivacyClass,
    /// The estimated prompt tokens.
    pub est_input_tokens: u64,
    /// The estimated generated tokens.
    pub est_output_tokens: u64,
}

/// An eligible session and its estimated time to finish the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoredCandidate {
    /// The provider account.
    pub provider: Address,
    /// The session identifier.
    pub session_id: Bytes32,
    /// The estimated time to finish the job, in milliseconds. Never 0.
    pub eta_ms: u64,
    /// Whether the session's last heartbeat is stale.
    pub stale: bool,
}

/// Whether a heartbeat of this age is stale for this interval.
pub fn is_stale(last_heartbeat_age_secs: u64, heartbeat_interval_secs: u64) -> bool {
    last_heartbeat_age_secs > heartbeat_interval_secs.saturating_mul(STALE_HEARTBEAT_INTERVALS)
}

/// Whether the session may take the job, before any exclusion.
pub fn is_eligible(snapshot: &ProviderSnapshot, req: &ScheduleRequest) -> bool {
    snapshot.accepted_class >= req.privacy_class
        && snapshot.models.iter().any(|m| m.model_id == req.model)
        && !snapshot.cooldown_active
        && snapshot.heartbeat.inflight_jobs < snapshot.profile.max_concurrency
}

/// The health penalty in `[0, 1]` for a session.
pub fn health_penalty(snapshot: &ProviderSnapshot) -> f64 {
    if is_stale(
        snapshot.last_heartbeat_age_secs,
        snapshot.heartbeat_interval_secs,
    ) {
        return NEUTRAL_HEALTH_PENALTY;
    }
    let memory = f64::from(snapshot.heartbeat.memory_pressure_pct.min(100)) / 100.0 * 0.5;
    let thermal = if snapshot.heartbeat.thermal_throttled {
        0.5
    } else {
        0.0
    };
    (memory + thermal).clamp(0.0, 1.0)
}

/// The estimated time for the session to finish the job, in milliseconds. Never 0.
pub fn eta_ms(snapshot: &ProviderSnapshot, req: &ScheduleRequest) -> u64 {
    let stale = is_stale(
        snapshot.last_heartbeat_age_secs,
        snapshot.heartbeat_interval_secs,
    );
    let prefill = rate(snapshot.profile.est_prefill_tps);
    let decode = match snapshot.heartbeat.observed_decode_tps {
        Some(observed) if !stale && observed.is_finite() && observed > 0.0 => observed,
        _ => rate(snapshot.profile.est_decode_tps),
    };
    let run_ms = req.est_input_tokens as f64 * 1000.0 / prefill
        + req.est_output_tokens as f64 * 1000.0 / decode;

    let slots = f64::from(snapshot.profile.max_concurrency.max(1));
    let inflight = f64::from(snapshot.heartbeat.inflight_jobs);
    let busy_ms = run_ms * (slots + inflight) / slots;
    let job_ms = snapshot.avg_job_ms.map_or(run_ms, |ms| ms as f64);
    let wait_ms = f64::from(snapshot.heartbeat.queue_depth) * job_ms / slots;

    let eta = ((busy_ms + wait_ms) * (1.0 + health_penalty(snapshot))).ceil();
    if eta.is_nan() || eta < 1.0 {
        1
    } else if eta >= u64::MAX as f64 {
        u64::MAX
    } else {
        eta as u64
    }
}

fn rate(reported: f64) -> f64 {
    if reported.is_finite() && reported > 0.0 {
        reported.max(MIN_RATE_TPS)
    } else {
        MIN_RATE_TPS
    }
}

/// The eligible sessions for a job, scored and sorted by ascending ETA.
///
/// Sessions of providers in `exclude_providers` are left out. Ties in ETA sort by provider
/// address and then session identifier, so the order is deterministic.
pub fn select_candidates(
    providers: &[ProviderSnapshot],
    req: &ScheduleRequest,
    exclude_providers: &[Address],
) -> Vec<ScoredCandidate> {
    let mut out: Vec<ScoredCandidate> = providers
        .iter()
        .filter(|p| !exclude_providers.contains(&p.provider))
        .filter(|p| is_eligible(p, req))
        .map(|p| ScoredCandidate {
            provider: p.provider,
            session_id: p.session_id,
            eta_ms: eta_ms(p, req),
            stale: is_stale(p.last_heartbeat_age_secs, p.heartbeat_interval_secs),
        })
        .collect();
    out.sort_by(|a, b| {
        a.eta_ms
            .cmp(&b.eta_ms)
            .then_with(|| a.provider.cmp(&b.provider))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    out
}

/// Picks one candidate uniformly among those within [`TIE_BAND_PERCENT`] of the lowest ETA.
///
/// The candidates need not be sorted. The band keeps their order, and `random_u64` selects by
/// remainder, so the same inputs always pick the same candidate. The remainder's bias is at
/// most `band / 2^64`, which is negligible for any real band.
pub fn pick_within_tie_band(
    candidates: &[ScoredCandidate],
    random_u64: u64,
) -> Option<&ScoredCandidate> {
    let lowest = u128::from(candidates.iter().map(|c| c.eta_ms).min()?);
    let limit = lowest * u128::from(100 + TIE_BAND_PERCENT);
    let band: Vec<&ScoredCandidate> = candidates
        .iter()
        .filter(|c| u128::from(c.eta_ms) * 100 <= limit)
        .collect();
    let index = (random_u64 % band.len() as u64) as usize;
    band.get(index).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(id: &str) -> ModelId {
        ModelId::new(id).unwrap()
    }

    fn snapshot(tag: u8) -> ProviderSnapshot {
        ProviderSnapshot {
            provider: [tag; 20],
            session_id: [tag; 32],
            accepted_class: PrivacyClass::P0,
            models: vec![ModelSpec {
                model_id: model("m"),
                context_window: 8192,
            }],
            profile: CapabilityProfile {
                max_concurrency: 2,
                vram_mb: 16_384,
                est_prefill_tps: 1000.0,
                est_decode_tps: 50.0,
            },
            heartbeat: Heartbeat::default(),
            last_heartbeat_age_secs: 1,
            heartbeat_interval_secs: 10,
            cooldown_active: false,
            avg_job_ms: None,
        }
    }

    fn request() -> ScheduleRequest {
        ScheduleRequest {
            model: model("m"),
            privacy_class: PrivacyClass::P0,
            est_input_tokens: 1000,
            est_output_tokens: 100,
        }
    }

    #[test]
    fn eligibility_filters_class_model_cooldown_and_capacity() {
        let req = request();
        assert!(is_eligible(&snapshot(1), &req));

        let p1_req = ScheduleRequest {
            privacy_class: PrivacyClass::P1,
            ..request()
        };
        assert!(
            !is_eligible(&snapshot(1), &p1_req),
            "a P0 session never takes a P1 job"
        );
        let p1 = ProviderSnapshot {
            accepted_class: PrivacyClass::P1,
            ..snapshot(1)
        };
        assert!(is_eligible(&p1, &p1_req));
        assert!(is_eligible(&p1, &req), "a P1 session may take a P0 job");

        let other_model = ScheduleRequest {
            model: model("other"),
            ..request()
        };
        assert!(!is_eligible(&snapshot(1), &other_model));

        let cooling = ProviderSnapshot {
            cooldown_active: true,
            ..snapshot(1)
        };
        assert!(!is_eligible(&cooling, &req));

        let mut full = snapshot(1);
        full.heartbeat.inflight_jobs = 2;
        assert!(!is_eligible(&full, &req));
        full.heartbeat.inflight_jobs = 1;
        assert!(is_eligible(&full, &req));

        let mut zero = snapshot(1);
        zero.profile.max_concurrency = 0;
        assert!(!is_eligible(&zero, &req));
    }

    #[test]
    fn select_candidates_excludes_and_sorts_by_eta() {
        let fast = ProviderSnapshot {
            profile: CapabilityProfile {
                est_decode_tps: 200.0,
                ..snapshot(3).profile
            },
            ..snapshot(3)
        };
        let slow = snapshot(1);
        let mut busy = snapshot(2);
        busy.heartbeat.queue_depth = 5;
        let cooling = ProviderSnapshot {
            cooldown_active: true,
            ..snapshot(4)
        };
        let all = vec![slow.clone(), busy.clone(), fast.clone(), cooling];

        let got = select_candidates(&all, &request(), &[]);
        let order: Vec<Address> = got.iter().map(|c| c.provider).collect();
        assert_eq!(order, vec![fast.provider, slow.provider, busy.provider]);
        assert!(got.windows(2).all(|w| w[0].eta_ms <= w[1].eta_ms));

        let got = select_candidates(&all, &request(), &[fast.provider]);
        let order: Vec<Address> = got.iter().map(|c| c.provider).collect();
        assert_eq!(order, vec![slow.provider, busy.provider]);

        assert!(select_candidates(&[], &request(), &[]).is_empty());
    }

    #[test]
    fn equal_etas_sort_by_provider_then_session() {
        let a = snapshot(2);
        let mut b = snapshot(2);
        b.session_id = [1; 32];
        let c = snapshot(1);
        let got = select_candidates(&[a.clone(), b.clone(), c.clone()], &request(), &[]);
        assert!(got.iter().all(|x| x.eta_ms == got[0].eta_ms));
        assert_eq!(
            got.iter()
                .map(|x| (x.provider, x.session_id))
                .collect::<Vec<_>>(),
            vec![
                (c.provider, c.session_id),
                (b.provider, b.session_id),
                (a.provider, a.session_id)
            ]
        );
    }

    #[test]
    fn the_eta_follows_the_formula() {
        // run = 1000 * 1000 / 1000 + 100 * 1000 / 50 = 1000 + 2000 = 3000 ms.
        let s = snapshot(1);
        assert_eq!(health_penalty(&s), 0.0);
        assert_eq!(eta_ms(&s, &request()), 3000);

        // One job in flight of two slots: busy = 3000 * 3 / 2 = 4500.
        let mut s = snapshot(1);
        s.heartbeat.inflight_jobs = 1;
        assert_eq!(eta_ms(&s, &request()), 4500);

        // Four queued jobs of 1000 ms on two slots: wait = 2000.
        let mut s = snapshot(1);
        s.heartbeat.queue_depth = 4;
        s.avg_job_ms = Some(1000);
        assert_eq!(eta_ms(&s, &request()), 5000);

        // Full memory pressure is a 0.5 penalty; thermal throttling adds 0.5.
        let mut s = snapshot(1);
        s.heartbeat.memory_pressure_pct = 100;
        assert_eq!(eta_ms(&s, &request()), 4500);
        s.heartbeat.thermal_throttled = true;
        assert_eq!(health_penalty(&s), 1.0);
        assert_eq!(eta_ms(&s, &request()), 6000);

        // A fresh measured decode rate replaces the estimate.
        let mut s = snapshot(1);
        s.heartbeat.observed_decode_tps = Some(100.0);
        assert_eq!(eta_ms(&s, &request()), 2000);
    }

    #[test]
    fn a_stale_heartbeat_gets_the_neutral_penalty_and_stays_eligible() {
        assert!(!is_stale(30, 10));
        assert!(is_stale(31, 10));
        assert!(is_stale(1, 0));
        assert!(!is_stale(u64::MAX, u64::MAX));

        let mut stale = snapshot(1);
        stale.last_heartbeat_age_secs = 31;
        assert_eq!(health_penalty(&stale), NEUTRAL_HEALTH_PENALTY);
        assert_eq!(eta_ms(&stale, &request()), 4500);
        let got = select_candidates(&[stale.clone()], &request(), &[]);
        assert_eq!(got.len(), 1, "a stale session is never excluded");
        assert!(got[0].stale);

        // A stale report of perfect health does not score as perfect health.
        let fresh = snapshot(2);
        assert!(eta_ms(&stale, &request()) > eta_ms(&fresh, &request()));

        // A stale report of poor health is not held against the session either.
        let mut sick = stale.clone();
        sick.heartbeat.memory_pressure_pct = 100;
        sick.heartbeat.thermal_throttled = true;
        assert_eq!(health_penalty(&sick), NEUTRAL_HEALTH_PENALTY);

        // A stale measured decode rate is not trusted.
        let mut stale_rate = stale;
        stale_rate.heartbeat.observed_decode_tps = Some(10_000.0);
        assert_eq!(eta_ms(&stale_rate, &request()), 4500);
    }

    #[test]
    fn broken_rates_never_divide_by_zero_and_the_eta_is_never_zero() {
        let mut s = snapshot(1);
        s.profile.est_prefill_tps = 0.0;
        s.profile.est_decode_tps = f64::NAN;
        s.heartbeat.observed_decode_tps = Some(-5.0);
        let eta = eta_ms(&s, &request());
        assert_eq!(eta, 1_100_000);

        let empty = ScheduleRequest {
            est_input_tokens: 0,
            est_output_tokens: 0,
            ..request()
        };
        assert_eq!(eta_ms(&snapshot(1), &empty), 1);

        let huge = ScheduleRequest {
            est_input_tokens: u64::MAX,
            est_output_tokens: u64::MAX,
            ..request()
        };
        assert_eq!(eta_ms(&s, &huge), u64::MAX);
    }

    fn cand(tag: u8, eta_ms: u64) -> ScoredCandidate {
        ScoredCandidate {
            provider: [tag; 20],
            session_id: [tag; 32],
            eta_ms,
            stale: false,
        }
    }

    #[test]
    fn the_tie_band_is_ten_percent_of_the_lowest_eta() {
        assert!(pick_within_tie_band(&[], 7).is_none());

        let cands = [cand(1, 1000), cand(2, 1100), cand(3, 1101), cand(4, 1050)];
        let mut seen = std::collections::BTreeSet::new();
        for r in 0..64u64 {
            seen.insert(pick_within_tie_band(&cands, r).unwrap().provider[0]);
        }
        assert_eq!(seen, [1u8, 2, 4].into_iter().collect());

        // Uniform: each band member is picked once per full cycle of the random value.
        let mut counts = [0usize; 5];
        for r in 0..300u64 {
            counts[pick_within_tie_band(&cands, r).unwrap().provider[0] as usize] += 1;
        }
        assert_eq!(counts, [0, 100, 100, 0, 100]);

        // The same random value always picks the same candidate.
        assert_eq!(
            pick_within_tie_band(&cands, u64::MAX),
            pick_within_tie_band(&cands, u64::MAX)
        );
    }

    #[test]
    fn the_tie_band_handles_a_single_candidate_and_extreme_etas() {
        let one = [cand(9, 5)];
        for r in [0, 1, u64::MAX] {
            assert_eq!(pick_within_tie_band(&one, r).unwrap().provider, [9; 20]);
        }
        let big = [cand(1, u64::MAX), cand(2, u64::MAX - 1)];
        let mut seen = std::collections::BTreeSet::new();
        for r in 0..4 {
            seen.insert(pick_within_tie_band(&big, r).unwrap().provider[0]);
        }
        assert_eq!(seen.len(), 2);
        let tiny = [cand(1, 1), cand(2, 2)];
        for r in 0..4 {
            assert_eq!(pick_within_tie_band(&tiny, r).unwrap().provider, [1; 20]);
        }
    }
}
