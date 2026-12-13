//! Deterministic canary and logprob spot-check verification.
//!
//! Coordinators periodically send deterministic spot-check prompts to online providers and
//! compare the returned text and token log-probabilities against a trusted reference. All checks
//! in this module are pure and perform no I/O.

use serde::{Deserialize, Serialize};

use crate::types::ModelId;

/// The most top-k alternative log-probabilities permitted per token.
pub const MAX_TOP_LOGPROBS: usize = 20;

/// The most token log-probability entries permitted in one streamed chunk.
pub const MAX_CHUNK_LOGPROBS: usize = 256;

/// The longest single token string accepted inside a log-probability entry, in bytes.
pub const MAX_TOKEN_BYTES: usize = 256;

/// The largest small positive floating-point rounding tolerance accepted on a log-probability.
const MAX_LOGPROB_EPSILON: f64 = 1e-6;

/// One candidate token and its natural-log probability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopLogprob {
    /// The UTF-8 token text.
    pub token: String,
    /// The natural logarithm of the token's probability (`<= 0.0`).
    pub logprob: f64,
}

impl TopLogprob {
    /// Validates token length and log-probability bounds.
    pub fn validate(&self) -> Result<(), CanaryError> {
        if self.token.len() > MAX_TOKEN_BYTES {
            return Err(CanaryError::InvalidLogprob("token exceeds maximum length"));
        }
        if !self.logprob.is_finite() || self.logprob > MAX_LOGPROB_EPSILON {
            return Err(CanaryError::InvalidLogprob(
                "logprob must be finite and at most 0.0",
            ));
        }
        Ok(())
    }
}

/// The log-probability record for one generated token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenLogprob {
    /// The chosen UTF-8 token text.
    pub token: String,
    /// The natural logarithm of the chosen token's probability (`<= 0.0`).
    pub logprob: f64,
    /// Optional top-k alternatives at the same token position.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_logprobs: Vec<TopLogprob>,
}

impl TokenLogprob {
    /// Validates the chosen token, its log-probability, and all top-k alternatives.
    pub fn validate(&self) -> Result<(), CanaryError> {
        if self.token.len() > MAX_TOKEN_BYTES {
            return Err(CanaryError::InvalidLogprob("token exceeds maximum length"));
        }
        if !self.logprob.is_finite() || self.logprob > MAX_LOGPROB_EPSILON {
            return Err(CanaryError::InvalidLogprob(
                "logprob must be finite and at most 0.0",
            ));
        }
        if self.top_logprobs.len() > MAX_TOP_LOGPROBS {
            return Err(CanaryError::InvalidLogprob(
                "top_logprobs exceeds maximum length",
            ));
        }
        for alt in &self.top_logprobs {
            alt.validate()?;
        }
        Ok(())
    }
}

/// One chat message inside a canary prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryMessage {
    /// The chat role (`system`, `user`, or `assistant`).
    pub role: String,
    /// The message text.
    pub content: String,
}

/// A deterministic spot-check prompt and its reference output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanarySpec {
    /// Unique identifier for this canary probe.
    pub id: String,
    /// The model this canary checks.
    pub model: ModelId,
    /// Prompt messages sent with `temperature = 0.0`.
    pub messages: Vec<CanaryMessage>,
    /// Deterministic sampling seed.
    pub seed: u64,
    /// Maximum tokens requested for the probe.
    pub max_tokens: u32,
    /// Reference text expected from an honest engine.
    pub expected_text: String,
    /// Optional reference token log-probabilities.
    #[serde(default)]
    pub expected_logprobs: Vec<TokenLogprob>,
    /// Whether missing log-probabilities fail the check when `expected_logprobs` is non-empty.
    #[serde(default)]
    pub require_logprobs: bool,
    /// Maximum allowed absolute difference between observed and expected log-probabilities.
    pub max_logprob_l1_delta: f64,
    /// Minimum required positional character agreement ratio in `[0.0, 1.0]`.
    pub min_token_match_ratio: f64,
}

impl CanarySpec {
    /// Validates all fields and numeric bounds of this canary specification.
    pub fn validate(&self) -> Result<(), CanaryError> {
        if self.id.is_empty() || self.id.len() > 128 {
            return Err(CanaryError::InvalidSpec("id must be 1 to 128 bytes"));
        }
        if self.messages.is_empty() {
            return Err(CanaryError::InvalidSpec("messages must not be empty"));
        }
        if self.max_tokens == 0 {
            return Err(CanaryError::InvalidSpec("max_tokens must be positive"));
        }
        if self.expected_text.trim().is_empty() && self.expected_logprobs.is_empty() {
            return Err(CanaryError::InvalidSpec(
                "canary must specify expected_text or expected_logprobs",
            ));
        }
        if !self.max_logprob_l1_delta.is_finite() || self.max_logprob_l1_delta < 0.0 {
            return Err(CanaryError::InvalidSpec(
                "max_logprob_l1_delta must be finite and non-negative",
            ));
        }
        if !self.min_token_match_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.min_token_match_ratio)
        {
            return Err(CanaryError::InvalidSpec(
                "min_token_match_ratio must be in [0.0, 1.0]",
            ));
        }
        for entry in &self.expected_logprobs {
            entry.validate()?;
        }
        Ok(())
    }
}

/// The outcome of evaluating one provider response against a [`CanarySpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CanaryVerdict {
    /// The response satisfied all configured text and log-probability checks.
    Pass {
        /// Positional agreement ratio between observed and expected text.
        text_match_ratio: f64,
        /// Worst absolute log-probability difference observed across compared tokens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_logprob_delta: Option<f64>,
    },
    /// The provider returned no text and no token log-probabilities.
    EmptyOutput,
    /// Log-probabilities were required by the canary but omitted by the provider.
    MissingLogprobs,
    /// A compared token's log-probability drifted outside tolerance or dropped out of top-k.
    LogprobDrift {
        /// Zero-based token index where drift occurred.
        position: usize,
        /// Expected token text at this position.
        expected_token: String,
        /// Observed chosen token text at this position.
        observed_token: String,
        /// Absolute log-probability difference, or `None` when the expected token was absent
        /// from the observed top-k candidates.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delta: Option<f64>,
        /// Configured tolerance.
        max_allowed: f64,
    },
    /// The generated text diverged beyond the minimum required agreement ratio.
    TextMismatch {
        /// Measured positional agreement ratio.
        text_match_ratio: f64,
        /// Minimum ratio required by the canary specification.
        min_required: f64,
    },
    /// The canary job failed before producing a complete output.
    DispatchFailed {
        /// Short failure reason code.
        reason: String,
    },
}

impl CanaryVerdict {
    /// Whether this verdict represents a passing spot-check.
    pub fn is_pass(&self) -> bool {
        matches!(self, CanaryVerdict::Pass { .. })
    }
}

/// An invalid canary specification or malformed log-probability payload.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanaryError {
    /// The canary specification failed validation.
    #[error("invalid canary spec: {0}")]
    InvalidSpec(&'static str),
    /// A token log-probability entry failed validation.
    #[error("invalid logprob entry: {0}")]
    InvalidLogprob(&'static str),
}

/// Evaluates an observed completion and optional token log-probabilities against `spec`.
pub fn evaluate_canary(
    spec: &CanarySpec,
    observed_text: &str,
    observed_logprobs: &[TokenLogprob],
) -> Result<CanaryVerdict, CanaryError> {
    spec.validate()?;
    for entry in observed_logprobs {
        entry.validate()?;
    }

    let expected_trimmed = spec.expected_text.trim();
    let observed_trimmed = observed_text.trim();
    if observed_trimmed.is_empty() && observed_logprobs.is_empty() {
        return Ok(CanaryVerdict::EmptyOutput);
    }

    let mut max_logprob_delta = None;
    if !spec.expected_logprobs.is_empty() {
        if observed_logprobs.is_empty() {
            if spec.require_logprobs {
                return Ok(CanaryVerdict::MissingLogprobs);
            }
        } else {
            let mut worst = 0.0_f64;
            for (pos, (exp, obs)) in spec
                .expected_logprobs
                .iter()
                .zip(observed_logprobs.iter())
                .enumerate()
            {
                let matched_lp = if obs.token == exp.token {
                    Some(obs.logprob)
                } else {
                    obs.top_logprobs
                        .iter()
                        .find(|alt| alt.token == exp.token)
                        .map(|alt| alt.logprob)
                };
                match matched_lp {
                    Some(lp) => {
                        let delta = (lp - exp.logprob).abs();
                        if delta > spec.max_logprob_l1_delta {
                            return Ok(CanaryVerdict::LogprobDrift {
                                position: pos,
                                expected_token: exp.token.clone(),
                                observed_token: obs.token.clone(),
                                delta: Some(delta),
                                max_allowed: spec.max_logprob_l1_delta,
                            });
                        }
                        if delta > worst {
                            worst = delta;
                        }
                    }
                    None => {
                        return Ok(CanaryVerdict::LogprobDrift {
                            position: pos,
                            expected_token: exp.token.clone(),
                            observed_token: obs.token.clone(),
                            delta: None,
                            max_allowed: spec.max_logprob_l1_delta,
                        });
                    }
                }
            }
            max_logprob_delta = Some(worst);
        }
    }

    let text_match_ratio = if expected_trimmed.is_empty() {
        1.0
    } else {
        positional_match_ratio(expected_trimmed, observed_trimmed)
    };
    if text_match_ratio < spec.min_token_match_ratio {
        return Ok(CanaryVerdict::TextMismatch {
            text_match_ratio,
            min_required: spec.min_token_match_ratio,
        });
    }

    Ok(CanaryVerdict::Pass {
        text_match_ratio,
        max_logprob_delta,
    })
}

/// Fraction of aligned characters that match between `expected` and `observed`, in `[0.0, 1.0]`.
fn positional_match_ratio(expected: &str, observed: &str) -> f64 {
    let exp_chars: Vec<char> = expected.chars().collect();
    let obs_chars: Vec<char> = observed.chars().collect();
    let denom = exp_chars.len().max(obs_chars.len());
    if denom == 0 {
        return 1.0;
    }
    let matches = exp_chars
        .iter()
        .zip(obs_chars.iter())
        .filter(|(a, b)| a == b)
        .count();
    matches as f64 / denom as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> CanarySpec {
        CanarySpec {
            id: "canary-math-1".into(),
            model: ModelId::new("llama3").unwrap(),
            messages: vec![CanaryMessage {
                role: "user".into(),
                content: "2+2=".into(),
            }],
            seed: 42,
            max_tokens: 8,
            expected_text: "4".into(),
            expected_logprobs: vec![TokenLogprob {
                token: "4".into(),
                logprob: -0.05,
                top_logprobs: vec![TopLogprob {
                    token: "4".into(),
                    logprob: -0.05,
                }],
            }],
            require_logprobs: false,
            max_logprob_l1_delta: 0.25,
            min_token_match_ratio: 0.9,
        }
    }

    #[test]
    fn exact_match_and_logprob_pass() {
        let spec = sample_spec();
        let obs = vec![TokenLogprob {
            token: "4".into(),
            logprob: -0.10,
            top_logprobs: vec![],
        }];
        let verdict = evaluate_canary(&spec, "4", &obs).unwrap();
        assert!(verdict.is_pass());
        match verdict {
            CanaryVerdict::Pass {
                text_match_ratio,
                max_logprob_delta: Some(delta),
            } => {
                assert!((text_match_ratio - 1.0).abs() < 1e-12);
                assert!((delta - 0.05).abs() < 1e-12);
            }
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[test]
    fn top_k_swap_within_tolerance_passes() {
        let mut spec = sample_spec();
        spec.min_token_match_ratio = 0.0;
        let obs = vec![TokenLogprob {
            token: "Four".into(),
            logprob: -0.04,
            top_logprobs: vec![
                TopLogprob {
                    token: "Four".into(),
                    logprob: -0.04,
                },
                TopLogprob {
                    token: "4".into(),
                    logprob: -0.12,
                },
            ],
        }];
        let verdict = evaluate_canary(&spec, "Four", &obs).unwrap();
        assert!(verdict.is_pass());
    }

    #[test]
    fn excessive_logprob_drift_fails() {
        let spec = sample_spec();
        let obs = vec![TokenLogprob {
            token: "4".into(),
            logprob: -1.5,
            top_logprobs: vec![],
        }];
        let verdict = evaluate_canary(&spec, "4", &obs).unwrap();
        assert!(matches!(
            verdict,
            CanaryVerdict::LogprobDrift {
                position: 0,
                delta: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn missing_expected_token_in_top_k_fails() {
        let spec = sample_spec();
        let obs = vec![TokenLogprob {
            token: "5".into(),
            logprob: -0.01,
            top_logprobs: vec![TopLogprob {
                token: "5".into(),
                logprob: -0.01,
            }],
        }];
        let verdict = evaluate_canary(&spec, "5", &obs).unwrap();
        assert!(matches!(
            verdict,
            CanaryVerdict::LogprobDrift {
                position: 0,
                delta: None,
                ..
            }
        ));
    }

    #[test]
    fn missing_logprobs_fails_only_when_required() {
        let mut spec = sample_spec();
        assert!(evaluate_canary(&spec, "4", &[]).unwrap().is_pass());

        spec.require_logprobs = true;
        assert_eq!(
            evaluate_canary(&spec, "4", &[]).unwrap(),
            CanaryVerdict::MissingLogprobs
        );
    }

    #[test]
    fn empty_output_and_text_mismatch_fail() {
        let spec = sample_spec();
        assert_eq!(
            evaluate_canary(&spec, "   ", &[]).unwrap(),
            CanaryVerdict::EmptyOutput
        );
        assert!(matches!(
            evaluate_canary(&spec, "completely wrong answer", &[]).unwrap(),
            CanaryVerdict::TextMismatch { .. }
        ));
    }

    #[test]
    fn rejects_non_finite_and_positive_logprobs() {
        let spec = sample_spec();
        let bad = vec![TokenLogprob {
            token: "4".into(),
            logprob: f64::NAN,
            top_logprobs: vec![],
        }];
        assert!(evaluate_canary(&spec, "4", &bad).is_err());

        let positive = vec![TokenLogprob {
            token: "4".into(),
            logprob: 0.5,
            top_logprobs: vec![],
        }];
        assert!(evaluate_canary(&spec, "4", &positive).is_err());
    }
}
