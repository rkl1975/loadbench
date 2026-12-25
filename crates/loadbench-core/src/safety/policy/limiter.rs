//! Non-blocking `governor` `max_rps` ceiling limiter and CI gate threshold evaluator.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use thiserror::Error;

use crate::metrics::CounterDelta;

use super::types::SafetyPolicyError;

/// Error returned when a request is shed immediately by [`MaxRpsLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("request shed immediately by non-blocking max_rps safety ceiling")]
pub struct PolicyThrottled;

/// Non-blocking `governor::RateLimiter::check()` guard for `effective.max_rps`.
///
/// Over-ceiling requests are shed immediately, increment `policy_throttled_total`,
/// and never sleep or queue.
pub struct MaxRpsLimiter {
    max_rps: Option<u64>,
    zero_ceiling: bool,
    limiter: Option<DefaultDirectRateLimiter>,
    throttled_total: AtomicU64,
}

impl MaxRpsLimiter {
    /// Construct a non-blocking `max_rps` ceiling guard.
    #[must_use]
    pub fn new(max_rps: Option<u64>) -> Self {
        match max_rps {
            None => Self {
                max_rps: None,
                zero_ceiling: false,
                limiter: None,
                throttled_total: AtomicU64::new(0),
            },
            Some(0) => Self {
                max_rps: Some(0),
                zero_ceiling: true,
                limiter: None,
                throttled_total: AtomicU64::new(0),
            },
            Some(rps) => {
                let capped = u32::try_from(rps).unwrap_or(u32::MAX);
                // `capped >= 1` is guaranteed because `0` is handled above.
                let nz = NonZeroU32::new(capped).unwrap_or(NonZeroU32::MIN);
                let quota = Quota::per_second(nz);
                Self {
                    max_rps: Some(rps),
                    zero_ceiling: false,
                    limiter: Some(RateLimiter::direct(quota)),
                    throttled_total: AtomicU64::new(0),
                }
            }
        }
    }

    /// Configured `max_rps` ceiling (`None` = unlimited).
    #[must_use]
    pub const fn max_rps(&self) -> Option<u64> {
        self.max_rps
    }

    /// Total number of requests shed by this limiter.
    #[must_use]
    pub fn policy_throttled_total(&self) -> u64 {
        self.throttled_total.load(Ordering::Relaxed)
    }

    /// Perform a non-blocking `governor::RateLimiter::check()`.
    ///
    /// Returns `Ok(())` when within ceiling, or `Err(PolicyThrottled)` immediately
    /// without sleeping/queueing while incrementing `policy_throttled_total`.
    pub fn check(&self) -> Result<(), PolicyThrottled> {
        if self.zero_ceiling {
            self.throttled_total.fetch_add(1, Ordering::Relaxed);
            return Err(PolicyThrottled);
        }

        let Some(limiter) = &self.limiter else {
            return Ok(());
        };

        match limiter.check() {
            Ok(()) => Ok(()),
            Err(_) => {
                self.throttled_total.fetch_add(1, Ordering::Relaxed);
                Err(PolicyThrottled)
            }
        }
    }

    /// Perform [`Self::check`] and record any shed request into `delta.policy_throttled_total`
    /// without touching `delta.http_req_failed`.
    #[cfg(test)]
    pub(crate) fn check_with_delta(&self, delta: &mut CounterDelta) -> Result<(), PolicyThrottled> {
        match self.check() {
            Ok(()) => Ok(()),
            Err(err) => {
                delta.policy_throttled_total = delta.policy_throttled_total.saturating_add(1);
                Err(err)
            }
        }
    }
}

/// Evaluate a CI gate threshold expression on `policy_throttled_total`
/// (for example `"policy_throttled_total == 0"` or `"policy_throttled_total <= 5"`).
pub fn evaluate_policy_throttled_threshold(
    expr: &str,
    counters: &CounterDelta,
) -> Result<bool, SafetyPolicyError> {
    let trimmed = expr.trim();
    let Some(rest) = trimmed.strip_prefix("policy_throttled_total") else {
        return Err(SafetyPolicyError::InvalidThreshold(expr.to_string()));
    };
    let rest = rest.trim();

    let (op, rhs_str) = if let Some(v) = rest.strip_prefix("==") {
        ("==", v)
    } else if let Some(v) = rest.strip_prefix("!=") {
        ("!=", v)
    } else if let Some(v) = rest.strip_prefix("<=") {
        ("<=", v)
    } else if let Some(v) = rest.strip_prefix(">=") {
        (">=", v)
    } else if let Some(v) = rest.strip_prefix('<') {
        ("<", v)
    } else if let Some(v) = rest.strip_prefix('>') {
        (">", v)
    } else {
        return Err(SafetyPolicyError::InvalidThreshold(expr.to_string()));
    };

    let rhs: u64 = rhs_str
        .trim()
        .parse()
        .map_err(|_| SafetyPolicyError::InvalidThreshold(expr.to_string()))?;
    let lhs = counters.policy_throttled_total;

    Ok(match op {
        "==" => lhs == rhs,
        "!=" => lhs != rhs,
        "<=" => lhs <= rhs,
        ">=" => lhs >= rhs,
        "<" => lhs < rhs,
        ">" => lhs > rhs,
        _ => unreachable!(),
    })
}
