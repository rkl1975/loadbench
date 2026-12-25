//! Bounded `retry_on` state machine with exponential backoff, full jitter, and `Retry-After` cap.

use std::future::Future;
use std::time::Duration;

use rand::{Rng, RngExt};

/// Default base backoff for `retry_on` (`100ms`).
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_millis(100);

/// Default maximum backoff cap for `retry_on` and `Retry-After` (`2s`).
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(2);

/// Backoff strategy for `retry_on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackoffStrategy {
    #[default]
    Exponential,
    Fixed,
}

/// Bounded retry configuration matching `scenarios[*].retry_on`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    pub statuses: Vec<u16>,
    pub max_retries: u32,
    pub backoff: BackoffStrategy,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            statuses: Vec::new(),
            max_retries: 0,
            backoff: BackoffStrategy::Exponential,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }
}

impl RetryPolicy {
    /// Construct a policy with default backoff bounds (`100ms` base, `2s` max).
    #[must_use]
    pub fn new(statuses: Vec<u16>, max_retries: u32, backoff: BackoffStrategy) -> Self {
        Self {
            statuses,
            max_retries,
            backoff,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }

    /// Returns `true` if `status` is eligible for retry under this policy.
    #[must_use]
    pub fn should_retry_status(&self, status: Option<u16>) -> bool {
        status.is_some_and(|code| self.statuses.contains(&code))
    }
}

/// Outcome of a single HTTP attempt inspected by the retry state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptOutcome {
    pub status: Option<u16>,
    pub retry_after: Option<Duration>,
    pub transport_error: bool,
}

impl AttemptOutcome {
    /// Returns `true` if this outcome represents a failed request if it is the final attempt.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        if self.transport_error {
            return true;
        }
        match self.status {
            Some(code) => code >= 400,
            None => true,
        }
    }
}

/// Parse an HTTP `Retry-After` header value (integer seconds) into a `Duration`.
#[must_use]
pub fn parse_retry_after_seconds(header_value: &str) -> Option<Duration> {
    header_value
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// Compute the sleep duration for a retry attempt, honoring `Retry-After` up to `max_backoff`.
///
/// Exponential backoff uses full jitter in `[0, min(max_backoff, base * 2^attempt)]`.
#[must_use]
pub fn compute_backoff_delay(
    policy: &RetryPolicy,
    retry_attempt: u32,
    retry_after: Option<Duration>,
    rng: &mut impl Rng,
) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(policy.max_backoff);
    }

    match policy.backoff {
        BackoffStrategy::Exponential => {
            let factor = 2u32.saturating_pow(retry_attempt);
            let ceiling = policy
                .base_backoff
                .saturating_mul(factor)
                .min(policy.max_backoff);
            let max_ns = u64::try_from(ceiling.as_nanos()).unwrap_or(u64::MAX);
            if max_ns == 0 {
                Duration::ZERO
            } else {
                Duration::from_nanos(rng.random_range(0..=max_ns))
            }
        }
        BackoffStrategy::Fixed => policy.base_backoff.min(policy.max_backoff),
    }
}

/// Result of executing an operation through the bounded `retry_on` state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryExecutionResult<T> {
    pub final_output: T,
    pub final_outcome: AttemptOutcome,
    pub http_reqs_total: u64,
    pub retries_total: u64,
    pub http_req_failed: u64,
    /// `abort_on` is evaluated strictly on the final exhausted outcome.
    pub evaluate_abort_on: bool,
}

/// Execute `op` with bounded `retry_on` semantics.
///
/// - Each attempt increments `http_reqs_total`.
/// - Each triggered retry increments `retries_total` and sleeps for the computed backoff.
/// - `http_req_failed` and `abort_on` (`evaluate_abort_on`) apply **only** to the final outcome.
pub async fn execute_with_retry<F, Fut, T>(
    policy: Option<&RetryPolicy>,
    mut op: F,
) -> RetryExecutionResult<T>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = (T, AttemptOutcome)>,
{
    let mut http_reqs_total = 0u64;
    let mut retries_total = 0u64;
    let mut attempt = 0u32;

    loop {
        let (output, outcome) = op(attempt).await;
        http_reqs_total = http_reqs_total.saturating_add(1);

        let should_retry = policy.is_some_and(|p| {
            attempt < p.max_retries
                && !outcome.transport_error
                && p.should_retry_status(outcome.status)
        });

        if let (true, Some(p)) = (should_retry, policy) {
            retries_total = retries_total.saturating_add(1);
            let delay = {
                let mut rng = rand::rng();
                compute_backoff_delay(p, attempt, outcome.retry_after, &mut rng)
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            attempt = attempt.saturating_add(1);
            continue;
        }

        let http_req_failed = u64::from(outcome.is_failure());
        return RetryExecutionResult {
            final_output: output,
            final_outcome: outcome,
            http_reqs_total,
            retries_total,
            http_req_failed,
            evaluate_abort_on: true,
        };
    }
}

#[cfg(test)]
#[path = "retry_tests.rs"]
mod tests;
