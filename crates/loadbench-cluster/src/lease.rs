use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default coordinator-to-worker heartbeat interval.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Worker-side `3 * heartbeat_interval` dead-man lease tracker.
#[derive(Debug, Clone)]
pub struct DeadManLease {
    heartbeat_interval: Duration,
    lease_timeout: Duration,
    last_renewed: Arc<Mutex<Instant>>,
}

impl DeadManLease {
    /// Create a new lease with timeout `3 * heartbeat_interval`.
    #[must_use]
    pub fn new(heartbeat_interval: Duration) -> Self {
        let interval = if heartbeat_interval.is_zero() {
            DEFAULT_HEARTBEAT_INTERVAL
        } else {
            heartbeat_interval
        };
        Self {
            heartbeat_interval: interval,
            lease_timeout: interval.saturating_mul(3),
            last_renewed: Arc::new(Mutex::new(Instant::now())),
        }
    }

    #[must_use]
    pub const fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    #[must_use]
    pub const fn lease_timeout(&self) -> Duration {
        self.lease_timeout
    }

    /// Renew the lease upon receiving a valid coordinator heartbeat acknowledgement.
    pub fn renew(&self) {
        if let Ok(mut guard) = self.last_renewed.lock() {
            *guard = Instant::now();
        }
    }

    /// Returns `true` if `3 * heartbeat_interval` has elapsed since the last renewal.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.elapsed_since_renewal() >= self.lease_timeout
    }

    /// Duration elapsed since the last renewal.
    #[must_use]
    pub fn elapsed_since_renewal(&self) -> Duration {
        self.last_renewed
            .lock()
            .map(|guard| guard.elapsed())
            .unwrap_or(self.lease_timeout)
    }
}
