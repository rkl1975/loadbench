//! Public configuration, error, preparation, and summary types for traffic replay.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use http::{HeaderMap, Method};
use thiserror::Error;
use url::Url;

use crate::replay::{ReaderStats, ReplayLimits, ReplayReadError};
use loadbench_core::engine::runner::LatencyStatsMs;

pub use loadbench_core::config::types::{MAX_REPLAY_SPEED, MIN_REPLAY_SPEED};

/// Default concurrent in-flight request ceiling when none is configured.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 256;

/// Maximum number of distinct transport error keys tracked in [`ReplaySummary::error_counts`].
pub const MAX_ERROR_COUNT_KEYS: usize = 20;

/// Overflow bucket key used when distinct transport errors exceed [`MAX_ERROR_COUNT_KEYS`].
pub const ERROR_OVERFLOW_KEY: &str = "<other errors (cardinality cap reached)>";

/// Replay behaviour switches.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    /// Base URL every recorded URL is rebased onto (required unless `replay_recorded_hosts`).
    pub target: Option<Url>,
    /// Time-scale factor (`> 0`); `2.0` replays twice as fast.
    pub speed: f64,
    /// Send mutating methods instead of skipping them.
    pub allow_mutations: bool,
    /// Keep recorded credentials (sensitive headers and query parameters).
    pub preserve_auth: bool,
    /// Send to the recorded hosts instead of rebasing onto `target`.
    pub replay_recorded_hosts: bool,
    /// Maximum concurrent in-flight requests (`>= 1`).
    pub max_in_flight: usize,
    /// Reader guards.
    pub limits: ReplayLimits,
}

impl ReplayOptions {
    /// Options for the optional `target` base URL with every safety default on.
    pub fn new(target: Option<&str>) -> Result<Self, ReplayError> {
        let target = target
            .map(|raw| {
                Url::parse(raw).map_err(|e| {
                    ReplayError::InvalidOptions(format!("invalid target URL '{raw}': {e}"))
                })
            })
            .transpose()?;
        Ok(Self {
            target,
            speed: 1.0,
            allow_mutations: false,
            preserve_auth: false,
            replay_recorded_hosts: false,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            limits: ReplayLimits::default(),
        })
    }

    /// Validate option ranges.
    pub fn validate(&self) -> Result<(), ReplayError> {
        if !self.speed.is_finite() || !(MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED).contains(&self.speed) {
            return Err(ReplayError::InvalidOptions(format!(
                "speed must be between {MIN_REPLAY_SPEED} and {MAX_REPLAY_SPEED}"
            )));
        }
        if self.max_in_flight == 0 {
            return Err(ReplayError::InvalidOptions(
                "max_in_flight must be at least 1".to_string(),
            ));
        }
        if self.target.is_none() && !self.replay_recorded_hosts {
            return Err(ReplayError::InvalidOptions(
                "a target base URL is required unless replaying recorded hosts".to_string(),
            ));
        }
        if let Some(target) = &self.target
            && !matches!(target.scheme(), "http" | "https")
        {
            return Err(ReplayError::InvalidOptions(format!(
                "target scheme '{}' is not http or https",
                target.scheme()
            )));
        }
        Ok(())
    }
}

/// Errors that prevent a replay from starting.
#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("invalid replay options: {0}")]
    InvalidOptions(String),
    #[error("cannot read replay source '{path}': {source}")]
    Source {
        path: PathBuf,
        #[source]
        source: ReplayReadError,
    },
    #[error("replay internal error: {0}")]
    Internal(String),
}

/// A sanitized, ready-to-send request.
#[derive(Debug, Clone)]
pub struct PreparedRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Vec<u8>>,
}

/// Why an event was not turned into a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareOutcome {
    /// Mutating method without `allow_mutations`.
    SkippedMutation,
    /// Unusable method or URL (reason attached).
    Invalid(String),
}

/// Sanitization counters accumulated by [`super::prepare::prepare_request`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrepareCounters {
    /// Headers removed as sensitive.
    pub stripped_headers: u64,
    /// Query parameters removed as sensitive.
    pub stripped_query_params: u64,
}

/// Result of a replay run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplaySummary {
    /// Events pulled from the reader.
    pub events_read: u64,
    /// Requests dispatched to the transport.
    pub requests_sent: u64,
    /// Responses with status `< 400`.
    pub succeeded: u64,
    /// Transport errors and responses with status `>= 400`.
    pub failed: u64,
    /// Mutating events skipped by the gate.
    pub skipped_mutations: u64,
    /// Events with an unusable method or URL.
    pub skipped_invalid: u64,
    /// Requests refused by the SSRF policy (never sent).
    pub ssrf_blocked: u64,
    /// Events shed by the `max_rps` ceiling.
    pub policy_throttled: u64,
    /// Sensitive headers removed.
    pub stripped_headers: u64,
    /// Sensitive query parameters removed.
    pub stripped_query_params: u64,
    /// Requests aborted by shutdown.
    pub interrupted: u64,
    /// Offset of the last event in the recording (`t_last - t_0`).
    pub trace_duration: Duration,
    /// Wall-clock time from the first dispatch deadline until every response completed.
    pub elapsed: Duration,
    /// Streaming HDR histogram summary of per-request latencies in milliseconds.
    pub latency: LatencyStatsMs,
    /// Response counts by HTTP status.
    pub status_counts: BTreeMap<u16, u64>,
    /// Transport error counts by (truncated) message, capped at [`MAX_ERROR_COUNT_KEYS`] plus
    /// [`ERROR_OVERFLOW_KEY`].
    pub error_counts: BTreeMap<String, u64>,
    /// Number of spawned replay tasks that panicked.
    pub task_panics: u64,
    /// 99th percentile of `actual dispatch - scheduled dispatch`, in milliseconds.
    pub dispatch_lag_p99_ms: f64,
    /// Largest dispatch lag in milliseconds.
    pub dispatch_lag_max_ms: f64,
    /// Hosts the SSRF policy refused (at most 20 kept).
    pub ssrf_blocked_hosts: BTreeSet<String>,
    /// Reader counters.
    pub reader: ReaderStats,
    /// Mid-stream reader failure (the run stops where it happened).
    pub read_error: Option<String>,
    /// `true` when shutdown cut the run short.
    pub shutdown: bool,
}
