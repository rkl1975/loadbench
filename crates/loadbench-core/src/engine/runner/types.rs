//! Public and internal data types, errors, options, think-time distributions,
//! scenario selection, and circuit-breaker tracking for the workload runner.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::f64::consts::PI;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{AbortOnConfig, ConfigError, ExtractFailurePolicy, parse_duration};
use crate::engine::lifecycle::{CompiledStep, LifecycleError, SharedVars, TeardownReport};
use crate::engine::retry::RetryPolicy;
use crate::feeders::FeederError;
use crate::metrics::error_ring::ErrorRecord;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::ProtocolError;
use crate::safety::SsrfPolicy;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use crate::scripting::CompiledHook;
#[cfg(feature = "scripting")]
use crate::scripting::RhaiHookError;
#[cfg(feature = "wasm-hooks")]
use crate::scripting::WasmHookError;
#[cfg(feature = "telemetry")]
use crate::telemetry::TelemetryError;
use crate::transport::TransportError;

/// Default minimum samples before `safety.abort_on` can trip.
pub const DEFAULT_ABORT_ON_MIN_SAMPLES: u64 = 20;

/// Maximum dynamic `JumpToStep` transitions permitted within a single VU iteration.
pub const MAX_STEP_JUMPS_PER_ITERATION: usize = 64;

/// Errors raised while constructing or executing [`ScenarioRunner`](super::ScenarioRunner).
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    #[error(transparent)]
    Feeder(#[from] FeederError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[cfg(any(feature = "protocols", feature = "http3"))]
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[cfg(feature = "telemetry")]
    #[error(transparent)]
    Telemetry(#[from] TelemetryError),
    #[cfg(feature = "scripting")]
    #[error(transparent)]
    Scripting(#[from] RhaiHookError),
    /// WASM hook compile / load / sandbox error (never contains module bytes).
    #[cfg(feature = "wasm-hooks")]
    #[error(transparent)]
    WasmHook(#[from] WasmHookError),
    /// `auth.aws_sigv4` / `auth.mtls_client_rotation` setup failed.
    #[error(transparent)]
    TransportAuth(#[from] crate::transport::TransportAuthError),
    #[error("scenario list must not be empty")]
    EmptyScenarios,
    #[error("histogram initialization error: {0}")]
    Histogram(String),
}

/// Parsed `think_time` distribution supported on scenario steps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThinkTime {
    Fixed(Duration),
    Uniform { min: Duration, max: Duration },
    Normal { mean: Duration, stddev: Duration },
    Exponential { mean: Duration },
}

impl ThinkTime {
    /// Parse a `think_time` string (`100ms`, `uniform(100ms, 500ms)`, `normal(200ms, 50ms)`,
    /// `exponential(200ms)` / `exp(200ms)`).
    pub fn parse(raw: &str, instance_path: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if let Some(inner) = strip_fn(trimmed, "uniform") {
            let (a, b) = split_two_args(inner, "uniform", instance_path)?;
            let min = parse_duration(a, instance_path)?;
            let max = parse_duration(b, instance_path)?;
            if min > max {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: format!("uniform think_time min ({a}) exceeds max ({b})"),
                });
            }
            return Ok(Self::Uniform { min, max });
        }
        if let Some(inner) = strip_fn(trimmed, "normal") {
            let (a, b) = split_two_args(inner, "normal", instance_path)?;
            let mean = parse_duration(a, instance_path)?;
            let stddev = parse_duration(b, instance_path)?;
            return Ok(Self::Normal { mean, stddev });
        }
        if let Some(inner) = strip_fn(trimmed, "exponential").or_else(|| strip_fn(trimmed, "exp")) {
            let mean = parse_duration(inner.trim(), instance_path)?;
            return Ok(Self::Exponential { mean });
        }

        let fixed = parse_duration(trimmed, instance_path)?;
        Ok(Self::Fixed(fixed))
    }

    /// Sample a non-negative sleep [`Duration`] from this distribution.
    #[must_use]
    pub fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Duration {
        match *self {
            Self::Fixed(d) => d,
            Self::Uniform { min, max } => {
                if min >= max {
                    return min;
                }
                let lo = min.as_secs_f64();
                let hi = max.as_secs_f64();
                Duration::from_secs_f64(rng.random_range(lo..=hi))
            }
            Self::Normal { mean, stddev } => {
                if stddev.is_zero() {
                    return mean;
                }
                let u1 = rng.random::<f64>().max(f64::MIN_POSITIVE);
                let u2 = rng.random::<f64>();
                let z = (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos();
                let secs = (mean.as_secs_f64() + stddev.as_secs_f64() * z).max(0.0);
                Duration::from_secs_f64(secs)
            }
            Self::Exponential { mean } => {
                if mean.is_zero() {
                    return Duration::ZERO;
                }
                let u = rng.random::<f64>().max(f64::MIN_POSITIVE);
                let secs = (-mean.as_secs_f64() * u.ln()).max(0.0);
                Duration::from_secs_f64(secs)
            }
        }
    }
}

fn strip_fn<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let rest = raw.strip_prefix(name)?;
    let rest = rest.trim_start();
    rest.strip_prefix('(')?.strip_suffix(')')
}

fn split_two_args<'a>(
    inner: &'a str,
    fn_name: &str,
    instance_path: &str,
) -> Result<(&'a str, &'a str), ConfigError> {
    let Some((a, b)) = inner.split_once(',') else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("{fn_name}(...) requires two comma-separated duration arguments"),
        });
    };
    if b.contains(',') {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("{fn_name}(...) accepts at most two arguments"),
        });
    }
    Ok((a.trim(), b.trim()))
}

#[derive(Debug, Clone)]
pub(super) struct CompiledScenarioStep {
    pub(super) compiled: CompiledStep,
    pub(super) think_time: Option<ThinkTime>,
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    pub(super) before_request: Option<Arc<CompiledHook>>,
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    pub(super) after_response: Option<Arc<CompiledHook>>,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledScenario {
    pub(super) name: String,
    pub(super) weight: u64,
    pub(super) on_extract_failure: ExtractFailurePolicy,
    pub(super) retry_policy: Option<RetryPolicy>,
    pub(super) steps: Vec<CompiledScenarioStep>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) step_index_by_name: HashMap<String, usize>,
}

/// Cumulative-weight selector for `scenarios[].weight`.
#[derive(Debug, Clone)]
pub(super) struct WeightedSelector {
    cumulative: Vec<u64>,
    total: u64,
}

impl WeightedSelector {
    pub(super) fn from_scenarios(scenarios: &[CompiledScenario]) -> Result<Self, RunnerError> {
        if scenarios.is_empty() {
            return Err(RunnerError::EmptyScenarios);
        }
        let mut cumulative = Vec::with_capacity(scenarios.len());
        let mut total = 0u64;
        for sc in scenarios {
            total = total.saturating_add(sc.weight);
            cumulative.push(total);
        }
        if total == 0 {
            // Fallback to equal weights if all explicit weights were 0.
            cumulative.clear();
            for i in 0..scenarios.len() {
                cumulative.push((i as u64) + 1);
            }
            total = scenarios.len() as u64;
        }
        Ok(Self { cumulative, total })
    }

    pub(super) fn select<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        let r = rng.random_range(0..self.total);
        self.cumulative.partition_point(|&c| c <= r)
    }
}

/// Sliding-window `safety.abort_on` circuit breaker.
#[derive(Debug)]
pub(super) struct AbortOnTracker {
    pub(super) error_rate: f64,
    window: Duration,
    min_samples: u64,
    samples: Mutex<VecDeque<(Instant, bool)>>,
    tripped: AtomicBool,
}

impl AbortOnTracker {
    pub(super) fn new(cfg: &AbortOnConfig) -> Result<Self, ConfigError> {
        let window = parse_duration(&cfg.window, "/safety/abort_on/window")?;
        let min_samples = cfg.min_samples.unwrap_or(DEFAULT_ABORT_ON_MIN_SAMPLES);
        Ok(Self {
            error_rate: cfg.error_rate,
            window,
            min_samples,
            samples: Mutex::new(VecDeque::new()),
            tripped: AtomicBool::new(false),
        })
    }

    /// Record an outcome (`true` = failure) and return `true` if `abort_on` just tripped.
    pub(super) fn record(&self, is_failure: bool) -> bool {
        if self.tripped.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        guard.push_back((now, is_failure));
        while let Some(&(ts, _)) = guard.front() {
            if now.saturating_duration_since(ts) > self.window {
                guard.pop_front();
            } else {
                break;
            }
        }
        let count = guard.len() as u64;
        if count >= self.min_samples && count > 0 {
            let failures = guard.iter().filter(|&&(_, f)| f).count() as f64;
            let rate = failures / (count as f64);
            if rate > self.error_rate {
                return !self.tripped.swap(true, Ordering::SeqCst);
            }
        }
        false
    }

    pub(super) fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Current sliding-window failure rate (`0.0` while below `min_samples`).
    pub(super) fn current_rate(&self) -> f64 {
        let now = Instant::now();
        let guard = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        let (count, failures) = guard
            .iter()
            .filter(|(ts, _)| now.saturating_duration_since(*ts) <= self.window)
            .fold((0u64, 0u64), |(n, f), (_, failed)| {
                (n + 1, f + u64::from(*failed))
            });
        if count == 0 || count < self.min_samples {
            0.0
        } else {
            failures as f64 / count as f64
        }
    }
}

/// Outcome of [`ScenarioRunner::set_rate_override`](super::ScenarioRunner::set_rate_override) (M8 #173).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct RateOverrideOutcome {
    pub requested_rps: Option<f64>,
    pub applied_rps: Option<f64>,
    pub clamped: bool,
    pub rejected: bool,
}

/// Per-step latency quantiles for live views (M8 #173).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StepLatencySnapshot {
    pub scenario: String,
    pub step: String,
    pub count: u64,
    pub errors: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

/// One already-redacted error-ring tail entry (no headers or bodies) for live views.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ErrorTailEntry {
    pub timestamp_ms: u64,
    pub scenario: String,
    pub step: String,
    pub status: Option<u16>,
    pub error: String,
}

/// Distance of a circuit breaker / threshold from tripping, for live views.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BreakerMargin {
    pub name: String,
    pub current: f64,
    pub limit: f64,
    pub margin: f64,
    pub tripped: bool,
}

/// Live metrics snapshot from a running or completed [`ScenarioRunner`](super::ScenarioRunner).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveMetricsSnapshot {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub retries_total: u64,
    pub check_failures_total: u64,
    pub extract_failures_total: u64,
    pub policy_throttled_total: u64,
    pub completed_iterations: u64,
    pub p50_service_ms: f64,
    pub p95_service_ms: f64,
    pub p99_service_ms: f64,
    #[serde(default)]
    pub max_service_ms: f64,
    #[serde(default)]
    pub status_1xx: u64,
    #[serde(default)]
    pub status_2xx: u64,
    #[serde(default)]
    pub status_3xx: u64,
    #[serde(default)]
    pub status_4xx: u64,
    #[serde(default)]
    pub status_5xx: u64,
    #[serde(default)]
    pub status_transport_error: u64,
    #[serde(default)]
    pub in_flight_requests: u64,
    #[serde(default)]
    pub open_pool_connections: u64,
    pub max_rps: Option<u64>,
    pub aborted_by_circuit_breaker: bool,
    pub aborted_by_sigint: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub paused_total_ms: u64,
    #[serde(default)]
    pub rate_override_rps: Option<f64>,
    #[serde(default)]
    pub target_rps: Option<f64>,
    #[serde(default)]
    pub steps: Vec<StepLatencySnapshot>,
    /// Redacted error-ring tail (capped at 20 entries).
    #[serde(default)]
    pub recent_errors: Vec<ErrorTailEntry>,
    #[serde(default)]
    pub breaker_margins: Vec<BreakerMargin>,
}

/// Summary metrics produced by a [`ScenarioRunner`](super::ScenarioRunner) execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunSummary {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub retries_total: u64,
    pub check_failures_total: u64,
    pub extract_failures_total: u64,
    pub policy_throttled_total: u64,
    pub dropped_iterations: u64,
    pub interrupted_iterations: u64,
    pub completed_iterations: u64,
    pub p50_service_ms: f64,
    pub p95_service_ms: f64,
    pub p99_service_ms: f64,
    pub p95_co_ms: f64,
    /// p99 open-loop dispatch lag in milliseconds (`IterationClock::dispatch_lag`), `0.0`
    /// for closed-loop executors.
    pub dispatch_lag_p99_ms: f64,
    pub aborted_by_circuit_breaker: bool,
    pub aborted_by_sigint: bool,
    pub feeder_exhausted_error: bool,
    pub teardown: TeardownSummary,
    pub errors: Vec<ErrorRecord>,
    /// LLM streaming telemetry (#113); `None` when the run made no LLM calls or the build lacks
    /// the `llm` feature.
    #[serde(default)]
    pub llm: Option<crate::metrics::LlmTelemetrySummary>,
    /// `agentic_loop` aggregate (`agent_turns`, `agent_task_success_rate`, tool-call counts);
    /// `None` when the run started no agent task (always `None` without the `llm` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agentic: Option<crate::metrics::AgenticSummary>,
    /// Estimated LLM spend and cost-cap state (#120); `None` without LLM steps or a cost cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_cost: Option<crate::safety::LlmCostSummary>,
}

/// Genuine histogram-derived latency statistics in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStatsMs {
    pub samples: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

impl LatencyStatsMs {
    /// Look up a quantile/aggregation value in milliseconds (e.g. `min`, `mean`, `p50`, `p90`, `p95`, `p99`, `p999`, `max`).
    #[must_use]
    pub fn quantile_ms(&self, quantile: &str) -> Option<f64> {
        match quantile.trim().to_ascii_lowercase().as_str() {
            "min" => Some(self.min_ms),
            "mean" | "avg" => Some(self.mean_ms),
            "p50" | "0.5" | "0.50" => Some(self.p50_ms),
            "p90" | "0.9" | "0.90" => Some(self.p90_ms),
            "p95" | "0.95" => Some(self.p95_ms),
            "p99" | "0.99" => Some(self.p99_ms),
            "p99.9" | "p999" | "0.999" => Some(self.p999_ms),
            "max" => Some(self.max_ms),
            _ => None,
        }
    }
}

/// Per-scenario execution counters and latency distributions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScenarioRunStats {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub service_latency: LatencyStatsMs,
    pub co_latency: LatencyStatsMs,
}

/// Evaluation result for a single threshold expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunThresholdOutcome {
    pub expression: String,
    pub passed: bool,
    pub actual: Option<String>,
    pub message: Option<String>,
}

/// Extended run output pairing [`RunSummary`] with full histogram distributions,
/// per-scenario stats, and evaluated threshold outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedRunSummary {
    pub summary: RunSummary,
    pub service_latency: LatencyStatsMs,
    pub co_latency: LatencyStatsMs,
    pub scenario_stats: BTreeMap<String, ScenarioRunStats>,
    pub thresholds_passed: bool,
    pub threshold_outcomes: Vec<RunThresholdOutcome>,
}

/// Serializable summary of `teardown` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownSummary {
    pub attempted_steps: usize,
    pub succeeded_steps: usize,
    pub failed_steps: usize,
    pub timed_out: bool,
    pub hard_aborted: bool,
    pub errors: Vec<String>,
}

impl From<TeardownReport> for TeardownSummary {
    fn from(r: TeardownReport) -> Self {
        Self {
            attempted_steps: r.attempted_steps,
            succeeded_steps: r.succeeded_steps,
            failed_steps: r.failed_steps,
            timed_out: r.timed_out,
            hard_aborted: r.hard_aborted,
            errors: r.errors,
        }
    }
}

/// Redacted single-step trace produced by `loadbench run --smoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeStepTrace {
    pub scenario: String,
    pub step: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub duration_ms: f64,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub response_body_snippet: Option<String>,
    pub error: Option<String>,
}

/// Output of `loadbench run --smoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeTrace {
    pub passed: bool,
    pub steps: Vec<SmokeStepTrace>,
}

/// Output of `loadbench run --dry-run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunSummary {
    pub target: String,
    pub scenarios: usize,
    pub phases: usize,
    pub feeders: BTreeMap<String, usize>,
    pub rendered_preview_urls: Vec<String>,
}

/// Maximum number of error-ring tail entries exposed in [`LiveMetricsSnapshot::recent_errors`].
pub const LIVE_ERROR_TAIL_CAP: usize = 20;
/// Maximum characters of a redacted error message exposed in a live error-tail entry.
pub const LIVE_ERROR_MESSAGE_MAX_CHARS: usize = 512;

/// Optional configuration overrides for constructing a [`ScenarioRunner`](super::ScenarioRunner).
#[derive(Clone)]
pub struct RunnerOptions {
    /// Pre-loaded gRPC [`DescriptorPool`](prost_reflect::DescriptorPool)
    /// (e.g. compiled via `cap_std` in MCP mode or `ProtoBundle` in cluster workers).
    #[cfg(feature = "protocols")]
    pub grpc_descriptor_pool: Option<prost_reflect::DescriptorPool>,
    /// Optional SSRF policy for telemetry collector endpoints (Swarm Note N1: derived strictly
    /// from `OperatorPolicy::allow_hosts` + `OperatorPolicy::cidrs`, never `spec.safety.allow_hosts`).
    /// When `None`, falls back to `effective_policy.cidrs` with `allow_hosts: Vec::new()`.
    pub telemetry_ssrf_policy: Option<SsrfPolicy>,
    /// Whether `telemetry.metrics_server` is permitted (`true` by default; `false` in MCP sandbox).
    pub allow_metrics_server: bool,
    /// Whether telemetry export/metrics server compilation is enabled (`true` by default; `false` on cluster workers).
    pub allow_telemetry_export: bool,
    /// Whether Rhai scripting hooks are permitted (`true` by default; `false` in MCP sandbox).
    pub allow_scripting: bool,
    /// Whether WASM hooks (`wasm_path` / `wasm_inline`) are permitted (`true` by default;
    /// `false` in the MCP sandbox unless `--allow-wasm`). Independent of `allow_scripting`.
    pub allow_wasm: bool,
    /// Pre-loaded `.wasm` hook modules keyed by the spec's `wasm_path` string (MCP jail reads or
    /// cluster `StreamWasmBundle`). When `Some`, `wasm_path` hooks never read the filesystem and
    /// any path missing from the map is an error.
    pub preloaded_wasm_modules: Option<Arc<BTreeMap<String, Arc<[u8]>>>>,
    /// Optional operator ceiling on `hooks.max_operations`.
    pub max_hook_operations: Option<u64>,
    /// Optional cap on pooled gRPC client connections per worker slice.
    pub max_grpc_connections: Option<usize>,
    /// Optional cap on pooled WebSocket client connections per worker slice.
    pub max_ws_connections: Option<usize>,
    /// Optional pre-seeded lock-free [`SharedVars`] (e.g. cluster worker `WorkerSecretStore::shared_vars`).
    pub shared_vars: Option<SharedVars>,
    /// Source for auth secret files (JWT keys, mTLS PEMs, SA keys). MCP mode pre-loads jailed
    /// bytes and forbids filesystem reads (ADR-0015).
    pub secret_files: crate::engine::secret_files::SecretFileSource,
    /// Pre-loaded mTLS client cert & key PEM bytes (cluster worker mode via `SecretSet`).
    pub preloaded_client_cert_pem: Option<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)>,
    /// Skip spawning the mTLS file watcher / SIGHUP task (cluster worker mode).
    pub disable_cert_watcher: bool,
    /// Filtered environment lookup for AWS credential resolution (`auth.aws_sigv4` and
    /// object-store feeders). `None` defaults to process environment.
    pub aws_env: Option<crate::transport::aws_credentials::EnvLookup>,
    /// Cluster worker feeder shards keyed by feeder name (M9 #151). A feeder listed here is
    /// opened with [`Feeder::open_shard`](crate::feeders::Feeder::open_shard) (only its `[byte_start, byte_end)` slice is read);
    /// every other feeder opens in full. Naming a feeder absent from the spec is an error.
    pub feeder_shards: BTreeMap<String, crate::feeders::FeederShard>,
    /// Secret file source for feeder `object_store.credentials_file` reads only (cluster
    /// workers pre-load coordinator-sent contents so they never read their own filesystem).
    /// `None` = use [`Self::secret_files`].
    pub feeder_secret_files: Option<crate::engine::secret_files::SecretFileSource>,
    /// Shared LLM cost ledger (#120), e.g. one ledger across every `run --repeat` iteration so the
    /// `--max-cost-usd` budget is cumulative. When `None` the runner creates its own ledger from
    /// `EffectivePolicy::max_estimated_cost_usd`.
    #[cfg(feature = "llm")]
    pub cost_ledger: Option<Arc<crate::safety::CostLedger>>,
    /// Whether zero-work phases (e.g. `vus: 0`, `rate: 0`, `max_in_flight: Some(0)`, or `0`
    /// gRPC/WS connections) should sleep for `schedule.duration()` (cancellable on shutdown)
    /// instead of skipping immediately (`false` by default; enabled on cluster workers so
    /// multi-phase timelines remain synchronized across workers).
    pub sleep_zero_work_phases: bool,
}

impl std::fmt::Debug for RunnerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("RunnerOptions");
        #[cfg(feature = "protocols")]
        s.field(
            "has_grpc_descriptor_pool",
            &self.grpc_descriptor_pool.is_some(),
        );
        s.field("telemetry_ssrf_policy", &self.telemetry_ssrf_policy)
            .field("allow_metrics_server", &self.allow_metrics_server)
            .field("allow_telemetry_export", &self.allow_telemetry_export)
            .field("allow_scripting", &self.allow_scripting)
            .field("allow_wasm", &self.allow_wasm)
            .field(
                "preloaded_wasm_modules",
                &self.preloaded_wasm_modules.as_ref().map(|m| m.len()),
            )
            .field("max_hook_operations", &self.max_hook_operations)
            .field("max_grpc_connections", &self.max_grpc_connections)
            .field("max_ws_connections", &self.max_ws_connections)
            .field("has_shared_vars", &self.shared_vars.is_some())
            .field("secret_files", &self.secret_files)
            .field(
                "has_preloaded_client_cert_pem",
                &self.preloaded_client_cert_pem.is_some(),
            )
            .field("disable_cert_watcher", &self.disable_cert_watcher)
            .field("has_aws_env", &self.aws_env.is_some())
            .field("feeder_shards", &self.feeder_shards)
            .field("feeder_secret_files", &self.feeder_secret_files)
            .field("sleep_zero_work_phases", &self.sleep_zero_work_phases);
        #[cfg(feature = "llm")]
        s.field("has_cost_ledger", &self.cost_ledger.is_some());
        s.finish()
    }
}

impl Default for RunnerOptions {
    fn default() -> Self {
        Self {
            #[cfg(feature = "protocols")]
            grpc_descriptor_pool: None,
            telemetry_ssrf_policy: None,
            allow_metrics_server: true,
            allow_telemetry_export: true,
            allow_scripting: true,
            allow_wasm: true,
            preloaded_wasm_modules: None,
            max_hook_operations: None,
            max_grpc_connections: None,
            max_ws_connections: None,
            shared_vars: None,
            secret_files: crate::engine::secret_files::SecretFileSource::filesystem(),
            preloaded_client_cert_pem: None,
            disable_cert_watcher: false,
            aws_env: None,
            feeder_shards: BTreeMap::new(),
            feeder_secret_files: None,
            #[cfg(feature = "llm")]
            cost_ledger: None,
            sleep_zero_work_phases: false,
        }
    }
}

impl RunnerOptions {
    /// Set whether zero-work phases sleep for `schedule.duration()` instead of fast-skipping.
    #[must_use]
    pub const fn with_sleep_zero_work_phases(mut self, enabled: bool) -> Self {
        self.sleep_zero_work_phases = enabled;
        self
    }

    /// Set the telemetry collector SSRF policy (Swarm Note N1).
    #[must_use]
    pub fn with_telemetry_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.telemetry_ssrf_policy = Some(policy);
        self
    }

    /// Control whether `telemetry.metrics_server` is permitted.
    #[must_use]
    pub const fn with_allow_metrics_server(mut self, allow: bool) -> Self {
        self.allow_metrics_server = allow;
        self
    }

    /// Control whether telemetry export (`RemoteWriteExporter`/`OtlpExporter`/`MetricsServer`) is enabled.
    #[must_use]
    pub const fn with_allow_telemetry_export(mut self, allow: bool) -> Self {
        self.allow_telemetry_export = allow;
        self
    }

    /// Control whether Rhai scripting hooks are permitted.
    #[must_use]
    pub const fn with_allow_scripting(mut self, allow: bool) -> Self {
        self.allow_scripting = allow;
        self
    }

    /// Control whether WASM hooks are permitted (independent of Rhai `allow_scripting`).
    #[must_use]
    pub const fn with_allow_wasm(mut self, allow: bool) -> Self {
        self.allow_wasm = allow;
        self
    }

    /// Install pre-loaded `.wasm` modules keyed by `wasm_path`; forbids filesystem reads of
    /// `wasm_path` hooks (MCP mode, cluster workers).
    #[must_use]
    pub fn with_preloaded_wasm_modules(mut self, modules: BTreeMap<String, Arc<[u8]>>) -> Self {
        self.preloaded_wasm_modules = Some(Arc::new(modules));
        self
    }

    /// Set [`RunnerOptions::feeder_secret_files`] (feeder `credentials_file` reads only).
    #[must_use]
    pub fn with_feeder_secret_files(
        mut self,
        files: crate::engine::secret_files::SecretFileSource,
    ) -> Self {
        self.feeder_secret_files = Some(files);
        self
    }

    /// Install cluster worker feeder shards keyed by feeder name (M9 #151); see
    /// [`RunnerOptions::feeder_shards`].
    #[must_use]
    pub fn with_feeder_shards(
        mut self,
        shards: BTreeMap<String, crate::feeders::FeederShard>,
    ) -> Self {
        self.feeder_shards = shards;
        self
    }

    /// Set an optional ceiling on `hooks.max_operations`.
    #[must_use]
    pub const fn with_max_hook_operations(mut self, cap: u64) -> Self {
        self.max_hook_operations = Some(cap);
        self
    }

    /// Cap the number of pooled gRPC client slots per runner without altering `calls_per_connection`.
    #[must_use]
    pub const fn with_max_grpc_connections(mut self, max: usize) -> Self {
        self.max_grpc_connections = Some(max);
        self
    }

    /// Cap the number of pooled WebSocket client slots per runner.
    #[must_use]
    pub const fn with_max_ws_connections(mut self, max: usize) -> Self {
        self.max_ws_connections = Some(max);
        self
    }

    /// Share an LLM [`CostLedger`](crate::safety::CostLedger) across runners (#120).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn with_cost_ledger(mut self, ledger: Arc<crate::safety::CostLedger>) -> Self {
        self.cost_ledger = Some(ledger);
        self
    }

    /// Provide an external lock-free [`SharedVars`] handle (e.g. updated by cluster `SecretSetUpdate`).
    #[must_use]
    pub fn with_shared_vars(mut self, shared_vars: SharedVars) -> Self {
        self.shared_vars = Some(shared_vars);
        self
    }

    /// Serve auth secret files only from pre-loaded (jailed) bytes, forbidding filesystem reads
    /// (MCP mode; `path -> bytes` keyed by the spec's path string).
    #[must_use]
    pub fn with_preloaded_secret_files(
        mut self,
        files: std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Self {
        self.secret_files = crate::engine::secret_files::SecretFileSource::preloaded(files);
        self
    }

    /// Install pre-loaded mTLS client certificate & key PEM bytes (cluster worker mode via
    /// `SecretSet`). Automatically disables the filesystem cert watcher.
    #[must_use]
    pub fn with_preloaded_client_cert_pem(
        mut self,
        cert_pem: Vec<u8>,
        key_pem: zeroize::Zeroizing<Vec<u8>>,
    ) -> Self {
        self.preloaded_client_cert_pem = Some((cert_pem, key_pem));
        self.disable_cert_watcher = true;
        self
    }

    /// Control whether the mTLS client-certificate file watcher is skipped.
    #[must_use]
    pub const fn with_disable_cert_watcher(mut self, disable: bool) -> Self {
        self.disable_cert_watcher = disable;
        self
    }

    /// Set a filtered environment lookup for AWS credential resolution (`auth.aws_sigv4` and
    /// object-store feeders), preventing ambient process-env reads (e.g. MCP sandbox / cluster
    /// workers).
    #[must_use]
    pub fn with_aws_env(mut self, env: crate::transport::aws_credentials::EnvLookup) -> Self {
        self.aws_env = Some(env);
        self
    }
}
