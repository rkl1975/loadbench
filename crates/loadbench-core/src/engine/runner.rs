//! Multi-scenario workload runner: weighted selection, `extract` chaining,
//! `think_time` distributions, per-VU cookie isolation, feeders, retries, and `abort_on`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::f64::consts::PI;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hdrhistogram::Histogram;
use http::HeaderMap;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::watch;

use crate::config::{
    AbortOnConfig, ConfigError, ExecutorKind, ExtractFailurePolicy, PhaseConfig, RetryConfig, Spec,
    parse_duration,
};
use crate::engine::lifecycle::{
    AuthRefresher, CompiledStep, LifecycleError, SharedVars, ShutdownSignal, TeardownReport,
    evaluate_compiled_checks, execute_compiled_step, extract_from_json, new_shared_vars, run_setup,
    run_teardown, start_auth_refresh,
};
use crate::engine::pacer::{PacerConfig, PhaseSchedule, run_phase};
use crate::engine::retry::{
    AttemptOutcome, BackoffStrategy as EngineBackoff, RetryPolicy, execute_with_retry,
};
use crate::feeders::{Feeder, FeederError, FeederOutcome};
use crate::metrics::error_ring::{ErrorRecord, ErrorRingBuffer, RawErrorSample};
use crate::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use crate::safety::{
    EffectivePolicy, EphemeralTaintGuard, MaxRpsLimiter, Redactor, SsrfPolicy,
    is_sensitive_field_name,
};
use crate::transport::{
    ShutdownController, TransportConfig, TransportError, TransportPool, VuCookieJar,
};

/// Default minimum samples before `safety.abort_on` can trip.
pub const DEFAULT_ABORT_ON_MIN_SAMPLES: u64 = 20;

/// Errors raised while constructing or executing [`ScenarioRunner`].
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
struct CompiledScenarioStep {
    compiled: CompiledStep,
    think_time: Option<ThinkTime>,
}

#[derive(Debug, Clone)]
struct CompiledScenario {
    name: String,
    weight: u64,
    on_extract_failure: ExtractFailurePolicy,
    retry_policy: Option<RetryPolicy>,
    steps: Vec<CompiledScenarioStep>,
}

/// Cumulative-weight selector for `scenarios[].weight`.
#[derive(Debug, Clone)]
struct WeightedSelector {
    cumulative: Vec<u64>,
    total: u64,
}

impl WeightedSelector {
    fn from_scenarios(scenarios: &[CompiledScenario]) -> Result<Self, RunnerError> {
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

    fn select<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        let r = rng.random_range(0..self.total);
        self.cumulative.partition_point(|&c| c <= r)
    }
}

/// Per-VU isolated cookie jar registry.
#[derive(Debug, Default)]
struct CookieJarPool {
    jars: RwLock<HashMap<usize, Arc<VuCookieJar>>>,
}

impl CookieJarPool {
    fn get_or_create(&self, vu_id: usize) -> Arc<VuCookieJar> {
        if let Some(existing) = self
            .jars
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&vu_id)
        {
            return Arc::clone(existing);
        }
        let mut guard = self.jars.write().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            guard
                .entry(vu_id)
                .or_insert_with(|| Arc::new(VuCookieJar::new())),
        )
    }
}

/// Sliding-window `safety.abort_on` circuit breaker.
#[derive(Debug)]
struct AbortOnTracker {
    error_rate: f64,
    window: Duration,
    min_samples: u64,
    samples: Mutex<VecDeque<(Instant, bool)>>,
    tripped: AtomicBool,
}

impl AbortOnTracker {
    fn new(cfg: &AbortOnConfig) -> Result<Self, ConfigError> {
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
    fn record(&self, is_failure: bool) -> bool {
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

    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }
}

/// Live metrics snapshot from a running or completed [`ScenarioRunner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

/// Summary metrics produced by a [`ScenarioRunner`] execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub aborted_by_circuit_breaker: bool,
    pub aborted_by_sigint: bool,
    pub feeder_exhausted_error: bool,
    pub teardown: TeardownSummary,
    pub errors: Vec<ErrorRecord>,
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

struct RunnerRuntime {
    target_base: String,
    scenarios: Vec<CompiledScenario>,
    selector: WeightedSelector,
    pool: Arc<TransportPool>,
    teardown_pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    redactor: Redactor,
    shared_vars: SharedVars,
    cookies: CookieJarPool,
    feeders: Vec<(String, Arc<Feeder>)>,
    limiter: ArcSwap<MaxRpsLimiter>,
    policy_throttled_total: AtomicU64,
    abort_on: Option<AbortOnTracker>,
    shutdown_signal: Arc<ShutdownSignal>,
    error_ring: ErrorRingBuffer,
    http_reqs_total: AtomicU64,
    http_req_failed: AtomicU64,
    retries_total: AtomicU64,
    check_failures_total: AtomicU64,
    extract_failures_total: AtomicU64,
    completed_iterations: AtomicU64,
    status_1xx: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    status_transport_error: AtomicU64,
    feeder_exhausted_error: AtomicBool,
    service_hist: Mutex<Histogram<u64>>,
    co_hist: Mutex<Histogram<u64>>,
}

/// End-to-end scenario runner coordinating `setup`, `auth`, `phases`, `teardown`, and metrics.
pub struct ScenarioRunner {
    spec: Spec,
    effective_policy: EffectivePolicy,
    runtime: Arc<RunnerRuntime>,
}

impl ScenarioRunner {
    /// Construct a [`ScenarioRunner`] from a validated [`Spec`], [`EffectivePolicy`],
    /// optional [`SsrfPolicy`], [`Redactor`], and [`TransportConfig`].
    pub async fn new(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
    ) -> Result<Self, RunnerError> {
        let mut feeders = Vec::with_capacity(spec.feeders.len());
        for (name, cfg) in &spec.feeders {
            let opts = crate::feeders::FeederOptions {
                ssrf_policy: ssrf_policy.clone(),
                ..crate::feeders::FeederOptions::default()
            };
            let feeder = Feeder::open_with_options(name.clone(), cfg.clone(), opts).await?;
            feeders.push((name.clone(), Arc::new(feeder)));
        }
        Self::new_with_feeders(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] using pre-opened [`Feeder`] instances (e.g. opened via `cap-std`).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_feeders(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        feeders: Vec<(String, Arc<Feeder>)>,
    ) -> Result<Self, RunnerError> {
        let mut compiled_scenarios = Vec::with_capacity(spec.scenarios.len());
        for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
            let mut steps = Vec::with_capacity(sc.steps.len());
            for (st_idx, st) in sc.steps.iter().enumerate() {
                let path = format!("/scenarios/{sc_idx}/steps/{st_idx}");
                let compiled = CompiledStep::compile(st, st_idx, &path)?;
                let think_time = st
                    .think_time
                    .as_deref()
                    .map(|raw| ThinkTime::parse(raw, &format!("{path}/think_time")))
                    .transpose()?;
                steps.push(CompiledScenarioStep {
                    compiled,
                    think_time,
                });
            }
            compiled_scenarios.push(CompiledScenario {
                name: sc.name.clone(),
                weight: sc.weight.unwrap_or(1),
                on_extract_failure: sc.on_extract_failure,
                retry_policy: sc.retry_on.as_ref().map(to_retry_policy),
                steps,
            });
        }

        let selector = WeightedSelector::from_scenarios(&compiled_scenarios)?;

        let workload_shutdown = ShutdownController::new();
        let teardown_shutdown = ShutdownController::new();
        let shutdown_signal =
            ShutdownSignal::new(workload_shutdown.clone(), teardown_shutdown.clone());

        let mut pool =
            TransportPool::new(transport_config.clone(), dns.clone(), workload_shutdown)?;
        let mut teardown_pool = TransportPool::new(transport_config, dns, teardown_shutdown)?;
        if let Some(policy) = ssrf_policy.clone() {
            pool = pool.with_ssrf_policy(policy.clone());
            teardown_pool = teardown_pool.with_ssrf_policy(policy);
        }

        let abort_on = effective_policy
            .abort_on
            .as_ref()
            .map(AbortOnTracker::new)
            .transpose()?;

        let service_hist =
            new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
        let co_hist = new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;

        let runtime = Arc::new(RunnerRuntime {
            target_base: spec.target.clone(),
            scenarios: compiled_scenarios,
            selector,
            pool: Arc::new(pool),
            teardown_pool: Arc::new(teardown_pool),
            ssrf_policy,
            redactor,
            shared_vars: new_shared_vars(BTreeMap::new()),
            cookies: CookieJarPool::default(),
            feeders,
            limiter: ArcSwap::from_pointee(effective_policy.limiter()),
            policy_throttled_total: AtomicU64::new(0),
            abort_on,
            shutdown_signal,
            error_ring: ErrorRingBuffer::new(error_ring_capacity),
            http_reqs_total: AtomicU64::new(0),
            http_req_failed: AtomicU64::new(0),
            retries_total: AtomicU64::new(0),
            check_failures_total: AtomicU64::new(0),
            extract_failures_total: AtomicU64::new(0),
            completed_iterations: AtomicU64::new(0),
            status_1xx: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            status_transport_error: AtomicU64::new(0),
            feeder_exhausted_error: AtomicBool::new(false),
            service_hist: Mutex::new(service_hist),
            co_hist: Mutex::new(co_hist),
        });

        Ok(Self {
            spec,
            effective_policy,
            runtime,
        })
    }

    /// Access the two-stage [`ShutdownSignal`] (e.g. to simulate `SIGINT` in tests).
    #[must_use]
    pub fn shutdown_signal(&self) -> &Arc<ShutdownSignal> {
        &self.runtime.shutdown_signal
    }

    /// Dynamically update the `max_rps` rate ceiling at runtime (e.g. via MCP `scale_load`).
    pub fn set_max_rps(&self, max_rps: Option<u64>) {
        self.runtime
            .limiter
            .store(Arc::new(MaxRpsLimiter::new(max_rps)));
    }

    /// Read a live snapshot of counters and service latency percentiles.
    #[must_use]
    pub fn live_metrics(&self) -> LiveMetricsSnapshot {
        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };
        let (p50, p95, p99, max_ms) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let max_ms = if h.is_empty() {
                0.0
            } else {
                h.max() as f64 / 1000.0
            };
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
                max_ms,
            )
        };
        LiveMetricsSnapshot {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            max_service_ms: max_ms,
            status_1xx: self.runtime.status_1xx.load(Ordering::Relaxed),
            status_2xx: self.runtime.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.runtime.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.runtime.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.runtime.status_5xx.load(Ordering::Relaxed),
            status_transport_error: self.runtime.status_transport_error.load(Ordering::Relaxed),
            in_flight_requests: self.runtime.pool.shutdown().in_flight() as u64,
            open_pool_connections: self.runtime.pool.open_connections() as u64,
            max_rps: self.runtime.limiter.load().max_rps(),
            aborted_by_circuit_breaker: self
                .runtime
                .abort_on
                .as_ref()
                .is_some_and(AbortOnTracker::is_tripped),
            aborted_by_sigint: self.runtime.shutdown_signal.stage() >= 1,
        }
    }

    /// Execute `--dry-run`: compile everything, pull 1 preview row from each feeder,
    /// render step templates without sending any network traffic.
    pub async fn dry_run(&self) -> Result<DryRunSummary, RunnerError> {
        let mut ctx = (**self.runtime.shared_vars.load()).clone();
        let mut feeder_cols = BTreeMap::new();
        for (name, feeder) in &self.runtime.feeders {
            feeder_cols.insert(name.clone(), feeder.headers().len());
            if let FeederOutcome::Row(row) = feeder.next_row(0).await? {
                ctx.insert_feeder_row(name, &row.values);
            }
        }

        let mut rendered_preview_urls = Vec::new();
        for sc in &self.runtime.scenarios {
            for st in &sc.steps {
                if let Ok((_, url)) = st.compiled.render_request(&self.runtime.target_base, &ctx) {
                    rendered_preview_urls.push(self.runtime.redactor.scrub_url(&url));
                } else {
                    rendered_preview_urls.push(format!(
                        "{}{}",
                        self.runtime.target_base.trim_end_matches('/'),
                        st.compiled.raw_path
                    ));
                }
            }
        }

        Ok(DryRunSummary {
            target: self.spec.target.clone(),
            scenarios: self.runtime.scenarios.len(),
            phases: self.spec.phases.len(),
            feeders: feeder_cols,
            rendered_preview_urls,
        })
    }

    /// Execute `--smoke`: 1 VU for 1 iteration, returning a redacted [`SmokeTrace`].
    pub async fn run_smoke(&self) -> Result<SmokeTrace, RunnerError> {
        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher = if let Some(auth) = &self.spec.auth {
            Some(
                start_auth_refresh(
                    auth,
                    &self.runtime.target_base,
                    Arc::clone(&self.runtime.pool),
                    self.runtime.ssrf_policy.clone(),
                    Arc::clone(&self.runtime.shared_vars),
                    self.runtime.redactor.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        let mut trace_steps = Vec::new();
        let mut all_ok = true;
        if let Some(sc) = self.runtime.scenarios.first() {
            let mut taint_guard = self.runtime.redactor.ephemeral_guard();
            let mut ctx = (**self.runtime.shared_vars.load()).clone();
            for (name, feeder) in &self.runtime.feeders {
                if let FeederOutcome::Row(row) = feeder.next_row(0).await? {
                    for val in row.sensitive_values() {
                        taint_guard.add_ephemeral_secret(val);
                    }
                    ctx.insert_feeder_row(name, &row.values);
                }
            }
            let cookies = self.runtime.cookies.get_or_create(0);

            for st in &sc.steps {
                let step_start = Instant::now();
                let (req, url) = match st.compiled.render_request(&self.runtime.target_base, &ctx) {
                    Ok(r) => r,
                    Err(err) => {
                        all_ok = false;
                        trace_steps.push(SmokeStepTrace {
                            scenario: sc.name.clone(),
                            step: taint_guard.scrub_url(&st.compiled.label),
                            method: st.compiled.method.to_string(),
                            url: self.runtime.target_base.clone(),
                            status: None,
                            duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                            request_headers: Vec::new(),
                            response_headers: Vec::new(),
                            response_body_snippet: None,
                            error: Some(taint_guard.scrub_str(&err.to_string())),
                        });
                        break;
                    }
                };
                let req_hdrs = header_map_to_pairs(&req.headers);

                match execute_compiled_step(
                    &self.runtime.pool,
                    0,
                    0,
                    req,
                    Some(&cookies),
                    self.runtime.ssrf_policy.as_ref(),
                )
                .await
                {
                    Ok(resp) => {
                        let status = resp.status.as_u16();
                        let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                        let mut step_err = None;
                        if let Err(chk_err) = evaluate_compiled_checks(
                            &st.compiled.checks,
                            status,
                            json_body.as_ref(),
                        ) {
                            all_ok = false;
                            step_err = Some(taint_guard.scrub_str(&chk_err.to_string()));
                        } else if st.compiled.checks.is_empty() && status >= 400 {
                            all_ok = false;
                            step_err = Some(format!("HTTP {status}"));
                        }

                        match extract_from_json(
                            &st.compiled.label,
                            &st.compiled.extracts,
                            json_body.as_ref(),
                        ) {
                            Ok(extracted) => {
                                for (name, val, is_secret) in extracted {
                                    taint_guard.taint_extract(&name, &val, is_secret);
                                    ctx.insert(name, val);
                                }
                            }
                            Err(ext_err) => {
                                all_ok = false;
                                step_err = Some(taint_guard.scrub_str(&ext_err.to_string()));
                            }
                        }

                        let resp_hdrs = header_map_to_pairs(&resp.headers);
                        let body_snip = if resp.body.is_empty() {
                            None
                        } else {
                            let s =
                                String::from_utf8_lossy(&resp.body[..resp.body.len().min(1024)]);
                            Some(taint_guard.scrub_str(&s))
                        };

                        trace_steps.push(SmokeStepTrace {
                            scenario: sc.name.clone(),
                            step: taint_guard.scrub_url(&st.compiled.label),
                            method: st.compiled.method.to_string(),
                            url: taint_guard.scrub_url(&url),
                            status: Some(status),
                            duration_ms: resp.duration.as_secs_f64() * 1000.0,
                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                            response_headers: taint_guard.scrub_headers(&resp_hdrs),
                            response_body_snippet: body_snip,
                            error: step_err,
                        });
                    }
                    Err(err) => {
                        all_ok = false;
                        trace_steps.push(SmokeStepTrace {
                            scenario: sc.name.clone(),
                            step: taint_guard.scrub_url(&st.compiled.label),
                            method: st.compiled.method.to_string(),
                            url: taint_guard.scrub_url(&url),
                            status: None,
                            duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                            response_headers: Vec::new(),
                            response_body_snippet: None,
                            error: Some(taint_guard.scrub_str(&err.to_string())),
                        });
                        break;
                    }
                }
            }
        }

        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }
        let graceful_stop = self.spec.timeouts.graceful_stop_duration()?;
        let _ = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        Ok(SmokeTrace {
            passed: all_ok,
            steps: trace_steps,
        })
    }

    /// Execute the full `setup` -> `auth` -> `phases` -> `teardown` lifecycle.
    pub async fn run(&self, install_ctrl_c: bool) -> Result<RunSummary, RunnerError> {
        let ctrl_c_handle = if install_ctrl_c {
            Some(self.runtime.shutdown_signal.spawn_ctrl_c_listener())
        } else {
            None
        };

        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher: Option<AuthRefresher> = if let Some(auth) = &self.spec.auth {
            Some(
                start_auth_refresh(
                    auth,
                    &self.runtime.target_base,
                    Arc::clone(&self.runtime.pool),
                    self.runtime.ssrf_policy.clone(),
                    Arc::clone(&self.runtime.shared_vars),
                    self.runtime.redactor.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        let (pacer_cancel_tx, pacer_cancel_rx) = watch::channel(false);
        let mut sig_rx = self.runtime.shutdown_signal.subscribe();
        let cancel_bridge = tokio::spawn(async move {
            loop {
                if *sig_rx.borrow() >= 1 {
                    let _ = pacer_cancel_tx.send(true);
                    break;
                }
                if sig_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        let mut total_dropped = 0u64;
        for (phase_idx, phase) in self.spec.phases.iter().enumerate() {
            if self.runtime.shutdown_signal.stage() >= 1 {
                break;
            }
            let schedule =
                build_phase_schedule(phase, phase_idx, self.effective_policy.max_in_flight)?;
            let record_metrics = phase.record_metrics;
            let rt = Arc::clone(&self.runtime);

            let summary = run_phase(
                schedule,
                PacerConfig::default(),
                pacer_cancel_rx.clone(),
                move |iter_ctx| {
                    let rt = Arc::clone(&rt);
                    async move {
                        execute_iteration(rt, iter_ctx, record_metrics).await;
                    }
                },
            )
            .await;

            total_dropped = total_dropped.saturating_add(summary.dropped_iterations);
        }

        cancel_bridge.abort();
        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }

        let graceful_stop = self.spec.timeouts.graceful_stop_duration()?;
        let teardown_report = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        if let Some(h) = ctrl_c_handle {
            h.abort();
        }

        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };

        let (p50, p95, p99) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
            )
        };
        let p95_co = {
            let h = self
                .runtime
                .co_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            h.value_at_quantile(0.95) as f64 / 1000.0
        };

        Ok(RunSummary {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            dropped_iterations: total_dropped,
            interrupted_iterations: self.runtime.pool.shutdown().interrupted_iterations(),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            p95_co_ms: p95_co,
            aborted_by_circuit_breaker: self
                .runtime
                .abort_on
                .as_ref()
                .is_some_and(AbortOnTracker::is_tripped),
            aborted_by_sigint: self.runtime.shutdown_signal.stage() >= 1,
            feeder_exhausted_error: self.runtime.feeder_exhausted_error.load(Ordering::Relaxed),
            teardown: teardown_report.into(),
            errors: self.runtime.error_ring.snapshot(),
        })
    }
}

async fn execute_iteration(
    rt: Arc<RunnerRuntime>,
    mut iter_ctx: crate::engine::pacer::IterationContext,
    record_metrics: bool,
) {
    let scenario_idx = {
        let mut rng = rand::rng();
        rt.selector.select(&mut rng)
    };
    let scenario = &rt.scenarios[scenario_idx];
    let vu_id = iter_ctx.vu_id;
    let cookies = rt.cookies.get_or_create(vu_id);

    let mut taint_guard = rt.redactor.ephemeral_guard();
    let mut ctx = (**rt.shared_vars.load()).clone();

    for (feeder_name, feeder) in &rt.feeders {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(feeder_name, &row.values);
            }
            Ok(FeederOutcome::ExhaustedStop) => {
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
            Ok(FeederOutcome::ExhaustedError) => {
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
            Err(err) => {
                rt.error_ring.record_with_guard(
                    RawErrorSample {
                        scenario: &scenario.name,
                        step: "feeder",
                        method: "FEEDER",
                        url: feeder_name,
                        status: None,
                        error: &err.to_string(),
                        request_headers: &[],
                        request_body: None,
                        response_headers: &[],
                        response_body: None,
                    },
                    &taint_guard,
                );
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
        }
    }

    for (step_idx, step) in scenario.steps.iter().enumerate() {
        if rt.shutdown_signal.stage() >= 1 {
            break;
        }
        if rt.limiter.load().check().is_err() {
            rt.policy_throttled_total.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let (req, url) = match step.compiled.render_request(&rt.target_base, &ctx) {
            Ok(r) => r,
            Err(err) => {
                record_step_error(
                    &rt,
                    &taint_guard,
                    &scenario.name,
                    &step.compiled.label,
                    step.compiled.method.as_ref(),
                    &rt.target_base,
                    None,
                    &err.to_string(),
                    &[],
                    None,
                    &[],
                    None,
                );
                break;
            }
        };

        let req_hdrs = header_map_to_pairs(&req.headers);
        let req_body_bytes = match &req.body {
            crate::transport::RequestBody::Bytes(b) => Some(b.as_ref()),
            _ => None,
        };

        let pool = Arc::clone(&rt.pool);
        let ssrf = rt.ssrf_policy.as_ref();
        let cookies_ref = Some(cookies.as_ref());
        let retry_res = execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
            let req = req.clone();
            let pool = Arc::clone(&pool);
            async move {
                let r =
                    execute_compiled_step(&pool, vu_id as u64, vu_id, req, cookies_ref, ssrf).await;
                let outcome = match &r {
                    Ok(resp) => AttemptOutcome {
                        status: Some(resp.status.as_u16()),
                        retry_after: parse_retry_after(&resp.headers),
                        transport_error: false,
                    },
                    Err(_) => AttemptOutcome {
                        status: None,
                        retry_after: None,
                        transport_error: true,
                    },
                };
                (r, outcome)
            }
        })
        .await;

        if retry_res.retries_total > 0 {
            rt.retries_total
                .fetch_add(retry_res.retries_total, Ordering::Relaxed);
        }
        rt.http_reqs_total
            .fetch_add(retry_res.http_reqs_total, Ordering::Relaxed);
        let outcome = retry_res.final_output;

        let mut step_failed = false;
        match outcome {
            Ok(resp) => {
                let sample = iter_ctx.clock.record_step(step_idx, resp.duration);
                if record_metrics {
                    record_latency(&rt.service_hist, sample.service_latency);
                    record_latency(&rt.co_hist, sample.co_corrected_latency);
                }

                let status = resp.status.as_u16();
                match status {
                    100..=199 => {
                        rt.status_1xx.fetch_add(1, Ordering::Relaxed);
                    }
                    200..=299 => {
                        rt.status_2xx.fetch_add(1, Ordering::Relaxed);
                    }
                    300..=399 => {
                        rt.status_3xx.fetch_add(1, Ordering::Relaxed);
                    }
                    400..=499 => {
                        rt.status_4xx.fetch_add(1, Ordering::Relaxed);
                    }
                    500..=599 => {
                        rt.status_5xx.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                let resp_hdrs = header_map_to_pairs(&resp.headers);
                let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

                if let Err(chk_err) =
                    evaluate_compiled_checks(&step.compiled.checks, status, json_body.as_ref())
                {
                    step_failed = true;
                    rt.check_failures_total.fetch_add(1, Ordering::Relaxed);
                    record_step_error(
                        &rt,
                        &taint_guard,
                        &scenario.name,
                        &step.compiled.label,
                        step.compiled.method.as_ref(),
                        &url,
                        Some(status),
                        &chk_err.to_string(),
                        &req_hdrs,
                        req_body_bytes,
                        &resp_hdrs,
                        Some(&resp.body),
                    );
                } else if step.compiled.checks.is_empty() && status >= 400 {
                    step_failed = true;
                    record_step_error(
                        &rt,
                        &taint_guard,
                        &scenario.name,
                        &step.compiled.label,
                        step.compiled.method.as_ref(),
                        &url,
                        Some(status),
                        &format!("HTTP status {status}"),
                        &req_hdrs,
                        req_body_bytes,
                        &resp_hdrs,
                        Some(&resp.body),
                    );
                }

                match extract_from_json(
                    &step.compiled.label,
                    &step.compiled.extracts,
                    json_body.as_ref(),
                ) {
                    Ok(extracted) => {
                        for (name, val, is_secret) in extracted {
                            taint_guard.taint_extract(&name, &val, is_secret);
                            if is_secret || is_sensitive_field_name(&name) {
                                // Ensure extracted secret is also scrubbed if needed.
                                taint_guard.add_ephemeral_secret(&val);
                            }
                            ctx.insert(name, val);
                        }
                    }
                    Err(ext_err) => {
                        step_failed = true;
                        rt.extract_failures_total.fetch_add(1, Ordering::Relaxed);
                        record_step_error(
                            &rt,
                            &taint_guard,
                            &scenario.name,
                            &step.compiled.label,
                            step.compiled.method.as_ref(),
                            &url,
                            Some(status),
                            &ext_err.to_string(),
                            &req_hdrs,
                            req_body_bytes,
                            &resp_hdrs,
                            Some(&resp.body),
                        );
                        if scenario.on_extract_failure == ExtractFailurePolicy::AbortIteration {
                            if let Some(tracker) = &rt.abort_on
                                && tracker.record(true)
                            {
                                rt.shutdown_signal.trigger_graceful_stop();
                            }
                            break;
                        }
                    }
                }
            }
            Err(TransportError::Interrupted) => {
                break;
            }
            Err(err) => {
                rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
                step_failed = true;
                record_step_error(
                    &rt,
                    &taint_guard,
                    &scenario.name,
                    &step.compiled.label,
                    step.compiled.method.as_ref(),
                    &url,
                    None,
                    &err.to_string(),
                    &req_hdrs,
                    req_body_bytes,
                    &[],
                    None,
                );
            }
        }

        if let Some(tracker) = &rt.abort_on
            && tracker.record(step_failed)
        {
            rt.shutdown_signal.trigger_graceful_stop();
            break;
        }

        if let Some(think) = step.think_time {
            let dur = {
                let mut rng = rand::rng();
                think.sample(&mut rng)
            };
            if !dur.is_zero() {
                let mut sig_rx = rt.shutdown_signal.subscribe();
                tokio::select! {
                    biased;
                    _ = wait_for_stop(&mut sig_rx) => break,
                    _ = tokio::time::sleep(dur) => {}
                }
            }
        }
    }

    rt.completed_iterations.fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn record_step_error(
    rt: &RunnerRuntime,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &str,
    step: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
) {
    rt.http_req_failed.fetch_add(1, Ordering::Relaxed);
    rt.error_ring.record_with_guard(
        RawErrorSample {
            scenario,
            step,
            method,
            url,
            status,
            error,
            request_headers: req_hdrs,
            request_body: req_body,
            response_headers: resp_hdrs,
            response_body: resp_body,
        },
        taint_guard,
    );
}

async fn wait_for_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn record_latency(hist: &Mutex<Histogram<u64>>, d: Duration) {
    let us = (d.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let mut guard = hist.lock().unwrap_or_else(|p| p.into_inner());
    let _ = guard.record(us);
}

fn header_map_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::engine::retry::parse_retry_after_seconds)
}

fn to_retry_policy(cfg: &RetryConfig) -> RetryPolicy {
    let backoff = match cfg.backoff {
        crate::config::BackoffStrategy::Exponential => EngineBackoff::Exponential,
        crate::config::BackoffStrategy::Fixed => EngineBackoff::Fixed,
    };
    RetryPolicy::new(
        cfg.statuses.clone(),
        cfg.max_retries.unwrap_or(0) as u32,
        backoff,
    )
}

fn build_phase_schedule(
    phase: &PhaseConfig,
    phase_idx: usize,
    policy_max_in_flight: Option<u64>,
) -> Result<PhaseSchedule, ConfigError> {
    let dur = parse_duration(&phase.duration, &format!("/phases/{phase_idx}/duration"))?;
    let cap_in_flight = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize).max(1);
        match policy_max_in_flight {
            Some(cap) => base.min((cap as usize).max(1)),
            None => base,
        }
    };

    match phase.executor {
        ExecutorKind::ConstantArrivalRate => {
            let rate = phase.rate.unwrap_or(1) as f64;
            let max_in_flight = cap_in_flight(phase.max_in_flight, (rate as usize).max(64));
            Ok(PhaseSchedule::ConstantArrivalRate {
                rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::RampingArrivalRate => {
            let start_rate = phase.start_rate.unwrap_or(0) as f64;
            let end_rate = phase.end_rate.unwrap_or(1) as f64;
            let peak = start_rate.max(end_rate) as usize;
            let max_in_flight = cap_in_flight(phase.max_in_flight, peak.max(64));
            Ok(PhaseSchedule::RampingArrivalRate {
                start_rate,
                end_rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::ConstantVus => {
            let vus = cap_in_flight(phase.vus, 1);
            Ok(PhaseSchedule::ConstantVus { vus, duration: dur })
        }
        ExecutorKind::RampingVus => {
            let start_vus = cap_in_flight(phase.start_vus, 0);
            let end_vus = cap_in_flight(phase.end_vus, 1);
            Ok(PhaseSchedule::RampingVus {
                start_vus,
                end_vus,
                duration: dur,
            })
        }
    }
}

/// Evaluate simple `thresholds` strings against a [`RunSummary`].
///
/// Supports `http_req_failed <op> <val>`, `http_req_duration <op> <dur>`,
/// `policy_throttled_total <op> <val>`, and `dropped_iterations <op> <val>`.
pub fn evaluate_run_thresholds(thresholds: &[String], summary: &RunSummary) -> bool {
    for expr in thresholds {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 3 {
            continue;
        }
        let metric = parts[0].split('{').next().unwrap_or(parts[0]);
        let op = parts[1];
        let rhs_raw = parts[2];

        let lhs = match metric {
            "http_req_failed" => summary.error_rate,
            "http_req_duration" | "http_req_service_duration" => summary.p95_service_ms,
            "iteration_co_duration" => summary.p95_co_ms,
            "policy_throttled_total" => summary.policy_throttled_total as f64,
            "dropped_iterations" => summary.dropped_iterations as f64,
            _ => continue,
        };

        let rhs = if let Some(ms) = rhs_raw.strip_suffix("ms") {
            ms.parse::<f64>().unwrap_or(0.0)
        } else if let Some(s) = rhs_raw.strip_suffix('s') {
            s.parse::<f64>().unwrap_or(0.0) * 1000.0
        } else if let Some(pct) = rhs_raw.strip_suffix('%') {
            pct.parse::<f64>().unwrap_or(0.0) / 100.0
        } else {
            rhs_raw.parse::<f64>().unwrap_or(0.0)
        };

        let ok = match op {
            "<" => lhs < rhs,
            "<=" => lhs <= rhs,
            ">" => lhs > rhs,
            ">=" => lhs >= rhs,
            "==" => (lhs - rhs).abs() < f64::EPSILON,
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn think_time_parses_all_distributions_and_samples_non_negative() {
        let mut rng = rand::rng();

        let fixed = ThinkTime::parse("50ms", "/think_time").unwrap();
        assert_eq!(fixed.sample(&mut rng), Duration::from_millis(50));

        let uniform = ThinkTime::parse("uniform(10ms, 30ms)", "/think_time").unwrap();
        for _ in 0..20 {
            let d = uniform.sample(&mut rng);
            assert!(d >= Duration::from_millis(10) && d <= Duration::from_millis(30));
        }

        let normal = ThinkTime::parse("normal(20ms, 5ms)", "/think_time").unwrap();
        for _ in 0..20 {
            let _ = normal.sample(&mut rng);
        }

        let exp = ThinkTime::parse("exponential(15ms)", "/think_time").unwrap();
        for _ in 0..20 {
            let _ = exp.sample(&mut rng);
        }

        assert!(ThinkTime::parse("uniform(50ms, 10ms)", "/think_time").is_err());
    }
}
