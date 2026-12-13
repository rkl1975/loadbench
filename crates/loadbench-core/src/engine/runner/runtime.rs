//! Shared mutable runtime state, protocol connection pools, cookie jars, and
//! live wall-clock tracking for [`ScenarioRunner`](super::ScenarioRunner).

#[cfg(feature = "protocols")]
use std::collections::BTreeMap;
use std::collections::HashMap;
#[cfg(feature = "telemetry")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hdrhistogram::Histogram;
#[cfg(feature = "protocols")]
use http::HeaderMap;
use tokio::sync::watch;

#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::engine::lifecycle::CompiledStep;
use crate::engine::lifecycle::{SharedVars, ShutdownSignal};
use crate::engine::pacer::{PacerControl, PhaseSchedule};
use crate::feeders::Feeder;
use crate::metrics::error_ring::ErrorRingBuffer;
use crate::metrics::histogram::HistogramAggregator;
#[cfg(feature = "http3")]
use crate::protocols::H3Client;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::ProtocolConnector;
#[cfg(feature = "protocols")]
use crate::protocols::{DynamicGrpcClient, WsConnection};
use crate::safety::{MaxRpsLimiter, Redactor, SsrfPolicy};
#[cfg(feature = "telemetry")]
use crate::telemetry::{OtlpExporter, RemoteWriteExporter};
use crate::transport::{TransportPool, VuCookieJar};

use super::types::{AbortOnTracker, CompiledScenario, WeightedSelector};

/// Per-VU isolated cookie jar registry.
#[derive(Debug, Default)]
pub(super) struct CookieJarPool {
    pub(super) jars: RwLock<HashMap<usize, Arc<VuCookieJar>>>,
}

impl CookieJarPool {
    pub(super) fn get_or_create(&self, vu_id: usize) -> Arc<VuCookieJar> {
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

pub(super) struct ScenarioMetricsRuntime {
    pub(super) http_reqs_total: AtomicU64,
    pub(super) http_req_failed: AtomicU64,
    pub(super) service_hist: Mutex<Histogram<u64>>,
    pub(super) co_hist: Mutex<Histogram<u64>>,
}

#[cfg(feature = "telemetry")]
pub(super) struct CompiledRemoteWrite {
    pub(super) endpoint: String,
    pub(super) interval: Duration,
    pub(super) exporter: Arc<RemoteWriteExporter>,
}

#[cfg(feature = "telemetry")]
pub(super) struct CompiledOtlp {
    pub(super) endpoint: String,
    pub(super) interval: Duration,
    pub(super) exporter: Arc<OtlpExporter>,
}

#[cfg(feature = "telemetry")]
pub(super) struct CompiledMetricsServer {
    pub(super) bind: SocketAddr,
    pub(super) auth_token: Option<String>,
}

#[cfg(feature = "telemetry")]
pub(super) struct TelemetryRuntime {
    pub(super) region: String,
    pub(super) ssrf_policy: SsrfPolicy,
    pub(super) remote_write: Option<CompiledRemoteWrite>,
    pub(super) otlp: Option<CompiledOtlp>,
    pub(super) metrics_server: Option<CompiledMetricsServer>,
    pub(super) active_metrics_server_addr: Mutex<Option<SocketAddr>>,
}

#[cfg(feature = "protocols")]
pub(super) struct CachedGrpcClient {
    pub(super) client: DynamicGrpcClient,
    pub(super) calls_used: usize,
}

#[cfg(feature = "protocols")]
#[derive(Default)]
pub(super) struct GrpcClientPool {
    pub(super) clients: RwLock<HashMap<(usize, http::Uri), GrpcClientSlot>>,
}

#[cfg(feature = "protocols")]
pub(super) type GrpcClientSlot = Arc<tokio::sync::Mutex<Option<CachedGrpcClient>>>;

#[cfg(feature = "protocols")]
impl GrpcClientPool {
    /// Channel slot for one `(slot_id, target_uri)` pair; channels never cross targets.
    pub(super) fn slot(&self, slot_id: usize, target: &http::Uri) -> GrpcClientSlot {
        let key = (slot_id, target.clone());
        if let Some(existing) = self
            .clients
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return Arc::clone(existing);
        }
        let mut guard = self.clients.write().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
        )
    }

    pub(super) async fn invalidate(&self, slot_id: usize, target: &http::Uri) {
        let slot = self.slot(slot_id, target);
        let mut guard = slot.lock().await;
        *guard = None;
    }
}

/// One gRPC base URL dialed by the scenario, with its own descriptors when reflection is used.
#[cfg(feature = "protocols")]
pub(super) struct GrpcTarget {
    pub(super) uri: http::Uri,
    pub(super) descriptor_pool: tokio::sync::OnceCell<prost_reflect::DescriptorPool>,
}

#[cfg(feature = "protocols")]
pub(super) struct GrpcRuntimeState {
    /// Keyed by the step's base URL (`CompiledStep::target_base`).
    pub(super) targets: BTreeMap<String, GrpcTarget>,
    pub(super) reflection_enabled: bool,
    pub(super) max_connections: Option<usize>,
    pub(super) clients: GrpcClientPool,
}

#[cfg(feature = "protocols")]
impl GrpcRuntimeState {
    pub(super) fn slot_id(&self, vu_id: usize) -> usize {
        match self.max_connections {
            Some(cap) if cap > 0 => vu_id % cap,
            _ => vu_id,
        }
    }
}

#[cfg(feature = "protocols")]
pub(super) struct CachedWsConnection {
    pub(super) uri: http::Uri,
    pub(super) headers: HeaderMap,
    pub(super) conn: WsConnection,
}

#[cfg(feature = "protocols")]
#[derive(Default)]
pub(super) struct WsClientPool {
    pub(super) slots: RwLock<HashMap<(usize, String), WsClientSlot>>,
}

#[cfg(feature = "protocols")]
pub(super) type WsClientSlot = Arc<tokio::sync::Mutex<Option<CachedWsConnection>>>;

#[cfg(feature = "protocols")]
impl WsClientPool {
    /// Connection slot for one `(slot_id, target)` pair; sockets never cross targets.
    pub(super) fn slot(&self, slot_id: usize, target: &str) -> WsClientSlot {
        let key = (slot_id, target.to_string());
        if let Some(existing) = self
            .slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return Arc::clone(existing);
        }
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
        )
    }

    pub(super) async fn close_all(&self) {
        let slots: Vec<_> = self
            .slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for slot in slots {
            let mut guard = slot.lock().await;
            if let Some(mut cached) = guard.take() {
                let _ = tokio::time::timeout(Duration::from_millis(200), cached.conn.close()).await;
            }
        }
    }
}

#[cfg(feature = "protocols")]
pub(super) struct WsRuntimeState {
    pub(super) max_connections: Option<usize>,
    pub(super) clients: WsClientPool,
}

#[cfg(feature = "protocols")]
impl WsRuntimeState {
    pub(super) fn slot_id(&self, vu_id: usize) -> usize {
        match self.max_connections {
            Some(cap) if cap > 0 => vu_id % cap,
            _ => vu_id,
        }
    }
}

pub(super) struct RunnerRuntime {
    pub(super) target_base: String,
    pub(super) scenarios: Vec<CompiledScenario>,
    pub(super) scenario_metrics: Vec<ScenarioMetricsRuntime>,
    pub(super) selector: WeightedSelector,
    pub(super) pool: Arc<TransportPool>,
    pub(super) teardown_pool: Arc<TransportPool>,
    #[cfg(feature = "protocols")]
    pub(super) protocol_connector: Arc<ProtocolConnector>,
    /// Dedicated connectors (and TLS session stores) for `kind: mixed` gRPC/WS/SSE/HTTP3 base URLs.
    #[cfg(any(feature = "protocols", feature = "http3"))]
    #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
    pub(super) target_connectors: HashMap<String, Arc<ProtocolConnector>>,
    #[cfg(feature = "http3")]
    pub(super) h3: Option<Arc<H3Client>>,
    #[cfg(feature = "http3")]
    pub(super) h3_targets: HashMap<String, Arc<H3Client>>,
    #[cfg(feature = "protocols")]
    pub(super) grpc: Option<GrpcRuntimeState>,
    #[cfg(feature = "protocols")]
    pub(super) ws: Option<WsRuntimeState>,
    pub(super) ssrf_policy: Option<SsrfPolicy>,
    pub(super) redactor: Redactor,
    pub(super) shared_vars: SharedVars,
    pub(super) secret_files: crate::engine::secret_files::SecretFileSource,
    pub(super) cookies: CookieJarPool,
    /// Feeders advanced once per iteration.
    pub(super) feeders: Vec<(String, Arc<Feeder>)>,
    /// Feeders drawn message-by-message by streaming gRPC steps.
    #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
    pub(super) stream_feeders: HashMap<String, Arc<Feeder>>,
    pub(super) limiter: ArcSwap<MaxRpsLimiter>,
    pub(super) policy_throttled_total: AtomicU64,
    pub(super) abort_on: Option<AbortOnTracker>,
    pub(super) shutdown_signal: Arc<ShutdownSignal>,
    pub(super) error_ring: ErrorRingBuffer,
    pub(super) http_reqs_total: AtomicU64,
    pub(super) http_req_failed: AtomicU64,
    pub(super) retries_total: AtomicU64,
    pub(super) check_failures_total: AtomicU64,
    pub(super) extract_failures_total: AtomicU64,
    pub(super) completed_iterations: AtomicU64,
    pub(super) status_1xx: AtomicU64,
    pub(super) status_2xx: AtomicU64,
    pub(super) status_3xx: AtomicU64,
    pub(super) status_4xx: AtomicU64,
    pub(super) status_5xx: AtomicU64,
    pub(super) status_transport_error: AtomicU64,
    pub(super) feeder_exhausted_error: AtomicBool,
    pub(super) service_hist: Mutex<Histogram<u64>>,
    pub(super) co_hist: Mutex<Histogram<u64>>,
    /// Open-loop dispatch lag (`IterationClock::dispatch_lag`) per metric-recording iteration.
    pub(super) dispatch_lag_hist: Mutex<Histogram<u64>>,
    pub(super) histogram_aggregator: Mutex<HistogramAggregator>,
    pub(super) active_vus: AtomicU64,
    pub(super) protocol_in_flight: AtomicU64,
    pub(super) telemetry_export_errors_total: AtomicU64,
    /// Aggregate of every LLM call outcome (see `engine::llm_exec`).
    #[cfg(feature = "llm")]
    pub(super) llm_stats: crate::engine::llm_exec::LlmRunStats,
    /// Aggregate of every `agentic_loop` task (see `engine::agentic`).
    #[cfg(feature = "llm")]
    pub(super) agentic_stats: crate::engine::agentic::AgenticRunStats,
    /// 3-phase nano-USD cost ledger every LLM call reserves against (#120).
    #[cfg(feature = "llm")]
    pub(super) cost_ledger: Arc<crate::safety::CostLedger>,
    /// `true` when at least one scenario step is an LLM request.
    #[cfg(feature = "llm")]
    pub(super) has_llm_steps: bool,
    #[cfg(feature = "telemetry")]
    pub(super) allow_metrics_server: bool,
    #[cfg(feature = "telemetry")]
    pub(super) telemetry: Option<TelemetryRuntime>,
    pub(super) allow_scripting: AtomicBool,
    pub(super) allow_wasm: AtomicBool,
    /// SigV4 signer / rotating mTLS identity; its background tasks stop when the runtime drops.
    pub(super) transport_auth: crate::transport::TransportAuth,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) has_rhai_hooks: bool,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) has_wasm_hooks: bool,
    pub(super) max_grpc_connections: Option<usize>,
    pub(super) max_ws_connections: Option<usize>,
    pub(super) graceful_stop: Duration,
    /// Live pause / rate-override control consumed by the pacer (M8 #173).
    pub(super) pacer_control: watch::Sender<PacerControl>,
    /// Run/phase wall-clock bookkeeping for [`LiveMetricsSnapshot`](super::LiveMetricsSnapshot) (M8 #173).
    pub(super) live_clock: Mutex<LiveRunClock>,
}

pub(super) fn duration_ms_u64(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Wall-clock bookkeeping behind the live `elapsed_ms` / `paused_total_ms` / `target_rps` fields.
#[derive(Debug, Default)]
pub(super) struct LiveRunClock {
    pub(super) run_started: Option<Instant>,
    pub(super) paused_since: Option<Instant>,
    pub(super) paused_total: Duration,
    /// Currently executing phase: schedule, phase start and `paused_total` at phase start.
    pub(super) phase: Option<(PhaseSchedule, Instant, Duration)>,
}

impl LiveRunClock {
    pub(super) fn start_run(&mut self) {
        if self.run_started.is_none() {
            self.run_started = Some(Instant::now());
        }
    }

    pub(super) fn begin_phase(&mut self, schedule: PhaseSchedule) {
        let now = Instant::now();
        self.phase = Some((schedule, now, self.paused_total_at(now)));
    }

    pub(super) fn end_phase(&mut self) {
        self.phase = None;
    }

    pub(super) fn set_paused(&mut self, paused: bool, now: Instant) {
        match (paused, self.paused_since) {
            (true, None) => self.paused_since = Some(now),
            (false, Some(since)) => {
                self.paused_total = self
                    .paused_total
                    .saturating_add(now.saturating_duration_since(since));
                self.paused_since = None;
            }
            _ => {}
        }
    }

    /// Total paused wall time including an ongoing pause.
    pub(super) fn paused_total_at(&self, now: Instant) -> Duration {
        let ongoing = self
            .paused_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        self.paused_total.saturating_add(ongoing)
    }

    pub(super) fn elapsed_at(&self, now: Instant) -> Duration {
        self.run_started
            .map_or(Duration::ZERO, |start| now.saturating_duration_since(start))
    }

    /// Nominal scheduled arrival rate of the current open-loop phase (pause-shifted).
    pub(super) fn scheduled_rps_at(&self, now: Instant) -> Option<f64> {
        let (schedule, phase_start, paused_at_start) = self.phase?;
        match schedule {
            PhaseSchedule::ConstantArrivalRate { rate, .. } => Some(rate.max(0.0)),
            PhaseSchedule::RampingArrivalRate {
                start_rate,
                end_rate,
                duration,
                ..
            } => {
                let paused_in_phase = self.paused_total_at(now).saturating_sub(paused_at_start);
                let s = now
                    .saturating_duration_since(phase_start)
                    .saturating_sub(paused_in_phase)
                    .as_secs_f64();
                let total = duration.as_secs_f64();
                let frac = if total > 0.0 {
                    (s / total).clamp(0.0, 1.0)
                } else {
                    1.0
                };
                Some((start_rate + (end_rate - start_rate) * frac).max(0.0))
            }
            PhaseSchedule::ConstantVus { .. } | PhaseSchedule::RampingVus { .. } => None,
        }
    }
}

impl RunnerRuntime {
    pub(super) fn live_clock_mut(&self) -> std::sync::MutexGuard<'_, LiveRunClock> {
        self.live_clock.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn has_llm_steps(&self) -> bool {
        #[cfg(feature = "llm")]
        {
            self.has_llm_steps
        }
        #[cfg(not(feature = "llm"))]
        {
            false
        }
    }
}

#[cfg(feature = "protocols")]
impl RunnerRuntime {
    /// Connector for a step. Mixed specs use one per base URL because `rustls` caches sessions by
    /// server name only, which would otherwise resume sessions across ports of the same host.
    pub(super) fn connector_for(&self, step: &CompiledStep) -> &Arc<ProtocolConnector> {
        self.target_connectors
            .get(step.target_base(&self.target_base))
            .unwrap_or(&self.protocol_connector)
    }
}

#[cfg(feature = "http3")]
impl RunnerRuntime {
    /// HTTP/3 client for a step. Mixed specs use one per base URL to isolate `rustls` session caches.
    pub(super) fn h3_client_for(&self, step: &CompiledStep) -> Option<&Arc<H3Client>> {
        self.h3_targets
            .get(step.target_base(&self.target_base))
            .or(self.h3.as_ref())
    }
}
