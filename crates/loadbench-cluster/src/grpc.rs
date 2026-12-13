//! `tonic` gRPC coordinator server and worker client with mandatory mTLS,
//! CA-pinned join tokens, `3x` heartbeat dead-man lease, and separate control RPCs.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use loadbench_core::config::{
    CompiledFeatures, Spec, scenario_targets, spec_requires_grpc, spec_requires_ws,
};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
#[cfg(feature = "protocols")]
use loadbench_core::safety::SsrfPolicy;
use loadbench_core::safety::{
    EffectivePolicy, OperatorPolicy, Redactor, Role, ssrf_policy_from_effective,
};
#[cfg(feature = "telemetry")]
use loadbench_core::safety::{canonicalize_ip, ssrf_policy_for_telemetry};
#[cfg(feature = "telemetry")]
use loadbench_core::telemetry::{
    MetricsServer, OtlpConfig, OtlpExporter, RemoteWriteConfig, RemoteWriteExporter,
    TelemetrySnapshot,
};
use loadbench_core::thresholds::AbortOnEvaluator;
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

use crate::authz::{
    OidcVerifier, PeerAuth, SESSION_TOKEN_METADATA, SessionBinding, WorkerCredential,
    bearer_token_from_metadata, control_role_from_peer, mint_session_token, oidc_error_status,
    peer_auth_from_request, require_operator, require_role, require_worker, require_worker_cert,
    session_token_from_metadata, verify_session_token, verify_session_token_for_peer,
};
use crate::coordinator::{
    ClusterWorkload, CoordinatorClusterPlanner, OnWorkerDrop, StartSchedule, WorkerDropAction,
    WorkerSlice,
};
#[cfg(feature = "protocols")]
use crate::data_sync::verify_inline_proto_bundle;
use crate::data_sync::{
    DEFAULT_MAX_BUNDLE_BYTES, DataSyncError, FeederBundle, FeederBundleAssembler,
    MAX_WASM_BUNDLE_MODULE_BYTES, ProtoBundleAssembler, ProtoBundleData,
    SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY, SECRET_KEY_AWS_SESSION_TOKEN,
    SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretSet, UniqueBatchLeaser, WasmBundle, WorkerSecretStore,
    assign_global_vu_offsets, shard_cost_cap_nano, worker_spec_wasm_hashes,
};
use crate::merge::{
    ClusterMetricsMerger, MergeOutcome, WorkerMetricsDeltaExtractor, sanitize_error_tail_entry,
};
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
use crate::pb::{
    AckUniqueBatchRequest, AckUniqueBatchResponse, ClusterLiveEvent,
    CompiledFeatures as PbCompiledFeatures, ControlAck, ControlCommand, ControlSubscribeRequest,
    FeederBundleChunk, FeederBundleRequest, HeartbeatPingCommand, HeartbeatRequest,
    HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
    MetricsDeltaMsg, ObserveClusterRequest, PauseRequest, PauseRunCommand, ProtoBundleChunk,
    ProtoBundleRequest, RegisterWorkerRequest, RegisterWorkerResponse, ResumeRequest,
    ResumeRunCommand, ScaleRateCommand, ScaleRateRequest, StartRunCommand, StopCommand,
    StopRequest, WasmBundleChunk, WasmBundleRequest, WorkerLiveStatus, control_command,
};
use crate::{
    ClusterError, DeadManLease, EndpointSecurityConfig, ValidatedTransport, WorkerPolicyCeiling,
    constant_time_eq, validate_endpoint_security,
};

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// TLS configuration for the coordinator gRPC server.
///
/// `Debug` never prints PEM material and buffers are zeroized on drop (ADR-0015 / M9 #177).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CoordinatorTlsConfig {
    pub ca_cert_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
}

impl std::fmt::Debug for CoordinatorTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const REDACTED_DEBUG: &str = "[REDACTED]";
        f.debug_struct("CoordinatorTlsConfig")
            .field("ca_cert_pem", &REDACTED_DEBUG)
            .field("server_cert_pem", &REDACTED_DEBUG)
            .field("server_key_pem", &REDACTED_DEBUG)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct RegisteredWorker {
    control_tx: Option<mpsc::Sender<Result<ControlCommand, Status>>>,
    last_heartbeat_unix_ms: u64,
    active_vus: u64,
    sent_requests: u64,
    features: CompiledFeatures,
    /// Worker reported `CompiledFeatures.feeder_sharding` (M9 #151).
    feeder_sharding: bool,
    /// Worker reported `CompiledFeatures.per_phase_sharding` (#235).
    per_phase_sharding: bool,
}

/// Shared coordinator state.
pub struct CoordinatorState {
    pub run_id: String,
    pub heartbeat_interval: Duration,
    expected_token: Option<String>,
    stopped: AtomicBool,
    terminal_aborted: AtomicBool,
    abort_reason: std::sync::Mutex<Option<String>>,
    command_seq: AtomicU64,
    workers: RwLock<HashMap<String, RegisteredWorker>>,
    planner: Mutex<CoordinatorClusterPlanner>,
    merger: Mutex<ClusterMetricsMerger>,
    dispatched_workers: RwLock<HashSet<String>>,
    run_dispatched: AtomicBool,
    secret_set: RwLock<SecretSet>,
    base_taint_secrets: RwLock<Vec<String>>,
    redactor: Redactor,
    bound_spec_features: RwLock<Option<Vec<(&'static str, &'static str)>>>,
    feeder_bundles: RwLock<HashMap<String, FeederBundle>>,
    proto_bundles: RwLock<HashMap<String, ProtoBundleData>>,
    /// Content-addressed WASM hook modules served by `StreamWasmBundle` (M9 #155).
    wasm_bundle: RwLock<WasmBundle>,
    unique_leasers: Mutex<HashMap<String, UniqueBatchLeaser>>,
    total_http_reqs: AtomicU64,
    total_http_failed: AtomicU64,
    telemetry_export_errors_total: AtomicU64,
    /// Global LLM cost cap (nano-USD) from the dispatched `StartRunCommand` template (#181).
    llm_cost_cap_nano_usd: std::sync::Mutex<Option<u64>>,
    /// Deduplicated cumulative settled LLM spend reported by every worker (nano-USD).
    total_llm_cost_nano_usd: AtomicU64,
    /// Set once the global LLM budget was breached or a worker exhausted its shard.
    llm_budget_exhausted: AtomicBool,
    /// Coordinator operator policy (`--policy`); clamps live `ScaleRate` (M8 #135).
    operator_policy: OperatorPolicy,
    /// Base object-store options for coordinator-side feeder index loads (custom CA, secret
    /// file source).
    feeder_auth: loadbench_core::feeders::ObjectStoreAuthOptions,
    /// `true` while the run is paused via `Pause` (M8 #135).
    paused: AtomicBool,
    /// Pooled-worker session bindings keyed by `worker_id` (M8 #135).
    session_bindings: std::sync::Mutex<HashMap<String, SessionBinding>>,
    /// Optional OIDC bearer verifier for control RPCs (M9 #148).
    oidc: Option<Arc<OidcVerifier>>,
    #[cfg(feature = "telemetry")]
    active_metrics_server_addr: std::sync::Mutex<Option<SocketAddr>>,
}

impl std::fmt::Debug for CoordinatorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatorState")
            .field("run_id", &self.run_id)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field(
                "expected_token",
                &self.expected_token.as_ref().map(|_| "<redacted>"),
            )
            .field("stopped", &self.stopped)
            .field("terminal_aborted", &self.terminal_aborted)
            .field("command_seq", &self.command_seq)
            .field("run_dispatched", &self.run_dispatched)
            .field("base_taint_secrets", &"<redacted>")
            .field("paused", &self.paused)
            .finish_non_exhaustive()
    }
}

impl CoordinatorState {
    /// Create new coordinator state with default `--on-worker-drop abort`.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        heartbeat_interval: Duration,
        expected_token: Option<String>,
    ) -> Self {
        Self::with_options(
            run_id,
            heartbeat_interval,
            expected_token,
            OnWorkerDrop::Abort,
            None,
        )
    }

    /// Create new coordinator state with explicit `--on-worker-drop` and optional global `abort_on`.
    #[must_use]
    pub fn with_options(
        run_id: impl Into<String>,
        heartbeat_interval: Duration,
        expected_token: Option<String>,
        on_worker_drop: OnWorkerDrop,
        global_abort_on: Option<AbortOnEvaluator>,
    ) -> Self {
        let mut planner =
            CoordinatorClusterPlanner::new(ClusterWorkload::default(), on_worker_drop);
        if let Some(eval) = global_abort_on {
            planner.set_abort_on(eval);
        }
        let merger = ClusterMetricsMerger::new().expect("fixed-bound histogram creation");
        Self {
            run_id: run_id.into(),
            heartbeat_interval,
            expected_token,
            stopped: AtomicBool::new(false),
            terminal_aborted: AtomicBool::new(false),
            abort_reason: std::sync::Mutex::new(None),
            command_seq: AtomicU64::new(1),
            workers: RwLock::new(HashMap::new()),
            planner: Mutex::new(planner),
            merger: Mutex::new(merger),
            dispatched_workers: RwLock::new(HashSet::new()),
            run_dispatched: AtomicBool::new(false),
            secret_set: RwLock::new(SecretSet::default()),
            base_taint_secrets: RwLock::new(Vec::new()),
            redactor: Redactor::new(),
            bound_spec_features: RwLock::new(None),
            feeder_bundles: RwLock::new(HashMap::new()),
            proto_bundles: RwLock::new(HashMap::new()),
            wasm_bundle: RwLock::new(WasmBundle::default()),
            unique_leasers: Mutex::new(HashMap::new()),
            total_http_reqs: AtomicU64::new(0),
            total_http_failed: AtomicU64::new(0),
            telemetry_export_errors_total: AtomicU64::new(0),
            llm_cost_cap_nano_usd: std::sync::Mutex::new(None),
            total_llm_cost_nano_usd: AtomicU64::new(0),
            llm_budget_exhausted: AtomicBool::new(false),
            operator_policy: OperatorPolicy::default(),
            feeder_auth: loadbench_core::feeders::ObjectStoreAuthOptions::default(),
            paused: AtomicBool::new(false),
            session_bindings: std::sync::Mutex::new(HashMap::new()),
            oidc: None,
            #[cfg(feature = "telemetry")]
            active_metrics_server_addr: std::sync::Mutex::new(None),
        }
    }

    /// Builder: attach the coordinator [`OperatorPolicy`] (default `OperatorPolicy::default()`).
    #[must_use]
    pub fn with_operator_policy(mut self, policy: OperatorPolicy) -> Self {
        self.operator_policy = policy;
        self
    }

    /// Builder: extra PEM CA bundle (e.g. the coordinator's `--tls-ca`) trusted when the
    /// coordinator fetches feeder `.idx` sidecars / object-store tokens over HTTPS (M9 #151).
    #[must_use]
    pub fn with_feeder_tls_ca_pem(mut self, pem: Option<Vec<u8>>) -> Self {
        self.feeder_auth.custom_ca_pem = pem;
        self
    }

    /// Builder: accept `authorization: Bearer <jwt>` on control RPCs, verified by `verifier`
    /// (M9 #148). Operator mTLS keeps working (as `admin`); plaintext peers then need a token.
    #[must_use]
    pub fn with_oidc_verifier(mut self, verifier: Arc<OidcVerifier>) -> Self {
        self.oidc = Some(verifier);
        self
    }

    /// Configured OIDC control-RPC verifier, if any.
    #[must_use]
    pub fn oidc_verifier(&self) -> Option<&Arc<OidcVerifier>> {
        self.oidc.as_ref()
    }

    /// Builder: record the global `abort_on` error-rate threshold so live events can report
    /// the circuit-breaker margin (the evaluator itself does not expose its threshold).
    #[must_use]
    pub fn with_abort_on_limit(mut self, error_rate: f64) -> Self {
        self.planner.get_mut().set_abort_on_limit(error_rate);
        self
    }

    /// Coordinator operator policy.
    #[must_use]
    pub fn operator_policy(&self) -> &OperatorPolicy {
        &self.operator_policy
    }

    /// Clamp a requested aggregate rate to `operator_policy.max_rps`.
    /// Returns `(applied, clamped)`.
    #[must_use]
    pub fn clamp_rate(&self, requested: u64) -> (u64, bool) {
        match self.operator_policy.max_rps {
            Some(cap) if requested > cap => (cap, true),
            _ => (requested, false),
        }
    }

    /// Broadcast a `PauseRunCommand` to all connected workers. Returns delivered count.
    pub async fn broadcast_pause(&self, run_id: &str, reason: &str) -> u32 {
        self.paused.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::PauseRun(PauseRunCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
        }))
        .await
    }

    /// Broadcast a `ResumeRunCommand` to all connected workers. Returns delivered count.
    pub async fn broadcast_resume(&self, run_id: &str) -> u32 {
        self.paused.store(false, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::ResumeRun(ResumeRunCommand {
            run_id: run_id.to_string(),
        }))
        .await
    }

    /// `true` while the run is paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Build an aggregated live event for `ObserveCluster`.
    ///
    /// Locks are taken one at a time (never nested) so observers cannot deadlock the
    /// registration / metrics paths.
    pub async fn live_event(&self) -> ClusterLiveEvent {
        let now = Instant::now();
        let total = self.total_http_reqs();
        let failed = self.total_http_failed();
        let paused = self.is_paused();
        let stopped = self.stopped.load(Ordering::SeqCst);
        let dispatched = self.run_dispatched.load(Ordering::SeqCst);

        let worker_rows: Vec<(String, RegisteredWorker)> = {
            let guard = self.workers.read().await;
            let mut rows: Vec<_> = guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            rows
        };
        let (target_rate, abort_margin, planner_aborted, worker_rates) = {
            let mut planner = self.planner.lock().await;
            let rates: HashMap<String, u64> = worker_rows
                .iter()
                .filter_map(|(id, _)| planner.slice_for(id).map(|s| (id.clone(), s.rate_per_sec)))
                .collect();
            (
                planner.workload().rate_per_sec,
                planner.abort_on_margin(now),
                planner.is_aborted(),
                rates,
            )
        };
        let all_finished = self.all_workers_finished().await;
        let merger = self.merger.lock().await;
        let (p50, p95, p99, max) = merger.latency_quantiles_ms();
        let steps = merger.step_latencies();
        let raw_recent_errors = merger.recent_errors();
        let rps = merger.recent_rps(now);
        let elapsed_ms = merger.max_elapsed_ms();
        let active_vus = merger.active_vus();
        let in_flight = merger.in_flight_requests();
        let workers: Vec<WorkerLiveStatus> = worker_rows
            .iter()
            .map(|(id, w)| {
                let finished = merger.is_worker_finished(id);
                let connected = w.control_tx.as_ref().is_some_and(|tx| !tx.is_closed());
                let state = if finished {
                    "finished"
                } else if !connected {
                    "disconnected"
                } else if paused && dispatched {
                    "paused"
                } else if dispatched {
                    "running"
                } else {
                    "ready"
                };
                let vus = merger.worker_gauge(id).map_or(w.active_vus, |(vus, _)| vus);
                WorkerLiveStatus {
                    worker_id: id.clone(),
                    state: state.to_string(),
                    active_vus: vus,
                    sent_requests: w.sent_requests,
                    last_heartbeat_unix_ms: w.last_heartbeat_unix_ms,
                    rate_per_sec: worker_rates.get(id).copied().unwrap_or(0),
                    finished,
                }
            })
            .collect();
        drop(merger);

        let terminal_aborted = self.terminal_aborted.load(Ordering::SeqCst);
        let aborted = planner_aborted || self.llm_budget_exhausted.load(Ordering::SeqCst);
        let status = if terminal_aborted {
            "aborted"
        } else if dispatched && all_finished {
            if aborted { "aborted" } else { "finished" }
        } else if stopped {
            "stopping"
        } else if paused && dispatched {
            "paused"
        } else if dispatched {
            "running"
        } else {
            "pending"
        };

        let mut breaker_margins = Vec::new();
        if let Some((current, limit, tripped)) = abort_margin {
            breaker_margins.push(crate::pb::BreakerMargin {
                name: "abort_on_error_rate".to_string(),
                current,
                limit,
                margin: limit - current,
                tripped,
            });
        }
        if let Some(cap) = self.llm_cost_cap_nano_usd() {
            let spent = self.total_llm_cost_nano_usd();
            breaker_margins.push(crate::pb::BreakerMargin {
                name: "llm_cost_nano_usd".to_string(),
                current: spent as f64,
                limit: cap as f64,
                margin: cap as f64 - spent as f64,
                tripped: self.llm_budget_exhausted.load(Ordering::SeqCst) || spent >= cap,
            });
        }

        let recent_errors = raw_recent_errors
            .iter()
            .map(|e| sanitize_error_tail_entry(e, Some(&self.redactor), ""))
            .collect();

        ClusterLiveEvent {
            run_id: self.run_id.clone(),
            timestamp_unix_ms: unix_ms_now(),
            elapsed_ms,
            status: status.to_string(),
            http_reqs_total: total,
            http_req_failed: failed,
            error_rate: if total == 0 {
                0.0
            } else {
                failed as f64 / total as f64
            },
            rps,
            target_rate_per_sec: target_rate,
            policy_max_rps: self.operator_policy.max_rps,
            p50_ms: p50,
            p95_ms: p95,
            p99_ms: p99,
            max_ms: max,
            active_vus,
            in_flight_requests: in_flight,
            workers,
            steps,
            breaker_margins,
            llm_cost_nano_usd: self.total_llm_cost_nano_usd(),
            llm_budget_exhausted: self.llm_budget_exhausted.load(Ordering::SeqCst),
            paused,
            abort_reason: self
                .abort_reason
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_default(),
            recent_errors,
        }
    }

    /// Number of currently registered workers.
    pub async fn worker_count(&self) -> usize {
        self.workers.read().await.len()
    }

    /// Number of registered workers with an active `ControlStream` subscription.
    pub async fn connected_control_count(&self) -> usize {
        self.workers
            .read()
            .await
            .values()
            .filter(|w| w.control_tx.as_ref().is_some_and(|tx| !tx.is_closed()))
            .count()
    }

    /// Total deduplicated HTTP requests reported across workers.
    #[must_use]
    pub fn total_http_reqs(&self) -> u64 {
        self.total_http_reqs.load(Ordering::Relaxed)
    }

    /// Total deduplicated failed HTTP requests reported across workers.
    #[must_use]
    pub fn total_http_failed(&self) -> u64 {
        self.total_http_failed.load(Ordering::Relaxed)
    }

    /// Global LLM cost cap (nano-USD) of the dispatched run, if any (#181).
    #[must_use]
    pub fn llm_cost_cap_nano_usd(&self) -> Option<u64> {
        self.llm_cost_cap_nano_usd
            .lock()
            .map_or(None, |guard| *guard)
    }

    /// Deduplicated cumulative settled LLM spend across all workers (nano-USD).
    #[must_use]
    pub fn total_llm_cost_nano_usd(&self) -> u64 {
        self.total_llm_cost_nano_usd.load(Ordering::SeqCst)
    }

    /// `true` once the global LLM cost budget was breached (or a worker exhausted its
    /// `floor(cap / W)` shard) and the coordinator broadcast a `StopCommand`.
    #[must_use]
    pub fn llm_budget_exhausted(&self) -> bool {
        self.llm_budget_exhausted.load(Ordering::SeqCst)
    }

    /// Account one merged worker telemetry bucket's settled LLM spend (#181).
    ///
    /// Returns the stop reason when the global cumulative spend reached the cap (the same
    /// `spent >= cap` rule a local `CostLedger` trips on) or the worker reported that its sharded
    /// ledger is exhausted; the caller broadcasts the existing `StopCommand`. Only the first trip
    /// returns `Some`, so the stop is broadcast once.
    pub fn record_worker_llm_cost(
        &self,
        worker_id: &str,
        delta_nano_usd: u64,
        worker_budget_exhausted: bool,
    ) -> Option<String> {
        let total = self
            .total_llm_cost_nano_usd
            .fetch_add(delta_nano_usd, Ordering::SeqCst)
            .saturating_add(delta_nano_usd);
        let cap = self.llm_cost_cap_nano_usd();
        let reason = match cap {
            Some(cap) if total >= cap => Some(format!(
                "LLM cost cap reached: cluster-wide estimated spend {total} nano-USD >= max_estimated_cost_usd {cap} nano-USD"
            )),
            _ if worker_budget_exhausted => Some(format!(
                "LLM cost cap reached: worker '{worker_id}' exhausted its floor(cap / W) nano-USD budget shard \
                 (cluster-wide estimated spend {total} nano-USD)"
            )),
            _ => None,
        }?;
        (!self.llm_budget_exhausted.swap(true, Ordering::SeqCst)).then_some(reason)
    }

    /// Whether the coordinator has stopped/aborted the run.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Whether the run was aborted by a safety stop (exit `2`): the global `abort_on` circuit
    /// breaker tripped, a worker dropped under `--on-worker-drop abort`, or the LLM cost cap was
    /// reached. Operator stops (`Stop` RPC, dashboard, TUI) are not safety aborts, so unlike
    /// [`Self::is_stopped`] this stays `false` for them.
    pub async fn safety_aborted(&self) -> bool {
        self.planner.lock().await.is_aborted() || self.llm_budget_exhausted()
    }

    /// Mark the run as terminally aborted (e.g. all workers dropped or completion deadline
    /// expired with missing final metrics). Emits `"aborted"` in [`Self::live_event`] and sets
    /// `stopped` and `abort_reason` without altering [`Self::safety_aborted`].
    pub fn mark_terminal_aborted(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.into());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.terminal_aborted.store(true, Ordering::SeqCst);
    }

    /// Clone of the merged `Histogram<u64>` run-total aggregate.
    pub async fn merged_histogram(&self) -> Histogram<u64> {
        self.merger.lock().await.histogram_clone()
    }

    /// Number of duplicate `(worker_id, bucket_seq)` packets ignored idempotently.
    pub async fn duplicate_bucket_count(&self) -> u64 {
        self.merger.lock().await.duplicate_bucket_count()
    }

    /// Set coordinator-resolved `${ENV_VAR}` taint secrets (filtered to `worker_spec`)
    /// and broadcast the merged [`SecretSet`] to connected workers.
    pub async fn set_env_taint_secrets(&self, secrets: Vec<String>) -> u32 {
        let mut deduped = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for secret in secrets {
            if secret.chars().count() >= loadbench_core::safety::MIN_TAINT_LEN
                && seen.insert(secret.clone())
            {
                deduped.push(secret);
            }
        }
        for secret in &deduped {
            self.redactor.add_global_secret(secret);
        }
        {
            let mut base_guard = self.base_taint_secrets.write().await;
            *base_guard = deduped.clone();
        }
        let merged = {
            let mut guard = self.secret_set.write().await;
            guard.taint_secrets = deduped;
            guard.clone()
        };
        let proto = merged.to_proto();
        self.broadcast_control(control_command::Payload::SecretSet(proto))
            .await
    }

    /// Store and broadcast a [`SecretSet`] update to all connected workers,
    /// preserving any coordinator-configured `base_taint_secrets`.
    pub async fn broadcast_secret_set(&self, mut secret_set: SecretSet) -> u32 {
        let base_taints = self.base_taint_secrets.read().await.clone();
        if !base_taints.is_empty() {
            let mut seen: std::collections::BTreeSet<String> =
                secret_set.taint_secrets.iter().cloned().collect();
            for s in base_taints {
                if seen.insert(s.clone()) {
                    secret_set.taint_secrets.push(s);
                }
            }
        }
        let proto = {
            let mut guard = self.secret_set.write().await;
            if secret_set.version < guard.version {
                return 0;
            }
            for s in &secret_set.taint_secrets {
                self.redactor.add_global_secret(s);
            }
            for entry in &secret_set.entries {
                if entry.is_secret {
                    self.redactor.add_global_secret(&entry.value);
                }
            }
            let proto = secret_set.to_proto();
            *guard = secret_set;
            proto
        };
        self.broadcast_control(control_command::Payload::SecretSet(proto))
            .await
    }

    /// Register a chunked [`FeederBundle`] for worker download via `StreamFeederBundle`.
    pub async fn register_feeder_bundle(&self, bundle: FeederBundle) {
        self.feeder_bundles
            .write()
            .await
            .insert(bundle.feeder_name.clone(), bundle);
    }

    /// Register the run's content-addressed WASM hook modules (from
    /// [`prepare_worker_spec_with_wasm`](crate::data_sync::prepare_worker_spec_with_wasm)) for
    /// worker download via `StreamWasmBundle`. Replaces any previously registered bundle.
    pub async fn register_wasm_bundle(&self, bundle: WasmBundle) {
        *self.wasm_bundle.write().await = bundle;
    }

    /// Register a chunked [`ProtoBundleData`] for worker download via `StreamProtoBundle`.
    pub async fn register_proto_bundle(&self, bundle: ProtoBundleData) {
        self.proto_bundles
            .write()
            .await
            .insert(bundle.bundle_id.clone(), bundle);
    }

    /// Verify both coordinator compiled features (`check_spec_features`) and every registered
    /// worker's compiled features against all optional capabilities required by `spec`
    /// (`protocols`, `http3`, `telemetry`, `scripting`, `llm`, `m5-spec`).
    pub async fn check_worker_feature_parity(&self, spec: &Spec) -> Result<(), ClusterError> {
        self.check_worker_feature_parity_with_policy(spec, &EffectivePolicy::default())
            .await
    }

    /// Verify coordinator and every registered worker's compiled features against all optional
    /// capabilities required by `spec` and `effective` policy (including LLM cost caps and
    /// pricing floors).
    pub async fn check_worker_feature_parity_with_policy(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
    ) -> Result<(), ClusterError> {
        let require_ceiling_presence =
            effective.max_rps.is_some() || effective.max_in_flight.is_some();
        self.check_worker_feature_parity_with_workload(spec, effective, require_ceiling_presence)
            .await
    }

    /// Verify coordinator and every registered worker's compiled features against all optional
    /// capabilities required by `spec`, `effective` policy, and optional workload-derived
    /// `ceiling-presence`.
    pub async fn check_worker_feature_parity_with_workload(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
        require_ceiling_presence: bool,
    ) -> Result<(), ClusterError> {
        loadbench_core::config::check_spec_features(spec)?;
        loadbench_core::config::check_policy_features(effective)?;
        let mut required = loadbench_core::config::required_run_features(spec, effective);
        if require_ceiling_presence
            && !required
                .iter()
                .any(|(feature, _, _)| *feature == "ceiling-presence")
        {
            required.push((
                "ceiling-presence",
                "max_rps/max_in_flight ceiling presence",
                "/safety".to_string(),
            ));
        }
        if required.is_empty() {
            return Ok(());
        }

        let coordinator_features = CompiledFeatures::current();
        for (feature, capability, path) in &required {
            if !coordinator_features.supports(feature) {
                return Err(ClusterError::Config(
                    loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature,
                        capability,
                        path: path.clone(),
                    },
                ));
            }
        }

        let mut registered: Vec<(String, CompiledFeatures)> = {
            let guard = self.workers.read().await;
            guard
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect()
        };
        registered.sort_by(|a, b| a.0.cmp(&b.0));

        for (worker_id, features) in registered {
            for (feature, capability, _) in &required {
                if !features.supports(feature) {
                    return Err(ClusterError::FeatureParityMismatch {
                        worker_id,
                        feature: (*feature).to_string(),
                        capability: (*capability).to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Atomically verify worker feature parity against `spec` and bind `required_spec_features`
    /// so subsequent late-joining workers missing required features are rejected at `register_worker`
    /// and `control_stream` (closing the pre-flight -> `broadcast_start_run_scheduled` TOCTOU window).
    pub async fn check_and_bind_feature_parity(&self, spec: &Spec) -> Result<(), ClusterError> {
        self.check_and_bind_feature_parity_with_policy(spec, &EffectivePolicy::default())
            .await
    }

    /// Atomically verify worker feature parity against `spec` and `effective` policy and bind
    /// `required_run_features` so subsequent late-joining workers missing required features are
    /// rejected at `register_worker` and `control_stream`.
    pub async fn check_and_bind_feature_parity_with_policy(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
    ) -> Result<(), ClusterError> {
        let require_ceiling_presence =
            effective.max_rps.is_some() || effective.max_in_flight.is_some();
        self.check_and_bind_feature_parity_with_workload(spec, effective, require_ceiling_presence)
            .await
    }

    /// Atomically verify worker feature parity against `spec`, `effective` policy, and optional
    /// workload-derived `ceiling-presence`, then bind the required features so late-joining
    /// workers missing any required feature are rejected at `register_worker` and `control_stream`.
    pub async fn check_and_bind_feature_parity_with_workload(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
        require_ceiling_presence: bool,
    ) -> Result<(), ClusterError> {
        loadbench_core::config::check_spec_features(spec)?;
        loadbench_core::config::check_policy_features(effective)?;
        let mut required = loadbench_core::config::required_run_features(spec, effective);
        if require_ceiling_presence
            && !required
                .iter()
                .any(|(feature, _, _)| *feature == "ceiling-presence")
        {
            required.push((
                "ceiling-presence",
                "max_rps/max_in_flight ceiling presence",
                "/safety".to_string(),
            ));
        }

        let coordinator_features = CompiledFeatures::current();
        for (feature, capability, path) in &required {
            if !coordinator_features.supports(feature) {
                return Err(ClusterError::Config(
                    loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature,
                        capability,
                        path: path.clone(),
                    },
                ));
            }
        }

        let mut bound_guard = self.bound_spec_features.write().await;
        let workers_guard = self.workers.read().await;

        if !required.is_empty() {
            let mut registered: Vec<(String, CompiledFeatures)> = workers_guard
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect();
            registered.sort_by(|a, b| a.0.cmp(&b.0));

            for (worker_id, features) in registered {
                for (feature, capability, _) in &required {
                    if !features.supports(feature) {
                        return Err(ClusterError::FeatureParityMismatch {
                            worker_id,
                            feature: (*feature).to_string(),
                            capability: (*capability).to_string(),
                        });
                    }
                }
            }
        }

        let pairs: Vec<(&'static str, &'static str)> =
            required.into_iter().map(|(f, c, _)| (f, c)).collect();
        *bound_guard = Some(pairs);
        Ok(())
    }

    /// Wait briefly for connected `ControlStream` receivers to drain/disconnect after `broadcast_stop`.
    pub async fn wait_for_control_drain(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let any_open = {
                let guard = self.workers.read().await;
                guard
                    .values()
                    .filter_map(|w| w.control_tx.as_ref())
                    .any(|tx| !tx.is_closed())
            };
            if !any_open || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Total number of non-fatal coordinator telemetry export errors encountered.
    #[must_use]
    pub fn telemetry_export_errors_total(&self) -> u64 {
        self.telemetry_export_errors_total.load(Ordering::Relaxed)
    }

    /// Number of workers that have emitted their final `is_final = true` metrics delta.
    pub async fn finished_worker_count(&self) -> usize {
        self.merger.lock().await.finished_worker_count()
    }

    /// Whether `StartRun` has been prepared and dispatched to participating workers.
    #[must_use]
    pub fn is_run_dispatched(&self) -> bool {
        self.run_dispatched.load(Ordering::SeqCst)
    }

    /// Returns `true` when at least one active/dispatched worker is tracked and all such
    /// workers have emitted `is_final = true`.
    pub async fn all_workers_finished(&self) -> bool {
        let (worker_ids, merger) = if self.run_dispatched.load(Ordering::SeqCst) {
            let merger = self.merger.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let ids: Vec<String> = dispatched.iter().cloned().collect();
            (ids, merger)
        } else {
            let workers = self.workers.read().await;
            let merger = self.merger.lock().await;
            let ids: Vec<String> = workers.keys().cloned().collect();
            (ids, merger)
        };
        if worker_ids.is_empty() {
            return false;
        }
        worker_ids.iter().all(|id| merger.is_worker_finished(id))
    }

    /// Number of tracked active/dispatched workers that have not yet emitted `is_final = true`.
    pub async fn missing_final_frame_count(&self) -> usize {
        let (worker_ids, merger) = if self.run_dispatched.load(Ordering::SeqCst) {
            let merger = self.merger.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let ids: Vec<String> = dispatched.iter().cloned().collect();
            (ids, merger)
        } else {
            let workers = self.workers.read().await;
            let merger = self.merger.lock().await;
            let ids: Vec<String> = workers.keys().cloned().collect();
            (ids, merger)
        };
        worker_ids
            .iter()
            .filter(|id| !merger.is_worker_finished(id))
            .count()
    }

    /// Read the merged [`ClusterMetricsMerger`] state via closure.
    pub async fn with_merger<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&ClusterMetricsMerger) -> R,
    {
        let guard = self.merger.lock().await;
        f(&guard)
    }

    /// Local socket address of the coordinator's `/metrics` HTTP server while active.
    #[cfg(feature = "telemetry")]
    #[must_use]
    pub fn metrics_server_addr(&self) -> Option<SocketAddr> {
        *self
            .active_metrics_server_addr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Build a merged [`TelemetrySnapshot`] across all workers from coordinator state.
    #[cfg(feature = "telemetry")]
    pub async fn build_telemetry_snapshot(&self, region: &str) -> TelemetrySnapshot {
        let merger = self.merger.lock().await;
        let health = merger.generator_health();
        TelemetrySnapshot::from_aggregator(merger.histogram_aggregator(), region, health)
    }

    /// Register a [`UniqueBatchLeaser`] for dynamic `unique` feeder batch leasing.
    pub async fn register_unique_leaser(&self, leaser: UniqueBatchLeaser, name: impl Into<String>) {
        self.unique_leasers.lock().await.insert(name.into(), leaser);
    }

    /// Expire stale `unique` batch leases across all registered leasers.
    pub async fn expire_stale_unique_leases(&self, now: Instant) {
        let mut leasers = self.unique_leasers.lock().await;
        for leaser in leasers.values_mut() {
            leaser.expire_stale_leases(now);
        }
    }

    /// Record an RTT probe sample for `worker_id` during `READY`.
    pub async fn record_worker_rtt_probe(&self, worker_id: &str, rtt: Duration) {
        self.planner.lock().await.record_rtt_probe(worker_id, rtt);
    }

    /// Send `count` `HeartbeatPingCommand` probes to all connected workers during `READY`.
    pub async fn send_rtt_probes(&self, count: usize) -> u32 {
        let mut delivered = 0u32;
        for seq in 1..=count as u64 {
            delivered = self
                .broadcast_control(control_command::Payload::Ping(HeartbeatPingCommand {
                    seq,
                    server_time_unix_ms: unix_ms_now(),
                }))
                .await;
        }
        delivered
    }

    fn required_features_for_start_cmd(
        template: &StartRunCommand,
    ) -> Result<Vec<(&'static str, &'static str, String)>, ClusterError> {
        let mut required = if template.spec_yaml.trim().is_empty() {
            Vec::new()
        } else {
            let spec: Spec = serde_json::from_str(&template.spec_yaml).map_err(|e| {
                ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                    "invalid serialized worker spec: {e}"
                )))
            })?;
            loadbench_core::config::required_spec_features(&spec)
        };

        if template.max_estimated_cost_nano_usd.is_some()
            || template.llm_operator_managed
            || !template.llm_operator_pricing.is_empty()
        {
            let (capability, path) = if template.max_estimated_cost_nano_usd.is_some() {
                ("llm_cost_cap", "/safety/max_estimated_cost_usd")
            } else if !template.llm_operator_pricing.is_empty() {
                ("llm_pricing", "/pricing")
            } else {
                ("llm", "/safety/max_estimated_cost_usd")
            };
            if !required.iter().any(|(feature, _, _)| *feature == "llm") {
                required.push(("llm", capability, path.to_string()));
            }
        }

        let coordinator_features = CompiledFeatures::current();
        for (feature, capability, path) in &required {
            if !coordinator_features.supports(feature) {
                return Err(ClusterError::Config(
                    loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature,
                        capability,
                        path: path.clone(),
                    },
                ));
            }
        }

        Ok(required)
    }

    async fn prepare_start_run_slices_checked(
        &self,
        template: &StartRunCommand,
        workload: ClusterWorkload,
        now_ms: u64,
        require_feeder_sharding: bool,
    ) -> Result<
        (
            Vec<(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)>,
            Vec<WorkerSlice>,
            StartSchedule,
        ),
        ClusterError,
    > {
        let required = Self::required_features_for_start_cmd(template)?;
        let parsed_spec: Option<Spec> = if template.spec_yaml.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<Spec>(&template.spec_yaml).ok()
        };

        let mut workers = self.workers.write().await;
        let mut merger = self.merger.lock().await;
        let mut leasers = self.unique_leasers.lock().await;
        let mut planner = self.planner.lock().await;

        let stale_ids: Vec<String> = workers
            .iter()
            .filter_map(|(id, w)| {
                let open = w.control_tx.as_ref().is_some_and(|tx| !tx.is_closed());
                (!open).then(|| id.clone())
            })
            .collect();
        for id in &stale_ids {
            workers.remove(id);
            self.remove_session_binding(id);
            planner.remove_prerun_worker(id);
            merger.remove_worker(id);
            for leaser in leasers.values_mut() {
                leaser.expire_worker_leases(id, "pre-run unsubscribed/disconnected worker pruned");
            }
        }

        // Validate every participating worker's features before mutating `planner`,
        // `dispatched_workers`, `run_dispatched`, or `llm_cost_cap_nano_usd`.
        if !required.is_empty() {
            let mut active_workers: Vec<(String, CompiledFeatures)> = workers
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect();
            active_workers.sort_by(|a, b| a.0.cmp(&b.0));
            for (worker_id, features) in active_workers {
                for (feature, capability, _) in &required {
                    if !features.supports(feature) {
                        return Err(ClusterError::FeatureParityMismatch {
                            worker_id,
                            feature: (*feature).to_string(),
                            capability: (*capability).to_string(),
                        });
                    }
                }
            }
        }

        if require_feeder_sharding {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.feeder_sharding)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "feeder-sharding".to_string(),
                    capability: "feeder_shards".to_string(),
                });
            }
        }

        if workload.max_rps.is_some() || workload.max_in_flight.is_some() {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.features.ceiling_presence)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "ceiling-presence".to_string(),
                    capability: "max_rps/max_in_flight ceiling presence".to_string(),
                });
            }
        }

        if let Some(spec) = parsed_spec.as_ref()
            && spec.phases.len() > 1
        {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.per_phase_sharding)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "per-phase-sharding".to_string(),
                    capability: "deterministic per-phase sharding".to_string(),
                });
            }
        }

        planner.set_workload(workload);
        let slices = planner.compute_slices();
        let schedule = planner.compute_start_schedule(now_ms);
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)> = slices
            .iter()
            .filter_map(|slice| {
                workers
                    .get(&slice.worker_id)
                    .and_then(|w| w.control_tx.clone())
                    .map(|tx| (tx, slice.clone()))
            })
            .collect();
        {
            let mut dispatched = self.dispatched_workers.write().await;
            *dispatched = targets.iter().map(|(_, s)| s.worker_id.clone()).collect();
            self.run_dispatched.store(true, Ordering::SeqCst);
        }
        Ok((targets, slices, schedule))
    }

    /// Validate coordinator and every target worker's capabilities against `cmd`, then shard and
    /// broadcast a `StartRunCommand` across active workers.
    ///
    /// Fails closed before mutating `run_dispatched` or `llm_cost_cap_nano_usd` or sending any
    /// command when the coordinator or any worker lacks required capabilities.
    pub async fn try_broadcast_start_run(
        &self,
        mut cmd: StartRunCommand,
    ) -> Result<u32, ClusterError> {
        let sources = self.prepare_feeder_sharding(&mut cmd).await?;
        let require_sharding = !sources.is_empty() || !cmd.feeder_secrets.is_empty();
        let (targets, slices, _) = self
            .prepare_start_run_slices_checked(
                &cmd,
                ClusterWorkload {
                    rate_per_sec: cmd.rate_per_sec,
                    vus: cmd.vus,
                    max_in_flight: start_run_max_in_flight(&cmd),
                    max_rps: start_run_max_rps(&cmd),
                    connections: cmd.connections,
                },
                unix_ms_now(),
                require_sharding,
            )
            .await?;
        let shards = crate::feeder_shard::plan_feeder_shards(
            &sources,
            &slices,
            crate::feeder_shard::feeder_base_seed(&cmd.run_id),
        )?;
        Ok(self
            .send_sharded_start_targets(&cmd, &targets, &slices, cmd.start_at_unix_ms, &shards)
            .await)
    }

    /// M9 #151: strip feeder `object_store` credentials out of `cmd.spec_yaml` into
    /// `cmd.feeder_secrets`, and load the row index of every shardable indexed feeder (using
    /// the credentials before they are stripped, through `operator_policy ∩ spec.safety`).
    ///
    /// Called by the `try_broadcast_start_run*` entry points; public for inspection/tests.
    ///
    /// # Errors
    /// [`ClusterError::DataSync`] when `spec_yaml` is not a valid serialized worker spec, or a
    /// `unique` / `per_vu` feeder cannot be indexed for sharding (fail closed: opening it in full
    /// on every worker would duplicate rows; the message names the feeder, never a credential).
    pub async fn prepare_feeder_sharding(
        &self,
        cmd: &mut StartRunCommand,
    ) -> Result<Vec<crate::feeder_shard::FeederShardSource>, ClusterError> {
        if cmd.spec_yaml.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut spec: Spec = serde_json::from_str(&cmd.spec_yaml).map_err(|e| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                "invalid serialized worker spec: {e}"
            )))
        })?;
        if spec.feeders.is_empty() {
            return Ok(Vec::new());
        }
        let effective = self.operator_policy.intersect(&spec.safety);
        let ssrf = ssrf_policy_from_effective(&effective);
        let redactor = loadbench_core::safety::Redactor::new();
        // M5: preload `object_store.credentials_file` bytes and taint all feeder credentials
        // (all modes) BEFORE `load_feeder_shard_sources` / `load_index`, then strip into
        // `cmd.feeder_secrets` afterward so coordinator uses real paths while workers never do.
        let preloaded_files = crate::feeder_shard::preload_feeder_credentials_files(
            &spec,
            &self.feeder_auth.secret_files,
        )
        .map_err(ClusterError::DataSync)?;
        let coord_auth = loadbench_core::feeders::ObjectStoreAuthOptions {
            secret_files: preloaded_files,
            ..self.feeder_auth.clone()
        };
        crate::feeder_shard::taint_all_feeder_credentials(
            &spec,
            &coord_auth.secret_files,
            &redactor,
        );
        crate::feeder_shard::taint_all_feeder_credentials(
            &spec,
            &coord_auth.secret_files,
            &self.redactor,
        );
        let sources =
            crate::feeder_shard::load_feeder_shard_sources(&spec, &ssrf, &redactor, &coord_auth)
                .await
                .map_err(ClusterError::DataSync)?;
        let mut secrets = crate::feeder_shard::strip_feeder_object_store_secrets(&mut spec);
        let stripped_files = crate::feeder_shard::strip_feeder_credentials_files(
            &mut spec,
            &coord_auth.secret_files,
        )
        .map_err(|e| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(
                redactor.scrub_str(&e.to_string()),
            ))
        })?;
        secrets.extend(stripped_files);
        if !secrets.is_empty() {
            for entry in &secrets {
                if entry.is_secret {
                    self.redactor.add_global_secret(&entry.value);
                }
            }
            cmd.spec_yaml = serde_json::to_string(&spec).map_err(|e| {
                ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                    "failed to serialize worker spec: {e}"
                )))
            })?;
            cmd.feeder_secrets.extend(secrets);
        }
        Ok(sources)
    }

    /// Validate coordinator and every target worker's capabilities against `cmd`, then shard and
    /// schedule a synchronized RTT-compensated start (`T_lead = max(500ms, max_rtt / 2 + 100ms)`).
    ///
    /// Fails closed before mutating `run_dispatched` or `llm_cost_cap_nano_usd` or sending any
    /// command when the coordinator or any worker lacks required capabilities.
    pub async fn try_broadcast_start_run_scheduled(
        &self,
        mut cmd: StartRunCommand,
    ) -> Result<(u32, StartSchedule), ClusterError> {
        let sources = self.prepare_feeder_sharding(&mut cmd).await?;
        let require_sharding = !sources.is_empty() || !cmd.feeder_secrets.is_empty();
        let now_ms = unix_ms_now();
        let (targets, slices, schedule) = self
            .prepare_start_run_slices_checked(
                &cmd,
                ClusterWorkload {
                    rate_per_sec: cmd.rate_per_sec,
                    vus: cmd.vus,
                    max_in_flight: start_run_max_in_flight(&cmd),
                    max_rps: start_run_max_rps(&cmd),
                    connections: cmd.connections,
                },
                now_ms,
                require_sharding,
            )
            .await?;
        let shards = crate::feeder_shard::plan_feeder_shards(
            &sources,
            &slices,
            crate::feeder_shard::feeder_base_seed(&cmd.run_id),
        )?;
        let delivered = self
            .send_sharded_start_targets(&cmd, &targets, &slices, schedule.start_at_unix_ms, &shards)
            .await;
        Ok((delivered, schedule))
    }

    /// Broadcast a `StartRunCommand` sharded (`N / W` + remainder) across active workers.
    ///
    /// Fails closed (returns `0` without dispatching any commands) if the coordinator or any
    /// worker lacks required capabilities. If `cmd.start_at_unix_ms == 0`, starts immediately;
    /// otherwise preserves the provided `start_at_unix_ms`. Use
    /// [`Self::broadcast_start_run_scheduled`] to compute RTT-compensated
    /// `T_lead = max(500ms, max_rtt / 2 + 100ms)`.
    pub async fn broadcast_start_run(&self, cmd: StartRunCommand) -> u32 {
        match self.try_broadcast_start_run(cmd).await {
            Ok(delivered) => delivered,
            Err(err) => {
                eprintln!("error: refusing StartRunCommand broadcast: {err}");
                0
            }
        }
    }

    /// Shard `rate`, `vus`, `max_in_flight`, `max_rps`, and `connections` across active workers and
    /// schedule a synchronized RTT-compensated start (`T_lead = max(500ms, max_rtt / 2 + 100ms)`).
    ///
    /// Fails closed (returns `(0, StartSchedule::default())` without dispatching any commands) if
    /// the coordinator or any worker lacks required capabilities.
    pub async fn broadcast_start_run_scheduled(
        &self,
        cmd: StartRunCommand,
    ) -> (u32, StartSchedule) {
        match self.try_broadcast_start_run_scheduled(cmd).await {
            Ok(res) => res,
            Err(err) => {
                eprintln!("error: refusing scheduled StartRunCommand broadcast: {err}");
                (0, StartSchedule::default())
            }
        }
    }

    async fn send_sharded_start_targets(
        &self,
        template: &StartRunCommand,
        targets: &[(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)],
        slices: &[WorkerSlice],
        start_at_unix_ms: u64,
        feeder_shards: &HashMap<String, Vec<crate::pb::FeederShardMsg>>,
    ) -> u32 {
        let vu_offsets = assign_global_vu_offsets(slices);
        // #181: shard the global nano-USD LLM budget deterministically as `floor(cap / W)` so the
        // sum of every worker's local ledger can never exceed the operator's cap.
        if let Ok(mut guard) = self.llm_cost_cap_nano_usd.lock() {
            *guard = template.max_estimated_cost_nano_usd;
        }
        let worker_cost_cap =
            shard_cost_cap_nano(template.max_estimated_cost_nano_usd, slices.len());
        let phase_allocs_by_worker: HashMap<String, Vec<crate::pb::PhaseAllocation>> =
            if !template.spec_yaml.trim().is_empty()
                && let Ok(spec) = serde_json::from_str::<Spec>(&template.spec_yaml)
            {
                crate::coordinator::compute_worker_phase_allocations(&spec, slices)
                    .into_iter()
                    .map(|(wid, allocs)| {
                        let pb_allocs = allocs
                            .into_iter()
                            .map(|a| crate::pb::PhaseAllocation {
                                vus: a.vus,
                                start_vus: a.start_vus,
                                end_vus: a.end_vus,
                                rate: a.rate,
                                start_rate: a.start_rate,
                                end_rate: a.end_rate,
                                max_in_flight: a.max_in_flight,
                            })
                            .collect();
                        (wid, pb_allocs)
                    })
                    .collect()
            } else {
                HashMap::new()
            };
        let mut delivered = 0u32;
        for (tx, slice) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let global_vu_offset = vu_offsets.get(&slice.worker_id).copied().unwrap_or(0);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::StartRun(StartRunCommand {
                    run_id: template.run_id.clone(),
                    target_url: template.target_url.clone(),
                    rate_per_sec: slice.rate_per_sec,
                    vus: slice.vus,
                    max_in_flight: slice.max_in_flight.unwrap_or(0),
                    max_rps: slice.max_rps.unwrap_or(0),
                    max_in_flight_limit: slice.max_in_flight,
                    max_rps_limit: slice.max_rps,
                    duration_ms: template.duration_ms,
                    start_at_unix_ms,
                    global_vu_offset,
                    spec_yaml: template.spec_yaml.clone(),
                    proto_bundle: template.proto_bundle.clone(),
                    connections: slice.connections,
                    max_estimated_cost_nano_usd: worker_cost_cap,
                    llm_operator_managed: template.llm_operator_managed,
                    llm_operator_pricing: template.llm_operator_pricing.clone(),
                    feeder_shards: feeder_shards
                        .get(&slice.worker_id)
                        .cloned()
                        .unwrap_or_default(),
                    feeder_secrets: template.feeder_secrets.clone(),
                    phase_allocations: phase_allocs_by_worker
                        .get(&slice.worker_id)
                        .cloned()
                        .unwrap_or_default(),
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Recompute `N / W` + remainder rate slices for `new_rate_per_sec` and push
    /// per-worker `ScaleRateCommand`s over `ControlStream`.
    pub async fn broadcast_scale_rate(&self, run_id: &str, new_rate_per_sec: u64) -> u32 {
        let slices = {
            let mut planner = self.planner.lock().await;
            planner.scale_rate(new_rate_per_sec)
        };
        self.send_sharded_scale_rate(run_id, &slices).await
    }

    async fn send_sharded_scale_rate(&self, run_id: &str, slices: &[WorkerSlice]) -> u32 {
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, u64)> = {
            let guard = self.workers.read().await;
            slices
                .iter()
                .filter_map(|slice| {
                    guard
                        .get(&slice.worker_id)
                        .and_then(|w| w.control_tx.clone())
                        .map(|tx| (tx, slice.rate_per_sec))
                })
                .collect()
        };
        let mut delivered = 0u32;
        for (tx, worker_rate) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::ScaleRate(ScaleRateCommand {
                    run_id: run_id.to_string(),
                    new_rate_per_sec: worker_rate,
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Handle a dropped worker according to `--on-worker-drop abort|continue|rebalance`.
    pub async fn handle_worker_drop(&self, worker_id: &str) -> WorkerDropAction {
        let action = {
            let mut workers = self.workers.write().await;
            let mut merger = self.merger.lock().await;
            let mut leasers = self.unique_leasers.lock().await;
            let mut planner = self.planner.lock().await;
            let mut dispatched = self.dispatched_workers.write().await;

            workers.remove(worker_id);
            self.remove_session_binding(worker_id);
            merger.remove_worker(worker_id);
            for leaser in leasers.values_mut() {
                leaser.expire_worker_leases(worker_id, "worker dropped");
            }
            dispatched.remove(worker_id);
            planner.handle_worker_drop(worker_id)
        };
        match &action {
            WorkerDropAction::Abort { reason } => {
                let _ = self.broadcast_stop(&self.run_id, reason).await;
            }
            WorkerDropAction::Continue { .. } => {}
            WorkerDropAction::Rebalance { updated_slices } => {
                let has_arrival_rate = {
                    let planner = self.planner.lock().await;
                    planner.workload().rate_per_sec > 0
                };
                if has_arrival_rate {
                    let _ = self
                        .send_sharded_scale_rate(&self.run_id, updated_slices)
                        .await;
                }
            }
        }
        action
    }

    /// Inspect registered workers for expired `3x` heartbeat leases or closed control streams,
    /// skipping workers that have already emitted their final `is_final = true` metrics delta.
    /// Invokes [`Self::handle_worker_drop`] for each dropped worker and returns the resulting actions.
    pub async fn reap_dropped_workers(&self) -> Vec<(String, WorkerDropAction)> {
        let now_ms = unix_ms_now();
        let hb_ms = u64::try_from(self.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3).max(1);

        let (candidates, non_dispatched_expired): (Vec<String>, Vec<String>) = {
            let workers = self.workers.read().await;
            let planner = self.planner.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let run_dispatched = self.run_dispatched.load(Ordering::SeqCst);
            let mut active_candidates = Vec::new();
            let mut non_dispatched = Vec::new();
            for (id, w) in workers.iter() {
                let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                let lease_expired = now_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                if ctrl_closed || lease_expired {
                    let is_participant = if run_dispatched {
                        dispatched.contains(id)
                    } else {
                        w.control_tx.is_some() || planner.is_active_worker(id)
                    };
                    if is_participant {
                        active_candidates.push(id.clone());
                    } else {
                        non_dispatched.push(id.clone());
                    }
                }
            }
            (active_candidates, non_dispatched)
        };

        if !non_dispatched_expired.is_empty() {
            let mut workers = self.workers.write().await;
            let mut merger = self.merger.lock().await;
            let mut leasers = self.unique_leasers.lock().await;
            let mut planner = self.planner.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let dispatched_now = self.run_dispatched.load(Ordering::SeqCst);
            for id in &non_dispatched_expired {
                let still_non_dispatched = workers.get(id).is_some_and(|w| {
                    if dispatched_now {
                        !dispatched.contains(id)
                    } else {
                        w.control_tx.is_none() && !planner.is_active_worker(id)
                    }
                });
                if still_non_dispatched {
                    workers.remove(id);
                    self.remove_session_binding(id);
                    planner.remove_prerun_worker(id);
                    merger.remove_worker(id);
                    for leaser in leasers.values_mut() {
                        leaser.expire_worker_leases(id, "expired non-dispatched worker pruned");
                    }
                }
            }
        }

        if candidates.is_empty() {
            return Vec::new();
        }

        let mut dropped_ids: Vec<String> = {
            let merger = self.merger.lock().await;
            candidates
                .into_iter()
                .filter(|id| !merger.is_worker_finished(id))
                .collect()
        };
        dropped_ids.sort();

        let mut actions = Vec::with_capacity(dropped_ids.len());
        for worker_id in dropped_ids {
            let action = self.handle_worker_drop(&worker_id).await;
            actions.push((worker_id, action));
        }
        actions
    }

    /// Prune workers whose `control_tx` is already closed or whose `3x` heartbeat lease has
    /// expired prior to `StartRun`, removing them from `workers`, `planner`, `merger`, and
    /// `unique_leasers` **without** triggering `OnWorkerDrop::Abort` or `broadcast_stop`.
    pub async fn prune_prerun_dropped_workers(&self) -> Vec<String> {
        let now_ms = unix_ms_now();
        let hb_ms = u64::try_from(self.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3).max(1);

        let mut candidates: Vec<String> = {
            let workers = self.workers.read().await;
            workers
                .iter()
                .filter_map(|(id, w)| {
                    let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                    let lease_expired = now_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                    (ctrl_closed || lease_expired).then(|| id.clone())
                })
                .collect()
        };
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort();

        let mut pruned = Vec::new();
        {
            let mut workers = self.workers.write().await;
            let mut planner = self.planner.lock().await;
            let verify_ms = unix_ms_now();
            for id in candidates {
                let still_dropped = workers.get(&id).is_some_and(|w| {
                    let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                    let lease_expired =
                        verify_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                    ctrl_closed || lease_expired
                });
                if still_dropped {
                    workers.remove(&id);
                    planner.remove_prerun_worker(&id);
                    pruned.push(id);
                }
            }
        }
        if !pruned.is_empty() {
            for id in &pruned {
                self.remove_session_binding(id);
            }
            {
                let mut merger = self.merger.lock().await;
                for id in &pruned {
                    merger.remove_worker(id);
                }
            }
            {
                let mut leasers = self.unique_leasers.lock().await;
                for leaser in leasers.values_mut() {
                    for id in &pruned {
                        leaser.expire_worker_leases(id, "pre-run worker pruned");
                    }
                }
            }
        }
        pruned
    }

    /// Broadcast a `StopCommand` (`force: false`) to all connected workers over `ControlStream`.
    pub async fn broadcast_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: false,
        }))
        .await
    }

    /// Broadcast a hard `StopCommand` (`force: true`) to all connected workers over `ControlStream`.
    pub async fn broadcast_force_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: true,
        }))
        .await
    }

    async fn broadcast_control(&self, payload: control_command::Payload) -> u32 {
        let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
        let cmd = ControlCommand {
            command_seq: seq,
            payload: Some(payload),
        };
        let senders: Vec<mpsc::Sender<Result<ControlCommand, Status>>> = {
            let guard = self.workers.read().await;
            guard
                .values()
                .filter_map(|w| w.control_tx.clone())
                .collect()
        };
        let mut delivered = 0u32;
        for tx in senders {
            if tx.send(Ok(cmd.clone())).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    fn remove_session_binding(&self, worker_id: &str) {
        if let Ok(mut guard) = self.session_bindings.lock() {
            guard.remove(worker_id);
        }
    }

    fn is_token_valid(&self, provided: &str) -> bool {
        let Some(expected) = &self.expected_token else {
            return true;
        };
        constant_time_eq(expected.as_bytes(), provided.as_bytes())
    }
}

/// `tonic` gRPC service implementation for the cluster coordinator.
#[derive(Debug, Clone)]
pub struct CoordinatorService {
    state: Arc<CoordinatorState>,
    /// `true` when served over mTLS; plaintext (`--allow-insecure-http`) peers are
    /// treated as `PeerAuth::Insecure` (M8 #135).
    mtls_required: bool,
}

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    /// Plaintext-compatible service (`mtls_required = false`).
    #[must_use]
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self::with_mtls(state, false)
    }

    /// Service with explicit mTLS enforcement.
    #[must_use]
    pub fn with_mtls(state: Arc<CoordinatorState>, mtls_required: bool) -> Self {
        Self {
            state,
            mtls_required,
        }
    }

    #[must_use]
    pub fn state(&self) -> &Arc<CoordinatorState> {
        &self.state
    }

    fn peer_auth<T>(&self, request: &Request<T>) -> Result<PeerAuth, Status> {
        peer_auth_from_request(request, self.mtls_required)
    }

    /// Control RPC gate (`ObserveCluster` needs `viewer+`; `ScaleRate`, `Pause`, `Resume`,
    /// `Stop` need `operator+`). Returns the caller's role.
    ///
    /// * Without OIDC: unchanged M8 behaviour (operator mTLS or plaintext peers, as `admin`).
    /// * With OIDC: an operator certificate is `admin`; a worker certificate is always denied;
    ///   otherwise an `authorization: Bearer <jwt>` is required (`UNAUTHENTICATED` when
    ///   missing/invalid/expired, `PERMISSION_DENIED` for an insufficient role).
    async fn authorize_control<T>(
        &self,
        request: &Request<T>,
        required: Role,
        rpc: &str,
    ) -> Result<Role, Status> {
        let Some(verifier) = self.state.oidc.as_ref() else {
            require_operator(&self.peer_auth(request)?)?;
            return Ok(Role::Admin);
        };
        let has_cert = request.peer_certs().is_some_and(|c| !c.is_empty());
        if self.mtls_required
            && has_cert
            && let PeerAuth::Mtls(id) = self.peer_auth(request)?
            && let Some(decision) = control_role_from_peer(&id)
        {
            let role = decision?;
            require_role(role, required, rpc)?;
            return Ok(role);
        }
        let Some(token) = bearer_token_from_metadata(request.metadata())? else {
            return Err(Status::unauthenticated(
                "control RPCs require an operator certificate (OU=loadbench-operator) or an OIDC bearer token",
            ));
        };
        let identity = verifier
            .verify(token)
            .await
            .map_err(|e| oidc_error_status(&e))?;
        require_role(identity.role, required, rpc)?;
        Ok(identity.role)
    }

    /// Worker RPC gate. Pool credentials must also present the session token minted at
    /// registration (`registering = true` skips that check; the token is minted afterwards).
    fn authorize_worker_parts(
        &self,
        auth: &PeerAuth,
        token: Option<&str>,
        worker_id: &str,
        registering: bool,
    ) -> Result<WorkerCredential, Status> {
        let cred = require_worker(auth, worker_id)?;
        if cred == WorkerCredential::Pool && !registering {
            let PeerAuth::Mtls(peer) = auth else {
                return Err(Status::permission_denied("pool credential requires mTLS"));
            };
            let binding = self
                .state
                .session_bindings
                .lock()
                .ok()
                .and_then(|g| g.get(worker_id).cloned());
            let (Some(binding), Some(presented)) = (binding, token) else {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            };
            if !verify_session_token(&binding, worker_id, peer, presented) {
                return Err(Status::unauthenticated("invalid worker session token"));
            }
        }
        Ok(cred)
    }

    fn authorize_worker<T>(
        &self,
        request: &Request<T>,
        worker_id: &str,
    ) -> Result<WorkerCredential, Status> {
        let auth = self.peer_auth(request)?;
        self.authorize_worker_parts(
            &auth,
            session_token_from_metadata(request.metadata()),
            worker_id,
            false,
        )
    }
}

#[allow(clippy::result_large_err)]
#[tonic::async_trait]
impl ClusterService for CoordinatorService {
    async fn register_worker(
        &self,
        request: Request<RegisterWorkerRequest>,
    ) -> Result<Response<RegisterWorkerResponse>, Status> {
        let auth = self.peer_auth(&request)?;
        let presented_session = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        if req.worker_id.trim().is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }
        let credential = self.authorize_worker_parts(&auth, None, &req.worker_id, true)?;
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let hb_ms = u64::try_from(self.state.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3);
        let feeder_sharding = req.features.as_ref().is_some_and(|f| f.feeder_sharding);
        let per_phase_sharding = req.features.as_ref().is_some_and(|f| f.per_phase_sharding);
        let features = req
            .features
            .map(|f| CompiledFeatures {
                protocols: f.protocols,
                http3: f.http3,
                telemetry: f.telemetry,
                scripting: f.scripting,
                llm: f.llm,
                m5_spec: f.m5_spec,
                wasm_hooks: f.wasm_hooks,
                object_store: f.object_store,
                ceiling_presence: f.ceiling_presence,
            })
            .unwrap_or_default();

        let bound = self.state.bound_spec_features.read().await;
        let mut workers = self.state.workers.write().await;
        // A shared pool certificate must not let one pod hijack another pod's live session:
        // re-registering a worker_id whose binding is still live (heartbeat within the lease)
        // requires that binding's current session token. Per-worker certs (CN == worker_id)
        // are already pinned to their id by `require_worker`.
        if let (WorkerCredential::Pool, PeerAuth::Mtls(peer)) = (credential, &auth) {
            let existing = self
                .state
                .session_bindings
                .lock()
                .ok()
                .and_then(|g| g.get(&req.worker_id).cloned());
            let live = workers.get(&req.worker_id).is_some_and(|w| {
                unix_ms_now().saturating_sub(w.last_heartbeat_unix_ms) <= lease_ms
            });
            if let Some(binding) = existing
                && live
                && !presented_session
                    .as_deref()
                    .is_some_and(|t| verify_session_token(&binding, &req.worker_id, peer, t))
            {
                return Err(Status::already_exists(format!(
                    "worker_id '{}' already has a live session; present its session token or \
                     wait for its lease to expire",
                    req.worker_id
                )));
            }
        }
        if self.state.run_dispatched.load(Ordering::SeqCst) {
            return Ok(Response::new(RegisterWorkerResponse {
                accepted: false,
                reason: "run already started".to_string(),
                run_id: self.state.run_id.clone(),
                heartbeat_interval_ms: hb_ms,
                lease_timeout_ms: lease_ms,
                server_time_unix_ms: unix_ms_now(),
                worker_session_token: String::new(),
            }));
        }
        if let Some(required) = bound.as_ref() {
            for &(feature, capability) in required {
                if !features.supports(feature) {
                    return Ok(Response::new(RegisterWorkerResponse {
                        accepted: false,
                        reason: format!(
                            "worker '{}' is missing required feature '{}' (needed for '{}')",
                            req.worker_id, feature, capability
                        ),
                        run_id: self.state.run_id.clone(),
                        heartbeat_interval_ms: hb_ms,
                        lease_timeout_ms: lease_ms,
                        server_time_unix_ms: unix_ms_now(),
                        worker_session_token: String::new(),
                    }));
                }
            }
        }

        workers
            .entry(req.worker_id.clone())
            .and_modify(|w| {
                if w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed) {
                    w.control_tx = None;
                }
                w.last_heartbeat_unix_ms = unix_ms_now();
                w.features = features;
                w.feeder_sharding = feeder_sharding;
                w.per_phase_sharding = per_phase_sharding;
            })
            .or_insert(RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
                features,
                feeder_sharding,
                per_phase_sharding,
            });
        drop(workers);
        drop(bound);

        let worker_session_token = match (credential, &auth) {
            (WorkerCredential::Pool, PeerAuth::Mtls(peer)) => {
                let (token, binding) = mint_session_token(&req.worker_id, peer)
                    .map_err(|_| Status::internal("failed to mint worker session token"))?;
                if let Ok(mut guard) = self.state.session_bindings.lock() {
                    guard.insert(req.worker_id.clone(), binding);
                }
                token.as_str().to_string()
            }
            _ => String::new(),
        };

        Ok(Response::new(RegisterWorkerResponse {
            accepted: true,
            reason: "ok".to_string(),
            run_id: self.state.run_id.clone(),
            heartbeat_interval_ms: hb_ms,
            lease_timeout_ms: lease_ms,
            server_time_unix_ms: unix_ms_now(),
            worker_session_token,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        self.authorize_worker_parts(&auth, token.as_deref(), &req.worker_id, false)?;
        let mut workers = self.state.workers.write().await;
        let Some(worker) = workers.get_mut(&req.worker_id) else {
            return Err(Status::not_found(format!(
                "unknown worker '{}'",
                req.worker_id
            )));
        };
        worker.last_heartbeat_unix_ms = unix_ms_now();
        worker.active_vus = req.active_vus;
        worker.sent_requests = req.sent_requests;

        let aborted = self.state.stopped.load(Ordering::SeqCst);
        Ok(Response::new(HeartbeatResponse {
            ok: !aborted,
            server_time_unix_ms: unix_ms_now(),
            lease_extended: !aborted,
            abort: aborted,
            abort_reason: if aborted {
                "run stopped by coordinator".to_string()
            } else {
                String::new()
            },
        }))
    }

    type ControlStreamStream = ReceiverStream<Result<ControlCommand, Status>>;

    async fn control_stream(
        &self,
        request: Request<ControlSubscribeRequest>,
    ) -> Result<Response<Self::ControlStreamStream>, Status> {
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        self.authorize_worker_parts(&auth, token.as_deref(), &req.worker_id, false)?;
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let (tx, rx) = mpsc::channel(32);
        let worker_id = req.worker_id.clone();
        let bound = self.state.bound_spec_features.read().await;
        let mut workers = self.state.workers.write().await;
        let mut planner = self.state.planner.lock().await;
        if self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run already started"));
        }
        let Some(entry) = workers.get_mut(&req.worker_id) else {
            return Err(Status::failed_precondition(format!(
                "worker '{}' must register before opening control stream",
                req.worker_id
            )));
        };
        if let Some(required) = bound.as_ref() {
            for &(feature, capability) in required {
                if !entry.features.supports(feature) {
                    return Err(Status::failed_precondition(format!(
                        "worker '{}' is missing required feature '{}' (needed for '{}')",
                        req.worker_id, feature, capability
                    )));
                }
            }
        }
        entry.control_tx = Some(tx.clone());
        entry.last_heartbeat_unix_ms = unix_ms_now();
        planner.register_worker(worker_id);
        drop(planner);
        drop(workers);
        drop(bound);

        let current_secrets = self.state.secret_set.read().await.clone();
        if current_secrets.version > 0 || !current_secrets.taint_secrets.is_empty() {
            let seq = self.state.command_seq.fetch_add(1, Ordering::SeqCst);
            let _ = tx
                .send(Ok(ControlCommand {
                    command_seq: seq,
                    payload: Some(control_command::Payload::SecretSet(
                        current_secrets.to_proto(),
                    )),
                }))
                .await;
        }

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn stream_metrics(
        &self,
        request: Request<Streaming<MetricsDeltaMsg>>,
    ) -> Result<Response<MetricsAck>, Status> {
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let cred = require_worker_cert(&auth)?;
        if cred == WorkerCredential::Pool {
            let PeerAuth::Mtls(peer) = &auth else {
                return Err(Status::permission_denied("pool credential requires mTLS"));
            };
            let Some(presented) = token.as_deref() else {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            };
            let valid_for_any = self
                .state
                .session_bindings
                .lock()
                .ok()
                .is_some_and(|bindings| {
                    bindings.values().fold(false, |acc, b| {
                        acc | verify_session_token_for_peer(b, peer, presented)
                    })
                });
            if !valid_for_any {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            }
        }
        let mut stream = request.into_inner();
        let mut last_seq = 0u64;
        let mut saw_frame = false;
        let mut final_worker_id: Option<String> = None;

        while let Some(msg) = stream.message().await? {
            saw_frame = true;
            self.authorize_worker_parts(&auth, token.as_deref(), &msg.worker_id, false)?;
            last_seq = msg.bucket_seq;
            let outcome = {
                let mut merger = self.state.merger.lock().await;
                merger
                    .merge_delta_with_redactor_opt(&msg, Some(&self.state.redactor), false)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?
            };
            if msg.is_final {
                final_worker_id = Some(msg.worker_id.clone());
            }
            if outcome == MergeOutcome::Merged {
                self.state
                    .total_http_reqs
                    .fetch_add(msg.http_reqs, Ordering::Relaxed);
                self.state
                    .total_http_failed
                    .fetch_add(msg.http_req_failed, Ordering::Relaxed);

                if (msg.llm_cost_nano_usd > 0 || msg.llm_budget_exhausted)
                    && let Some(reason) = self.state.record_worker_llm_cost(
                        &msg.worker_id,
                        msg.llm_cost_nano_usd,
                        msg.llm_budget_exhausted,
                    )
                {
                    let _ = self.state.broadcast_stop(&self.state.run_id, &reason).await;
                }

                let maybe_abort_reason = {
                    let mut planner = self.state.planner.lock().await;
                    let decision = planner.evaluate_global_abort_on(
                        Instant::now(),
                        msg.http_reqs,
                        msg.http_req_failed,
                    );
                    decision
                        .filter(|d| d.tripped)
                        .and_then(|_| planner.abort_reason().map(str::to_string))
                };
                if let Some(reason) = maybe_abort_reason {
                    let _ = self.state.broadcast_stop(&self.state.run_id, &reason).await;
                }
            }
        }

        if !saw_frame {
            return Err(Status::invalid_argument(
                "metrics stream closed without any MetricsDeltaMsg frames",
            ));
        }

        if let Some(worker_id) = final_worker_id {
            self.state
                .merger
                .lock()
                .await
                .mark_worker_finished(worker_id);
        }

        Ok(Response::new(MetricsAck {
            last_bucket_seq: last_seq,
            accepted: true,
        }))
    }

    async fn scale_rate(
        &self,
        request: Request<ScaleRateRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "ScaleRate")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let (applied, clamped) = self.state.clamp_rate(req.new_rate_per_sec);
        let delivered = self.state.broadcast_scale_rate(run_id, applied).await;
        let message = if clamped {
            format!(
                "scaled rate to {applied} rps (requested {} clamped to policy max_rps)",
                req.new_rate_per_sec
            )
        } else {
            format!("scaled rate to {applied} rps")
        };
        Ok(Response::new(ControlAck {
            ok: true,
            message,
            delivered_workers: delivered,
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Stop")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let reason = if req.reason.is_empty() {
            "operator stop"
        } else {
            req.reason.as_str()
        };
        let delivered = self.state.broadcast_stop(run_id, reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: format!("stopped: {reason}"),
            delivered_workers: delivered,
        }))
    }

    async fn force_stop(
        &self,
        request: Request<StopRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "ForceStop")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let reason = if req.reason.is_empty() {
            "operator force stop"
        } else {
            req.reason.as_str()
        };
        let delivered = self.state.broadcast_force_stop(run_id, reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: format!("force stopped: {reason}"),
            delivered_workers: delivered,
        }))
    }

    async fn pause(&self, request: Request<PauseRequest>) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Pause")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        if self.state.stopped.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run is stopping"));
        }
        if !self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("no active run to pause"));
        }
        let delivered = self.state.broadcast_pause(&run_id, &req.reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: "paused".to_string(),
            delivered_workers: delivered,
        }))
    }

    async fn resume(
        &self,
        request: Request<ResumeRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Resume")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        if self.state.stopped.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run is stopping"));
        }
        if !self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("no active run to resume"));
        }
        let delivered = self.state.broadcast_resume(&run_id).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: "resumed".to_string(),
            delivered_workers: delivered,
        }))
    }

    type ObserveClusterStream = ReceiverStream<Result<ClusterLiveEvent, Status>>;

    async fn observe_cluster(
        &self,
        request: Request<ObserveClusterRequest>,
    ) -> Result<Response<Self::ObserveClusterStream>, Status> {
        self.authorize_control(&request, Role::Viewer, "ObserveCluster")
            .await?;
        let req = request.into_inner();
        if !req.run_id.is_empty() && req.run_id != self.state.run_id {
            return Err(Status::not_found(format!("unknown run '{}'", req.run_id)));
        }
        let interval_ms = match req.interval_ms {
            0 => 500,
            n => n.clamp(100, 5_000),
        };
        let state = Arc::clone(&self.state);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(u64::from(interval_ms)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let event = state.live_event().await;
                if tx.send(Ok(event)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, Status>>;

    async fn stream_feeder_bundle(
        &self,
        request: Request<FeederBundleRequest>,
    ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = {
            let bundles = self.state.feeder_bundles.read().await;
            let Some(bundle) = bundles.get(&req.feeder_name) else {
                return Err(Status::not_found(format!(
                    "unknown feeder bundle '{}'",
                    req.feeder_name
                )));
            };
            bundle.to_proto_chunks(&run_id)
        };

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, Status>>;

    async fn stream_proto_bundle(
        &self,
        request: Request<ProtoBundleRequest>,
    ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = {
            let bundles = self.state.proto_bundles.read().await;
            let Some(bundle) = bundles.get(&req.bundle_id) else {
                return Err(Status::not_found(format!(
                    "unknown proto bundle '{}'",
                    req.bundle_id
                )));
            };
            bundle.to_proto_chunks(&run_id)
        };

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type StreamWasmBundleStream = ReceiverStream<Result<WasmBundleChunk, Status>>;

    async fn stream_wasm_bundle(
        &self,
        request: Request<WasmBundleRequest>,
    ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
        // Same worker mTLS (`OU=loadbench-worker`) + session-token authz as the other bundles.
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = self
            .state
            .wasm_bundle
            .read()
            .await
            .to_chunks(&run_id, &req.sha256)
            .ok_or_else(|| Status::not_found("unknown wasm module hash"))?;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn lease_unique_batch(
        &self,
        request: Request<LeaseUniqueBatchRequest>,
    ) -> Result<Response<LeaseUniqueBatchResponse>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let now = Instant::now();
        leaser.expire_stale_leases(now);
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        let requested = (req.requested_rows > 0).then_some(req.requested_rows);

        match leaser.lease_batch(&req.worker_id, requested, now) {
            Some(lease) => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: true,
                lease_id: lease.lease_id,
                start_row: lease.start_row,
                end_row: lease.end_row,
                lease_ttl_ms: ttl_ms,
                exhausted: false,
            })),
            None => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: false,
                lease_id: 0,
                start_row: 0,
                end_row: 0,
                lease_ttl_ms: ttl_ms,
                exhausted: leaser.is_exhausted(),
            })),
        }
    }

    async fn ack_unique_batch(
        &self,
        request: Request<AckUniqueBatchRequest>,
    ) -> Result<Response<AckUniqueBatchResponse>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        if let Some(owner) = leaser.lease_owner(req.lease_id)
            && owner != req.worker_id
        {
            return Err(Status::permission_denied(format!(
                "lease {} is not held by worker '{}'",
                req.lease_id, req.worker_id
            )));
        }
        let ok = leaser.ack_progress(
            &req.worker_id,
            req.lease_id,
            req.consumed_rows,
            req.completed,
            Instant::now(),
        );
        Ok(Response::new(AckUniqueBatchResponse {
            ok,
            lease_ttl_ms: ttl_ms,
        }))
    }
}

/// Start the coordinator gRPC server on `listen_addr` (supporting `127.0.0.1:0`).
///
/// Returns the bound `SocketAddr` and a `JoinHandle` for the server task.
pub async fn spawn_coordinator_server(
    listen_addr: SocketAddr,
    state: Arc<CoordinatorState>,
    tls: Option<CoordinatorTlsConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<
    (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ClusterError>>,
    ),
    ClusterError,
> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let incoming = TcpListenerStream::new(listener);

    let mtls_required = tls.is_some();
    // With OIDC, control-plane clients may authenticate by bearer token alone, so the TLS
    // layer makes client certificates optional; worker RPCs still demand a verified
    // `OU=loadbench-worker` certificate in `peer_auth_from_request` (M9 #148).
    let client_cert_optional = state.oidc_verifier().is_some();
    let mut builder = Server::builder();
    if let Some(tls_cfg) = tls {
        // Copies are handed to tonic; `tls_cfg` zeroizes its own buffers on drop.
        let identity = Identity::from_pem(&tls_cfg.server_cert_pem, &tls_cfg.server_key_pem);
        let ca = Certificate::from_pem(&tls_cfg.ca_cert_pem);
        let server_tls = ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(ca)
            .client_auth_optional(client_cert_optional);
        builder = builder.tls_config(server_tls)?;
    }

    let svc = ClusterServiceServer::new(CoordinatorService::with_mtls(state, mtls_required));
    let handle = tokio::spawn(async move {
        builder
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(ClusterError::Transport)
    });

    Ok((local_addr, handle))
}

/// Serialized worker-side mTLS client certificate reload state (`H1`).
#[derive(Debug, Default)]
pub struct ClientCertReloadState {
    pub reloader: Option<Arc<loadbench_core::transport::RotatingClientCert>>,
    pub last_applied_version: u64,
}

/// Live worker runtime state observable by callers and tests.
pub struct WorkerRuntimeState {
    pub worker_id: String,
    pub effective_rate_per_sec: AtomicU64,
    pub effective_vus: AtomicU64,
    pub effective_max_in_flight: AtomicU64,
    pub effective_max_rps: AtomicU64,
    pub effective_connections: AtomicU64,
    pub global_vu_offset: AtomicU64,
    pub scheduled_start_at_unix_ms: AtomicU64,
    pub partitioned: AtomicBool,
    pub local_abort_tripped: AtomicBool,
    pub aborted: AtomicBool,
    pub lease_expired: AtomicBool,
    pub run_completed: AtomicBool,
    pub stop_reason: std::sync::Mutex<Option<String>>,
    pub run_error: std::sync::Mutex<Option<String>>,
    pub active_runner: std::sync::Mutex<Option<Arc<ScenarioRunner>>>,
    /// Active rotating mTLS client certificate resolver and applied `SecretSet.version` (`H1`).
    pub active_client_cert: std::sync::Mutex<ClientCertReloadState>,
    pub secret_store: WorkerSecretStore,
    /// Pooled-credential session token returned by `RegisterWorker` (M8 #135).
    pub session_token: std::sync::Mutex<Option<String>>,
    /// `true` while the coordinator has paused the run; applied to a runner that starts late.
    /// Written only while holding [`Self::active_runner`] so pause / resume and runner
    /// installation are serialized.
    pub pause_requested: AtomicBool,
    /// `true` once a `ScaleRate` command has overridden the run's arrival rate; applied on late
    /// runner installation under [`Self::active_runner`].
    pub rate_override_requested: AtomicBool,
    /// Baseline `effective_policy.max_rps` of the installed runner (restored when scaling from
    /// `0` to `> 0`). Lock ordering: always acquire [`Self::active_runner`] BEFORE this mutex.
    pub(crate) baseline_max_rps: std::sync::Mutex<Option<u64>>,
    /// Verified WASM hook modules for the current run (fetched via `StreamWasmBundle`);
    /// cleared by [`Self::reset`].
    pub wasm_bundle: std::sync::Mutex<WasmBundle>,
    /// Generation id of the current run task. Bumped when a run task is spawned and by
    /// [`Self::reset`], so a stale (orphaned) run task can never touch a newer run's state.
    /// Read and written under [`Self::active_runner`].
    pub run_generation: AtomicU64,
}

impl std::fmt::Debug for WorkerRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerRuntimeState")
            .field("worker_id", &self.worker_id)
            .field(
                "effective_rate_per_sec",
                &self.effective_rate_per_sec.load(Ordering::Relaxed),
            )
            .field("effective_vus", &self.effective_vus.load(Ordering::Relaxed))
            .field(
                "effective_max_in_flight",
                &self.effective_max_in_flight.load(Ordering::Relaxed),
            )
            .field(
                "effective_max_rps",
                &self.effective_max_rps.load(Ordering::Relaxed),
            )
            .field(
                "effective_connections",
                &self.effective_connections.load(Ordering::Relaxed),
            )
            .field(
                "global_vu_offset",
                &self.global_vu_offset.load(Ordering::Relaxed),
            )
            .field(
                "scheduled_start_at_unix_ms",
                &self.scheduled_start_at_unix_ms.load(Ordering::Relaxed),
            )
            .field("partitioned", &self.partitioned.load(Ordering::Relaxed))
            .field(
                "local_abort_tripped",
                &self.local_abort_tripped.load(Ordering::Relaxed),
            )
            .field("aborted", &self.aborted.load(Ordering::Relaxed))
            .field("lease_expired", &self.lease_expired.load(Ordering::Relaxed))
            .field("run_completed", &self.run_completed.load(Ordering::Relaxed))
            .finish()
    }
}

impl WorkerRuntimeState {
    #[must_use]
    pub fn new(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            effective_rate_per_sec: AtomicU64::new(0),
            effective_vus: AtomicU64::new(0),
            effective_max_in_flight: AtomicU64::new(0),
            effective_max_rps: AtomicU64::new(0),
            effective_connections: AtomicU64::new(0),
            global_vu_offset: AtomicU64::new(0),
            scheduled_start_at_unix_ms: AtomicU64::new(0),
            partitioned: AtomicBool::new(false),
            local_abort_tripped: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            lease_expired: AtomicBool::new(false),
            run_completed: AtomicBool::new(false),
            stop_reason: std::sync::Mutex::new(None),
            run_error: std::sync::Mutex::new(None),
            active_runner: std::sync::Mutex::new(None),
            active_client_cert: std::sync::Mutex::new(ClientCertReloadState::default()),
            secret_store: WorkerSecretStore::default(),
            session_token: std::sync::Mutex::new(None),
            pause_requested: AtomicBool::new(false),
            rate_override_requested: AtomicBool::new(false),
            baseline_max_rps: std::sync::Mutex::new(None),
            run_generation: AtomicU64::new(0),
            wasm_bundle: std::sync::Mutex::new(WasmBundle::default()),
        }
    }

    fn lock_runner(&self) -> std::sync::MutexGuard<'_, Option<Arc<ScenarioRunner>>> {
        self.active_runner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn apply_rate_to_runner(runner: &ScenarioRunner, rate: u64, baseline_max_rps: Option<u64>) {
        if rate == 0 {
            runner.set_max_rps(Some(0));
            runner.set_rate_override(Some(loadbench_core::engine::pacer::MIN_RATE_OVERRIDE_RPS));
        } else {
            runner.set_max_rps(baseline_max_rps);
            runner.set_rate_override(Some(rate as f64));
        }
    }

    /// Start a new run generation (invalidating every older run task) and return its id.
    pub fn begin_run_generation(&self) -> u64 {
        let _guard = self.lock_runner();
        self.run_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Whether `generation` is still the current run generation.
    #[must_use]
    pub fn is_current_run(&self, generation: u64) -> bool {
        self.run_generation.load(Ordering::SeqCst) == generation
    }

    /// Install (or clear) the active runner for run `generation`. A pending pause or rate
    /// override is applied to a newly installed runner under the same lock that `Pause` /
    /// `Resume` / `ScaleRate` use, so a concurrent command can never be lost. Returns `false`
    /// (no change) for a stale generation.
    pub fn install_runner(&self, generation: u64, runner: Option<Arc<ScenarioRunner>>) -> bool {
        let mut guard = self.lock_runner();
        if !self.is_current_run(generation) {
            return false;
        }
        if let Some(r) = runner.as_ref() {
            let baseline = r.live_metrics().max_rps;
            *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = baseline;
            if self.pause_requested.load(Ordering::SeqCst) {
                r.pause();
            }
            if self.rate_override_requested.load(Ordering::SeqCst) {
                let rate = self.effective_rate_per_sec.load(Ordering::SeqCst);
                Self::apply_rate_to_runner(r, rate, baseline);
            }
        } else {
            *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        *guard = runner;
        true
    }

    /// Mark run `generation` finished: clears the active runner and sets `run_completed`.
    /// No-op (returns `false`) for a stale generation.
    pub fn complete_run(&self, generation: u64) -> bool {
        let mut guard = self.lock_runner();
        if !self.is_current_run(generation) {
            return false;
        }
        *guard = None;
        self.run_completed.store(true, Ordering::SeqCst);
        true
    }

    /// Record a run error for run `generation` (ignored for a stale generation).
    pub fn record_run_error(&self, generation: u64, err: String) {
        let _guard = self.lock_runner();
        if self.is_current_run(generation)
            && let Ok(mut g) = self.run_error.lock()
        {
            *g = Some(err);
        }
    }

    /// Apply a coordinator `PauseRun` (`true`) / `ResumeRun` (`false`): records the request
    /// and forwards it to the active runner, serialized with [`Self::install_runner`].
    pub fn set_paused(&self, paused: bool) {
        let guard = self.lock_runner();
        self.pause_requested.store(paused, Ordering::SeqCst);
        if let Some(runner) = guard.as_ref() {
            if paused {
                runner.pause();
            } else {
                runner.resume();
            }
        }
    }

    /// Apply a coordinator `ScaleRate` (already clamped to worker policy ceiling): records the
    /// rate override and forwards it to the active runner, serialized with [`Self::install_runner`].
    pub fn set_rate_override(&self, clamped_rate: u64) {
        let guard = self.lock_runner();
        self.effective_rate_per_sec
            .store(clamped_rate, Ordering::SeqCst);
        self.rate_override_requested.store(true, Ordering::SeqCst);
        if let Some(runner) = guard.as_ref() {
            let baseline = *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::apply_rate_to_runner(runner, clamped_rate, baseline);
        }
    }

    /// Current pooled session token, if any.
    #[must_use]
    pub fn session_token(&self) -> Option<String> {
        self.session_token.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_stopped(&self, reason: impl Into<String>, expired: bool) {
        self.aborted.store(true, Ordering::SeqCst);
        if expired {
            self.lease_expired.store(true, Ordering::SeqCst);
        }
        if let Ok(mut guard) = self.stop_reason.lock() {
            *guard = Some(reason.into());
        }
    }

    /// Install the active `RotatingClientCert` for `generation` with the `initial_version`
    /// already loaded into `RunnerOptions`, then immediately reconcile against any newer
    /// `SecretSet` that arrived while `ScenarioRunner` was initializing (`H1`).
    pub fn install_client_cert_reloader(
        &self,
        generation: u64,
        reloader: Arc<loadbench_core::transport::RotatingClientCert>,
        initial_version: u64,
    ) {
        let mut state = self
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.is_current_run(generation) {
            return;
        }
        state.reloader = Some(reloader);
        state.last_applied_version = initial_version;
        let latest = self.secret_store.current_secret_set();
        Self::apply_client_cert_locked(&mut state, &latest, self.secret_store.redactor());
    }

    /// Apply mTLS PEMs from `secret_set` to the active `RotatingClientCert` if and only if
    /// `secret_set.version > last_applied_version`, serialized under [`Self::active_client_cert`] (`H1`).
    pub fn sync_client_cert_from_secret_set(&self, secret_set: &SecretSet) {
        let mut state = self
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::apply_client_cert_locked(&mut state, secret_set, self.secret_store.redactor());
    }

    fn apply_client_cert_locked(
        state: &mut ClientCertReloadState,
        secret_set: &SecretSet,
        redactor: &loadbench_core::safety::Redactor,
    ) {
        let Some(reloader) = state.reloader.as_ref() else {
            return;
        };
        if secret_set.version <= state.last_applied_version {
            return;
        }
        let cert_pem = secret_set
            .entries
            .iter()
            .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_CERT_PEM)
            .map(|e| e.value.as_str());
        let key_pem = secret_set
            .entries
            .iter()
            .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_KEY_PEM)
            .map(|e| e.value.as_str());
        let (Some(cert_pem), Some(key_pem)) = (cert_pem, key_pem) else {
            return;
        };
        redactor.add_global_secret(key_pem);
        let unchanged = reloader.current_pem().is_some_and(|(cur_cert, cur_key)| {
            cur_cert == cert_pem.as_bytes() && cur_key.as_slice() == key_pem.as_bytes()
        });
        if unchanged {
            state.last_applied_version = secret_set.version;
            return;
        }
        match reloader.reload_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()) {
            Ok(()) => {
                state.last_applied_version = secret_set.version;
            }
            Err(err) => {
                let scrubbed = redactor.scrub_str(&err.to_string());
                eprintln!(
                    "warning: worker failed to reload rotated mTLS client certificate: {scrubbed}"
                );
            }
        }
    }
}

/// Optional worker execution settings passed to [`run_worker_session_with_options`].
#[derive(Debug, Clone, Default)]
pub struct WorkerSessionOptions {
    /// Custom target CA PEM bundle (`--tls-ca`) for HTTP/gRPC/WS/SSE/HTTP3 target connections.
    pub tls_ca_pem: Option<Vec<u8>>,
    /// Periodic `StreamMetrics` delta flush interval (defaults to `200ms`).
    pub metrics_flush_interval: Option<Duration>,
    /// Bounded deadline to wait for the coordinator's final `MetricsAck` after closing the
    /// metrics stream (defaults to `10s`).
    pub metrics_ack_timeout: Option<Duration>,
}

/// Configuration for bounded coordinator connection retries during cluster startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectRetryConfig {
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_elapsed: Duration,
    pub connect_timeout: Duration,
}

impl Default for ConnectRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 15,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(3),
            max_elapsed: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
        }
    }
}

fn is_transient_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

fn is_permanent_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::Unsupported
    )
}

/// Returns `true` if `err` represents a transient transport/connect error worth retrying
/// (e.g., `ConnectionRefused` while the coordinator is starting), and `false` for
/// permanent TLS (`rustls::Error`), permission, or invalid-input failures.
#[must_use]
pub fn is_transient_connect_error(err: &tonic::transport::Error) -> bool {
    let mut has_transient_io = false;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<rustls::Error>() {
            return false;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_err.get_ref()
                && (inner as &(dyn std::error::Error + 'static)).is::<rustls::Error>()
            {
                return false;
            }
            let kind = io_err.kind();
            if is_permanent_io_error_kind(kind) {
                return false;
            }
            if is_transient_io_error_kind(kind) {
                has_transient_io = true;
            }
        }
        cur = e.source();
    }

    if has_transient_io {
        return true;
    }

    let msg = err.to_string().to_ascii_lowercase();
    !(msg.contains("certificate")
        || msg.contains("rustls")
        || msg.contains("handshake")
        || msg.contains("invalid peer")
        || msg.contains("unknown issuer")
        || msg.contains("permission denied")
        || msg.contains("invalid input"))
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn connect_coordinator_client_inner(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
    mut external_shutdown: Option<&mut watch::Receiver<bool>>,
) -> Result<
    Option<(
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    )>,
    ClusterError,
> {
    let validated = validate_endpoint_security(security)?;
    let (endpoint_str, token_secret, tls_opt) = match validated {
        ValidatedTransport::Mtls {
            endpoint,
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
            token_secret,
        } => {
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca_cert_pem))
                .identity(Identity::from_pem(client_cert_pem, client_key_pem));
            (endpoint, token_secret, Some(tls))
        }
        ValidatedTransport::InsecurePlaintext {
            endpoint,
            token_secret,
        } => (endpoint, token_secret, None),
    };

    let mut endpoint = Endpoint::from_shared(endpoint_str)?;
    endpoint = endpoint.connect_timeout(config.connect_timeout);
    if let Some(tls) = tls_opt {
        endpoint = endpoint.tls_config(tls)?;
    }

    let max_attempts = config.max_attempts.max(1);
    let started = Instant::now();
    let mut backoff = config.initial_backoff;

    for attempt in 1..=max_attempts {
        if let Some(rx) = external_shutdown.as_ref()
            && *rx.borrow()
        {
            return Ok(None);
        }

        let connect_res = if let Some(rx) = external_shutdown.as_deref_mut() {
            tokio::select! {
                res = endpoint.connect() => res,
                () = wait_for_shutdown(rx) => return Ok(None),
            }
        } else {
            endpoint.connect().await
        };

        match connect_res {
            Ok(channel) => {
                return Ok(Some((ClusterServiceClient::new(channel), token_secret)));
            }
            Err(err) => {
                if !is_transient_connect_error(&err) || attempt == max_attempts {
                    return Err(ClusterError::Transport(err));
                }
                let elapsed = started.elapsed();
                if elapsed >= config.max_elapsed {
                    return Err(ClusterError::Transport(err));
                }
                let remaining = config.max_elapsed.saturating_sub(elapsed);
                let sleep_dur = backoff.min(config.max_backoff).min(remaining);
                if sleep_dur.is_zero() {
                    return Err(ClusterError::Transport(err));
                }

                if let Some(rx) = external_shutdown.as_deref_mut() {
                    tokio::select! {
                        () = tokio::time::sleep(sleep_dur) => {}
                        () = wait_for_shutdown(rx) => return Ok(None),
                    }
                } else {
                    tokio::time::sleep(sleep_dur).await;
                }

                backoff = backoff.saturating_mul(2).min(config.max_backoff);
            }
        }
    }

    unreachable!("loop always returns on attempt == max_attempts or Ok")
}

/// Connect a `tonic` channel to the coordinator, enforcing mTLS + CA-pinned join-token rules
/// with bounded exponential-backoff retry for transient startup failures.
pub async fn connect_coordinator_client(
    security: &EndpointSecurityConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    connect_coordinator_client_with_retry(security, ConnectRetryConfig::default()).await
}

/// Connect a `tonic` channel to the coordinator with explicit [`ConnectRetryConfig`].
pub async fn connect_coordinator_client_with_retry(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    match connect_coordinator_client_inner(security, config, None).await? {
        Some(pair) => Ok(pair),
        None => unreachable!("external_shutdown is None"),
    }
}

/// Run the worker control + heartbeat + `3x` dead-man lease loop until stopped or lease expiry.
pub async fn run_worker_session(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    external_shutdown: watch::Receiver<bool>,
) -> Result<(), ClusterError> {
    run_worker_session_with_retry(
        security,
        worker_id,
        policy_ceiling,
        runtime_state,
        external_shutdown,
        ConnectRetryConfig::default(),
    )
    .await
}

/// Run the worker control + heartbeat + `3x` dead-man lease loop with explicit [`ConnectRetryConfig`].
pub async fn run_worker_session_with_retry(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    external_shutdown: watch::Receiver<bool>,
    retry_config: ConnectRetryConfig,
) -> Result<(), ClusterError> {
    run_worker_session_with_options(
        security,
        worker_id,
        policy_ceiling,
        runtime_state,
        external_shutdown,
        retry_config,
        WorkerSessionOptions::default(),
    )
    .await
}

/// Run the worker control + heartbeat + `3x` dead-man lease + workload execution loop
/// with explicit [`ConnectRetryConfig`] and [`WorkerSessionOptions`].
pub async fn run_worker_session_with_options(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    mut external_shutdown: watch::Receiver<bool>,
    retry_config: ConnectRetryConfig,
    session_options: WorkerSessionOptions,
) -> Result<(), ClusterError> {
    let Some((mut client, token_secret)) =
        connect_coordinator_client_inner(security, retry_config, Some(&mut external_shutdown))
            .await?
    else {
        runtime_state.set_stopped("shutdown signal", false);
        return Ok(());
    };
    let token = token_secret.unwrap_or_default();
    let compiled = CompiledFeatures::current();

    let mut reg_req = Request::new(RegisterWorkerRequest {
        worker_id: worker_id.clone(),
        join_token: token.clone(),
        max_rps_cap: policy_ceiling.policy.max_rps.unwrap_or(0),
        max_in_flight_cap: policy_ceiling.policy.max_in_flight.unwrap_or(0),
        client_time_unix_ms: unix_ms_now(),
        features: Some(PbCompiledFeatures {
            protocols: compiled.protocols,
            http3: compiled.http3,
            telemetry: compiled.telemetry,
            scripting: compiled.scripting,
            llm: compiled.llm,
            m5_spec: compiled.m5_spec,
            wasm_hooks: compiled.wasm_hooks,
            feeder_sharding: true,
            object_store: compiled.object_store,
            ceiling_presence: compiled.ceiling_presence,
            per_phase_sharding: true,
        }),
    });
    if !token.is_empty()
        && let Ok(val) = MetadataValue::try_from(token.as_str())
    {
        reg_req.metadata_mut().insert("x-join-token", val);
    }
    // Re-registering with the coordinator that minted our session proves continuity.
    let reg_req = with_session_token(reg_req, runtime_state.session_token().as_deref());

    let reg_resp = client.register_worker(reg_req).await?.into_inner();
    if !reg_resp.accepted {
        if reg_resp.reason.to_ascii_lowercase().contains("token") {
            return Err(ClusterError::InvalidToken(reg_resp.reason));
        }
        return Err(ClusterError::RegistrationRejected(reg_resp.reason));
    }

    let session_token =
        (!reg_resp.worker_session_token.is_empty()).then(|| reg_resp.worker_session_token.clone());
    if let Ok(mut guard) = runtime_state.session_token.lock() {
        guard.clone_from(&session_token);
    }

    let hb_interval = Duration::from_millis(reg_resp.heartbeat_interval_ms.max(10));
    let lease = DeadManLease::new(hb_interval);
    let run_id = reg_resp.run_id;

    let mut control_stream = client
        .control_stream(with_session_token(
            Request::new(ControlSubscribeRequest {
                worker_id: worker_id.clone(),
                join_token: token,
            }),
            session_token.as_deref(),
        ))
        .await?
        .into_inner();

    let (abort_tx, mut abort_rx) = watch::channel(false);

    // Heartbeat sender task.
    let mut hb_client = client.clone();
    let hb_lease = lease.clone();
    let hb_worker_id = worker_id.clone();
    let hb_run_id = run_id.clone();
    let hb_abort_tx = abort_tx.clone();
    let mut hb_abort_rx = abort_rx.clone();
    let hb_state = Arc::clone(&runtime_state);
    let hb_session_token = session_token.clone();
    let hb_task = tokio::spawn(async move {
        let mut seq = 1u64;
        let mut ticker = tokio::time::interval(hb_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let (active_vus, sent_requests) = hb_state
                        .active_runner
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(|r| (r.active_vus(), r.live_metrics().http_reqs_total)))
                        .unwrap_or((0, 0));
                    let resp = hb_client.heartbeat(with_session_token(
                        Request::new(HeartbeatRequest {
                            worker_id: hb_worker_id.clone(),
                            run_id: hb_run_id.clone(),
                            seq,
                            active_vus,
                            sent_requests,
                        }),
                        hb_session_token.as_deref(),
                    )).await;
                    seq = seq.saturating_add(1);
                    match resp {
                        Ok(r) => {
                            hb_state.partitioned.store(false, Ordering::SeqCst);
                            let inner = r.into_inner();
                            if inner.abort {
                                hb_state.set_stopped(inner.abort_reason, false);
                                trigger_active_runner_stop(&hb_state);
                                let _ = hb_abort_tx.send(true);
                                break;
                            }
                            if inner.ok && inner.lease_extended {
                                hb_lease.renew();
                            }
                        }
                        Err(_) => {
                            hb_state.partitioned.store(true, Ordering::SeqCst);
                        }
                    }
                }
                _ = hb_abort_rx.changed() => {
                    if *hb_abort_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // Dead-man lease watchdog task: expires at 3x heartbeat_interval without renewal.
    let watchdog_lease = lease.clone();
    let watchdog_abort_tx = abort_tx.clone();
    let mut watchdog_abort_rx = abort_rx.clone();
    let watchdog_state = Arc::clone(&runtime_state);
    let poll_step = (hb_interval / 4).max(Duration::from_millis(5));
    let watchdog_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_step);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if watchdog_lease.is_expired() {
                        watchdog_state.set_stopped(
                            format!("dead-man lease expired after {:?}", watchdog_lease.lease_timeout()),
                            true,
                        );
                        trigger_active_runner_stop(&watchdog_state);
                        let _ = watchdog_abort_tx.send(true);
                        break;
                    }
                }
                _ = watchdog_abort_rx.changed() => {
                    if *watchdog_abort_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let (run_err_tx, mut run_err_rx) = mpsc::channel::<ClusterError>(4);
    let mut active_run_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut draining_grace_deadline: Option<tokio::time::Instant> = None;
    let mut force_stop_requested = false;
    let mut control_stream_closed = false;
    let mut result = Ok(());
    loop {
        tokio::select! {
            Some(err) = run_err_rx.recv() => {
                runtime_state.set_stopped(err.to_string(), false);
                trigger_active_runner_stop(&runtime_state);
                let _ = abort_tx.send(true);
                result = Err(err);
                break;
            }
            _ = async {
                if let Some(handle) = active_run_task.as_mut() {
                    let _ = handle.await;
                }
            }, if draining_grace_deadline.is_some() && active_run_task.is_some() => {
                active_run_task = None;
                break;
            }
            _ = async {
                if let Some(deadline) = draining_grace_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if draining_grace_deadline.is_some() => {
                if let Some(handle) = active_run_task.take() {
                    handle.abort();
                    let _ = handle.await;
                }
                break;
            }
            msg = control_stream.message(), if !control_stream_closed => {
                match msg {
                    Ok(Some(cmd)) => {
                        match cmd.payload {
                            Some(control_command::Payload::StartRun(start)) => {
                                {
                                    let _guard = runtime_state.lock_runner();
                                    runtime_state.pause_requested.store(false, Ordering::SeqCst);
                                    runtime_state
                                        .rate_override_requested
                                        .store(false, Ordering::SeqCst);
                                    *runtime_state
                                        .baseline_max_rps
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                }
                                if !start.target_url.is_empty()
                                    && let Err(err) = policy_ceiling.check_target_url(&start.target_url)
                                {
                                    runtime_state.set_stopped(err.to_string(), false);
                                    let _ = abort_tx.send(true);
                                    result = Err(err);
                                    break;
                                }
                                let clamped_rate = policy_ceiling.clamp_rate(start.rate_per_sec);
                                let clamped_in_flight = clamp_optional_u64(
                                    start_run_max_in_flight(&start),
                                    policy_ceiling.policy.max_in_flight,
                                );
                                let clamped_max_rps = clamp_optional_u64(
                                    start_run_max_rps(&start),
                                    policy_ceiling.policy.max_rps,
                                );
                                let clamped_connections = start
                                    .connections
                                    .map(|c| policy_ceiling.clamp_in_flight(c));
                                runtime_state.effective_rate_per_sec.store(clamped_rate, Ordering::SeqCst);
                                runtime_state.effective_vus.store(start.vus, Ordering::SeqCst);
                                runtime_state
                                    .effective_max_in_flight
                                    .store(clamped_in_flight.unwrap_or(0), Ordering::SeqCst);
                                runtime_state
                                    .effective_max_rps
                                    .store(clamped_max_rps.unwrap_or(0), Ordering::SeqCst);
                                runtime_state
                                    .effective_connections
                                    .store(clamped_connections.unwrap_or(0), Ordering::SeqCst);
                                runtime_state.global_vu_offset.store(start.global_vu_offset, Ordering::SeqCst);
                                runtime_state.scheduled_start_at_unix_ms.store(start.start_at_unix_ms, Ordering::SeqCst);

                                if !start.spec_yaml.is_empty() {
                                    if let Some(prev) = active_run_task.take() {
                                        trigger_active_runner_stop(&runtime_state);
                                        let _ = prev.await;
                                    }
                                    let run_generation = runtime_state.begin_run_generation();
                                    let run_client = client.clone();
                                    let run_worker_id = worker_id.clone();
                                    let run_policy = policy_ceiling.clone();
                                    let run_state = Arc::clone(&runtime_state);
                                    let run_abort_rx = abort_rx.clone();
                                    let run_opts = session_options.clone();
                                    let err_tx = run_err_tx.clone();
                                    active_run_task = Some(tokio::spawn(async move {
                                        if let Err(err) = execute_worker_spec_run(
                                            run_client,
                                            run_worker_id,
                                            run_policy,
                                            run_state.clone(),
                                            start,
                                            clamped_rate,
                                            clamped_in_flight,
                                            clamped_max_rps,
                                            clamped_connections,
                                            run_opts,
                                            run_abort_rx,
                                            run_generation,
                                        ).await {
                                            if !run_state.is_current_run(run_generation) {
                                                return;
                                            }
                                            run_state.record_run_error(run_generation, err.to_string());
                                            let _ = err_tx.send(err).await;
                                        }
                                    }));
                                }
                            }
                            Some(control_command::Payload::ScaleRate(scale)) => {
                                let clamped = policy_ceiling.clamp_rate(scale.new_rate_per_sec);
                                runtime_state.set_rate_override(clamped);
                            }
                            Some(control_command::Payload::Stop(stop)) => {
                                runtime_state.set_stopped(stop.reason, false);
                                if stop.force || active_run_task.is_none() {
                                    force_stop_requested |= stop.force;
                                    if stop.force {
                                        trigger_active_runner_hard_stop(&runtime_state);
                                    } else {
                                        trigger_active_runner_stop(&runtime_state);
                                    }
                                    let _ = abort_tx.send(true);
                                    break;
                                }
                                // Keep `control_stream` open during the graceful drain window so
                                // a follow-up `StopCommand { force: true }` can escalate to a
                                // hard stop immediately.
                                trigger_active_runner_stop(&runtime_state);
                                if draining_grace_deadline.is_none() {
                                    draining_grace_deadline =
                                        Some(tokio::time::Instant::now() + RUN_TASK_STOP_GRACE);
                                }
                                let _ = abort_tx.send(true);
                            }
                            Some(control_command::Payload::SecretSet(update)) => {
                                let has_mtls_update = update.entries.iter().any(|e| {
                                    e.name == SECRET_KEY_MTLS_CLIENT_CERT_PEM
                                        || e.name == SECRET_KEY_MTLS_CLIENT_KEY_PEM
                                });
                                if runtime_state
                                    .secret_store
                                    .apply_secret_set(SecretSet::from_proto(&update))
                                    && has_mtls_update
                                {
                                    let current = runtime_state.secret_store.current_secret_set();
                                    runtime_state.sync_client_cert_from_secret_set(&current);
                                }
                            }
                            Some(control_command::Payload::PauseRun(_)) => {
                                runtime_state.set_paused(true);
                            }
                            Some(control_command::Payload::ResumeRun(_)) => {
                                runtime_state.set_paused(false);
                            }
                            Some(control_command::Payload::Ping(_)) | None => {}
                        }
                    }
                    Ok(None) => {
                        // Stream closed; keep waiting for dead-man lease, drain completion, or external shutdown.
                        control_stream_closed = true;
                    }
                    Err(_) => {
                        tokio::time::sleep(poll_step).await;
                    }
                }
            }
            _ = abort_rx.changed() => {
                if *abort_rx.borrow() {
                    if runtime_state.lease_expired.load(Ordering::SeqCst) {
                        trigger_active_runner_stop(&runtime_state);
                        result = Err(ClusterError::LeaseExpired(lease.lease_timeout()));
                        break;
                    }
                    if active_run_task.is_none() || force_stop_requested {
                        if force_stop_requested {
                            trigger_active_runner_hard_stop(&runtime_state);
                        } else {
                            trigger_active_runner_stop(&runtime_state);
                        }
                        break;
                    }
                    trigger_active_runner_stop(&runtime_state);
                    if draining_grace_deadline.is_none() {
                        draining_grace_deadline =
                            Some(tokio::time::Instant::now() + RUN_TASK_STOP_GRACE);
                    }
                }
            }
            _ = external_shutdown.changed() => {
                if *external_shutdown.borrow() {
                    runtime_state.set_stopped("shutdown signal", false);
                    trigger_active_runner_stop(&runtime_state);
                    let _ = abort_tx.send(true);
                    break;
                }
            }
        }
    }

    let _ = abort_tx.send(true);
    if force_stop_requested {
        trigger_active_runner_hard_stop(&runtime_state);
    } else {
        trigger_active_runner_stop(&runtime_state);
    }
    if let Some(handle) = active_run_task {
        let grace = draining_grace_deadline.map_or(RUN_TASK_STOP_GRACE, |d| {
            d.saturating_duration_since(tokio::time::Instant::now())
        });
        join_run_task(handle, grace).await;
    }
    let _ = hb_task.await;
    let _ = watchdog_task.await;
    result
}

/// How long a run task may take to honour a graceful stop at session end before it is aborted.
const RUN_TASK_STOP_GRACE: Duration = Duration::from_secs(5);

/// Wait for a run task that has already been told to stop gracefully; abort it after `grace`
/// and wait until it is gone. The task is never left running (orphaned) past this call, so
/// it cannot mutate the [`WorkerRuntimeState`] of a later session.
async fn join_run_task(mut handle: tokio::task::JoinHandle<()>, grace: Duration) {
    if tokio::time::timeout(grace, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Attach the pooled-worker session token (if any) to an outgoing request.
fn with_session_token<T>(mut req: Request<T>, token: Option<&str>) -> Request<T> {
    if let Some(t) = token
        && let Ok(v) = MetadataValue::try_from(t)
    {
        req.metadata_mut().insert(SESSION_TOKEN_METADATA, v);
    }
    req
}

fn trigger_active_runner_stop(runtime_state: &WorkerRuntimeState) {
    if let Ok(guard) = runtime_state.active_runner.lock()
        && let Some(runner) = guard.as_ref()
    {
        runner.shutdown_signal().trigger_graceful_stop();
    }
}

fn trigger_active_runner_hard_stop(runtime_state: &WorkerRuntimeState) {
    if let Ok(guard) = runtime_state.active_runner.lock()
        && let Some(runner) = guard.as_ref()
    {
        runner.shutdown_signal().trigger_hard_stop();
    }
}

fn scale_phase_value(orig: u64, peak: u64, slice: u64) -> u64 {
    if slice == 0 || orig == 0 {
        return 0;
    }
    if peak == 0 || orig == peak {
        return slice;
    }
    ((u128::from(orig) * u128::from(slice) + (u128::from(peak) / 2)) / u128::from(peak))
        .min(u128::from(slice)) as u64
}

fn start_run_max_in_flight(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_in_flight_limit
        .or_else(|| (cmd.max_in_flight > 0).then_some(cmd.max_in_flight))
}

fn start_run_max_rps(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_rps_limit
        .or_else(|| (cmd.max_rps > 0).then_some(cmd.max_rps))
}

fn clamp_optional_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

pub fn apply_slice_to_worker_spec(
    spec: &mut Spec,
    clamped_rate: u64,
    vus: u64,
    clamped_in_flight: Option<u64>,
    clamped_max_rps: Option<u64>,
) {
    use loadbench_core::config::ExecutorKind;

    let mut peak_vus = 0u64;
    let mut peak_rate = 0u64;
    for phase in &spec.phases {
        if let Some(v) = phase.vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(v) = phase.start_vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(v) = phase.end_vus {
            peak_vus = peak_vus.max(v);
        }
        if let Some(r) = phase.rate {
            peak_rate = peak_rate.max(r);
        }
        if let Some(r) = phase.start_rate {
            peak_rate = peak_rate.max(r);
        }
        if let Some(r) = phase.end_rate {
            peak_rate = peak_rate.max(r);
        }
    }

    for phase in &mut spec.phases {
        match phase.executor {
            ExecutorKind::ConstantVus => {
                let orig = phase.vus.unwrap_or(vus);
                phase.vus = Some(scale_phase_value(orig, peak_vus, vus));
            }
            ExecutorKind::RampingVus => {
                let orig_s = phase.start_vus.unwrap_or(0);
                let orig_e = phase.end_vus.unwrap_or(vus);
                phase.start_vus = Some(scale_phase_value(orig_s, peak_vus, vus));
                phase.end_vus = Some(scale_phase_value(orig_e, peak_vus, vus));
            }
            ExecutorKind::ConstantArrivalRate => {
                let orig = phase.rate.unwrap_or(clamped_rate);
                phase.rate = Some(scale_phase_value(orig, peak_rate, clamped_rate));
            }
            ExecutorKind::RampingArrivalRate => {
                let orig_s = phase.start_rate.unwrap_or(0);
                let orig_e = phase.end_rate.unwrap_or(clamped_rate);
                phase.start_rate = Some(scale_phase_value(orig_s, peak_rate, clamped_rate));
                phase.end_rate = Some(scale_phase_value(orig_e, peak_rate, clamped_rate));
            }
        }
        if let Some(in_flight) = clamped_in_flight {
            phase.max_in_flight = Some(phase.max_in_flight.map_or(in_flight, |v| v.min(in_flight)));
        }
    }

    if let Some(max_rps) = clamped_max_rps {
        spec.safety.max_rps = Some(spec.safety.max_rps.map_or(max_rps, |v| v.min(max_rps)));
    }
    if let Some(in_flight) = clamped_in_flight {
        spec.safety.max_in_flight = Some(
            spec.safety
                .max_in_flight
                .map_or(in_flight, |v| v.min(in_flight)),
        );
    }
}

/// Apply coordinator-computed per-phase allocations directly to `spec.phases` (preserving
/// exact aggregate phase targets across workers), while still clamping `max_in_flight` and
/// `safety.max_rps` against the worker's effective slice ceilings.
pub fn apply_phase_allocations_to_worker_spec(
    spec: &mut Spec,
    phase_allocations: &[crate::pb::PhaseAllocation],
    clamped_in_flight: Option<u64>,
    clamped_max_rps: Option<u64>,
) {
    use loadbench_core::config::ExecutorKind;

    for (phase, alloc) in spec.phases.iter_mut().zip(phase_allocations.iter()) {
        match phase.executor {
            ExecutorKind::ConstantVus => {
                if let Some(v) = alloc.vus {
                    phase.vus = Some(v);
                }
            }
            ExecutorKind::RampingVus => {
                if let Some(v) = alloc.start_vus {
                    phase.start_vus = Some(v);
                }
                if let Some(v) = alloc.end_vus {
                    phase.end_vus = Some(v);
                }
            }
            ExecutorKind::ConstantArrivalRate => {
                if let Some(r) = alloc.rate {
                    phase.rate = Some(r);
                }
            }
            ExecutorKind::RampingArrivalRate => {
                if let Some(r) = alloc.start_rate {
                    phase.start_rate = Some(r);
                }
                if let Some(r) = alloc.end_rate {
                    phase.end_rate = Some(r);
                }
            }
        }
        if let Some(mif) = alloc.max_in_flight {
            phase.max_in_flight = Some(mif);
        }
        if let Some(in_flight) = clamped_in_flight {
            phase.max_in_flight = Some(phase.max_in_flight.map_or(in_flight, |v| v.min(in_flight)));
        }
    }

    if let Some(max_rps) = clamped_max_rps {
        spec.safety.max_rps = Some(spec.safety.max_rps.map_or(max_rps, |v| v.min(max_rps)));
    }
    if let Some(in_flight) = clamped_in_flight {
        spec.safety.max_in_flight = Some(
            spec.safety
                .max_in_flight
                .map_or(in_flight, |v| v.min(in_flight)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_worker_spec_run(
    mut client: ClusterServiceClient<tonic::transport::Channel>,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    start: StartRunCommand,
    clamped_rate: u64,
    clamped_in_flight: Option<u64>,
    clamped_max_rps: Option<u64>,
    clamped_connections: Option<u64>,
    session_options: WorkerSessionOptions,
    mut abort_rx: watch::Receiver<bool>,
    run_generation: u64,
) -> Result<(), ClusterError> {
    #[cfg(not(feature = "llm"))]
    if start.max_estimated_cost_nano_usd.is_some()
        || start.llm_operator_managed
        || !start.llm_operator_pricing.is_empty()
    {
        let _ = (&mut client, &worker_id, &policy_ceiling, &runtime_state);
        let _ = (
            clamped_rate,
            clamped_in_flight,
            clamped_max_rps,
            clamped_connections,
        );
        let _ = (&session_options, &mut abort_rx);
        let (capability, path) = if start.max_estimated_cost_nano_usd.is_some() {
            ("llm_cost_cap", "/safety/max_estimated_cost_usd")
        } else if !start.llm_operator_pricing.is_empty() {
            ("llm_pricing", "/pricing")
        } else {
            ("llm", "/safety/max_estimated_cost_usd")
        };
        return Err(ClusterError::Config(
            loadbench_core::config::ConfigError::UnsupportedFeature {
                feature: "llm",
                capability,
                path: path.to_string(),
            },
        ));
    }

    let mut worker_spec: Spec = serde_json::from_str(&start.spec_yaml).map_err(|e| {
        ClusterError::DataSync(crate::data_sync::DataSyncError::InvalidConfig(format!(
            "invalid serialized worker spec: {e}"
        )))
    })?;
    policy_ceiling.check_target_url(&worker_spec.target)?;
    for (_, target) in scenario_targets(&worker_spec) {
        policy_ceiling.check_target_url(&target)?;
    }
    // Defense in depth: workers never run lifecycle steps, coordinator-only auth token
    // strategies, or export telemetry directly. Worker-side `aws_sigv4` /
    // `mtls_client_rotation` survive symmetrically with `prepare_worker_spec`.
    worker_spec.setup.clear();
    worker_spec.teardown.clear();
    worker_spec.auth = worker_spec
        .auth
        .as_ref()
        .and_then(loadbench_core::config::AuthConfig::worker_side);
    worker_spec.telemetry = None;

    // M9 #151: feeder object-store credentials arrive outside `spec_yaml`; taint + re-inject.
    let feeder_secret_files = crate::feeder_shard::inject_feeder_object_store_secrets(
        &mut worker_spec,
        &start.feeder_secrets,
        runtime_state.secret_store.redactor(),
    )
    .map_err(ClusterError::DataSync)?;
    let feeder_shards = crate::feeder_shard::shards_from_msgs(&start.feeder_shards)
        .map_err(ClusterError::DataSync)?;

    // H1 / H4 / M8: rehydrate worker-side `aws_sigv4` static credentials, preloaded
    // `web_identity_token_file` bytes, and `mtls_client_rotation` PEMs from `SecretSet`.
    let worker_secrets = runtime_state.secret_store.current_secret_set();
    let find_worker_secret = |name: &str| -> Option<String> {
        worker_secrets
            .entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.value.clone())
    };
    let mut preloaded_secret_files = feeder_secret_files.clone();
    let mut deny_aws_env = false;
    if let Some(aws) = worker_spec.auth.as_mut().and_then(|a| a.aws_sigv4.as_mut()) {
        let redactor = runtime_state.secret_store.redactor();
        if let Some(k) = find_worker_secret(SECRET_KEY_AWS_ACCESS_KEY_ID) {
            redactor.add_global_secret(&k);
            aws.access_key_id = Some(k);
        }
        if let Some(s) = find_worker_secret(SECRET_KEY_AWS_SECRET_ACCESS_KEY) {
            redactor.add_global_secret(&s);
            aws.secret_access_key = Some(s);
        }
        if let Some(t) = find_worker_secret(SECRET_KEY_AWS_SESSION_TOKEN) {
            redactor.add_global_secret(&t);
            aws.session_token = Some(t);
        }
        if let Some(tok) = find_worker_secret(SECRET_KEY_AWS_WEB_IDENTITY_TOKEN) {
            redactor.add_global_secret(&tok);
            preloaded_secret_files.insert(
                loadbench_core::config::WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH.to_string(),
                tok.into_bytes(),
            );
        }
        deny_aws_env = matches!(
            aws.credential_source(),
            loadbench_core::config::AwsCredentialSource::Static
                | loadbench_core::config::AwsCredentialSource::WebIdentity
        );
    }
    let initial_mtls_version = worker_secrets.version;
    let initial_mtls_pem = if worker_spec
        .auth
        .as_ref()
        .is_some_and(|a| a.mtls_client_rotation.is_some())
    {
        let cert_pem = find_worker_secret(SECRET_KEY_MTLS_CLIENT_CERT_PEM).ok_or_else(|| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(
                "worker missing mTLS client certificate PEM in SecretSet".to_string(),
            ))
        })?;
        let key_pem = find_worker_secret(SECRET_KEY_MTLS_CLIENT_KEY_PEM).ok_or_else(|| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(
                "worker missing mTLS client private key PEM in SecretSet".to_string(),
            ))
        })?;
        runtime_state
            .secret_store
            .redactor()
            .add_global_secret(&key_pem);
        Some((
            cert_pem.into_bytes(),
            zeroize::Zeroizing::new(key_pem.into_bytes()),
        ))
    } else {
        None
    };

    if !start.phase_allocations.is_empty()
        && start.phase_allocations.len() == worker_spec.phases.len()
    {
        apply_phase_allocations_to_worker_spec(
            &mut worker_spec,
            &start.phase_allocations,
            clamped_in_flight,
            clamped_max_rps,
        );
    } else {
        apply_slice_to_worker_spec(
            &mut worker_spec,
            clamped_rate,
            start.vus,
            clamped_in_flight,
            clamped_max_rps,
        );
    }

    #[cfg(feature = "protocols")]
    let preloaded_descriptor_pool = if let Some(bundle) = &start.proto_bundle {
        let bytes = if bundle.streamed {
            fetch_verified_proto_bundle_with_session(
                &mut client,
                &worker_id,
                &start.run_id,
                bundle,
                runtime_state.session_token().as_deref(),
            )
            .await?
        } else {
            verify_inline_proto_bundle(bundle)?
        };
        Some(
            loadbench_core::protocols::load_descriptor_pool_from_bytes(&bytes).map_err(|e| {
                ClusterError::DataSync(crate::data_sync::DataSyncError::InvalidConfig(format!(
                    "failed to decode ProtoBundle descriptor set: {e}"
                )))
            })?,
        )
    } else {
        None
    };

    #[cfg(not(feature = "protocols"))]
    if start.proto_bundle.is_some() {
        return Err(ClusterError::Config(
            loadbench_core::config::ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability: "grpc",
                path: "/grpc".to_string(),
            },
        ));
    }
    #[cfg(not(feature = "protocols"))]
    let _ = &mut client;

    // M9 #155: WASM hook modules arrive by content hash only; workers never open module paths.
    let mut wasm_bundle = WasmBundle::default();
    for hash in worker_spec_wasm_hashes(&worker_spec).map_err(ClusterError::DataSync)? {
        let bytes = fetch_wasm_module_with_session(
            &mut client,
            &worker_id,
            &start.run_id,
            &hash,
            runtime_state.session_token().as_deref(),
        )
        .await?;
        wasm_bundle
            .insert_verified(&hash, &bytes)
            .map_err(ClusterError::DataSync)?;
    }
    let preloaded_wasm = wasm_bundle.to_preloaded_modules();
    *runtime_state
        .wasm_bundle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = wasm_bundle;

    let mut effective = policy_ceiling.policy.intersect(&worker_spec.safety);
    // Coordinator `--policy` (review round 1): D5 strict rules + operator price floors, and
    // #181: this worker's `floor(cap / W)` nano-USD shard of the global LLM budget.
    crate::data_sync::apply_worker_llm_policy(&mut effective, &start);
    let ssrf_policy = ssrf_policy_from_effective(&effective);
    let timeouts = TransportTimeouts::try_from(&worker_spec.timeouts)?;
    let mut transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };
    transport_config.tls.custom_ca_pem = session_options.tls_ca_pem;

    let dns = Arc::new(
        DnsResolver::new(DnsMode::Cache)
            .map_err(|e| ClusterError::Io(std::io::Error::other(e.to_string())))?,
    );

    let mut runner_options = RunnerOptions::default()
        .with_allow_telemetry_export(false)
        .with_allow_metrics_server(false)
        .with_allow_scripting(true)
        .with_preloaded_wasm_modules(preloaded_wasm)
        .with_feeder_shards(feeder_shards)
        .with_preloaded_secret_files(preloaded_secret_files)
        .with_disable_cert_watcher(true)
        // S3-6: feeder credential files come only from the coordinator, never this host's fs.
        .with_feeder_secret_files(
            loadbench_core::engine::secret_files::SecretFileSource::preloaded(feeder_secret_files),
        )
        .with_shared_vars(runtime_state.secret_store.shared_vars().clone())
        .with_sleep_zero_work_phases(true);
    if deny_aws_env {
        runner_options = runner_options.with_aws_env(Arc::new(|_| None));
    }
    if let Some((cert_pem, key_pem)) = initial_mtls_pem {
        runner_options = runner_options.with_preloaded_client_cert_pem(cert_pem, key_pem);
    }
    if let Some(max_ops) = policy_ceiling.policy.max_hook_operations {
        runner_options = runner_options.with_max_hook_operations(max_ops);
    }
    if let Some(conn_cap) = clamped_connections {
        let cap = usize::try_from(conn_cap).unwrap_or(usize::MAX);
        if spec_requires_grpc(&worker_spec) {
            runner_options = runner_options.with_max_grpc_connections(cap);
        }
        if spec_requires_ws(&worker_spec) {
            runner_options = runner_options.with_max_ws_connections(cap);
        }
    }
    #[cfg(feature = "protocols")]
    {
        runner_options.grpc_descriptor_pool = preloaded_descriptor_pool;
    }

    let runner = Arc::new(
        ScenarioRunner::new_with_options(
            worker_spec,
            effective,
            Some(ssrf_policy),
            runtime_state.secret_store.redactor().clone(),
            transport_config,
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
            runner_options,
        )
        .await?,
    );

    if !runtime_state.install_runner(run_generation, Some(Arc::clone(&runner))) {
        // Superseded (session reset) before the runner was installed.
        return Ok(());
    }

    if let Some(reloader) = runner.client_cert_reloader() {
        runtime_state.install_client_cert_reloader(run_generation, reloader, initial_mtls_version);
    }

    if *abort_rx.borrow() {
        runner.shutdown_signal().trigger_graceful_stop();
        runtime_state.install_runner(run_generation, None);
        return Ok(());
    }

    // Wait until coordinated RTT-compensated start timestamp if scheduled in the future.
    let now_ms = unix_ms_now();
    if start.start_at_unix_ms > now_ms {
        let wait_dur = Duration::from_millis(start.start_at_unix_ms - now_ms);
        tokio::select! {
            _ = tokio::time::sleep(wait_dur) => {}
            _ = abort_rx.changed() => {
                if *abort_rx.borrow() {
                    runtime_state.install_runner(run_generation, None);
                    return Ok(());
                }
            }
        }
    }

    let run_started = Instant::now();
    let (metrics_tx, metrics_rx) = mpsc::channel::<MetricsDeltaMsg>(64);
    let mut stream_client = client.clone();
    let stream_token = runtime_state.session_token();
    let mut stream_handle = tokio::spawn(async move {
        stream_client
            .stream_metrics(with_session_token(
                Request::new(ReceiverStream::new(metrics_rx)),
                stream_token.as_deref(),
            ))
            .await
    });

    let extractor = Arc::new(Mutex::new(WorkerMetricsDeltaExtractor::new()));
    let flush_interval = session_options
        .metrics_flush_interval
        .unwrap_or(Duration::from_millis(200))
        .max(Duration::from_millis(20));
    let ack_timeout = session_options
        .metrics_ack_timeout
        .unwrap_or(Duration::from_secs(10));

    let (stop_metrics_tx, mut stop_metrics_rx) = watch::channel(false);
    let periodic_runner = Arc::clone(&runner);
    let periodic_extractor = Arc::clone(&extractor);
    let periodic_tx = metrics_tx.clone();
    let periodic_worker_id = worker_id.clone();
    let periodic_run_id = start.run_id.clone();
    let periodic_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                changed = stop_metrics_rx.changed() => {
                    if changed.is_err() || *stop_metrics_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let elapsed_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let maybe_msg = {
                        let mut ext = periodic_extractor.lock().await;
                        ext.extract_from_runner(
                            &periodic_runner,
                            &periodic_worker_id,
                            &periodic_run_id,
                            elapsed_ms,
                            false,
                        )
                    };
                    if let Ok(Some(msg)) = maybe_msg
                        && periodic_tx.send(msg).await.is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let run_res = runner.run(false).await;

    let _ = stop_metrics_tx.send(true);
    let _ = periodic_handle.await;

    let metrics_upload_res: Result<(), ClusterError> = async {
        let final_elapsed_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let final_msg = {
            let mut ext = extractor.lock().await;
            ext.extract_from_runner(&runner, &worker_id, &start.run_id, final_elapsed_ms, true)
        }
        .map_err(|e| ClusterError::MetricsAck(format!("final delta extraction failed: {e}")))?
        .ok_or_else(|| {
            ClusterError::MetricsAck("final delta extraction returned no frame".to_string())
        })?;

        let final_seq = final_msg.bucket_seq;
        let send_failed = metrics_tx.send(final_msg).await.is_err();
        drop(metrics_tx);

        let stream_resp = match tokio::time::timeout(ack_timeout, &mut stream_handle).await {
            Ok(Ok(Ok(resp))) => {
                if send_failed {
                    return Err(ClusterError::MetricsAck(
                        "metrics stream closed before accepting final delta".to_string(),
                    ));
                }
                resp
            }
            Ok(Ok(Err(status))) => return Err(ClusterError::RpcStatus(Box::new(status))),
            Ok(Err(join_err)) => {
                return Err(ClusterError::MetricsAck(format!(
                    "metrics stream task failed: {join_err}"
                )));
            }
            Err(_) => {
                stream_handle.abort();
                let _ = stream_handle.await;
                return Err(ClusterError::MetricsAck(format!(
                    "timed out after {ack_timeout:?} waiting for final MetricsAck"
                )));
            }
        };

        let ack = stream_resp.into_inner();
        if !ack.accepted {
            return Err(ClusterError::MetricsAck(format!(
                "coordinator rejected final metrics (last_bucket_seq={}, expected>={final_seq})",
                ack.last_bucket_seq
            )));
        }
        if ack.last_bucket_seq < final_seq {
            return Err(ClusterError::MetricsAck(format!(
                "stale final MetricsAck: last_bucket_seq={} < final_seq={final_seq}",
                ack.last_bucket_seq
            )));
        }
        Ok(())
    }
    .await;

    if runtime_state.is_current_run(run_generation) {
        *runtime_state
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ClientCertReloadState::default();
    }

    match (run_res, metrics_upload_res) {
        (Err(runner_err), _) => Err(ClusterError::Runner(runner_err)),
        (Ok(_), Err(upload_err)) => Err(upload_err),
        (Ok(_), Ok(())) => {
            runtime_state.complete_run(run_generation);
            Ok(())
        }
    }
}

/// Resolve `spec.grpc` once on the coordinator into a bounded [`ProtoBundleData`]
/// (supporting `descriptor_set`, `proto_files`+`include_paths`, and `reflection: true`).
#[cfg(feature = "protocols")]
pub async fn resolve_spec_proto_bundle(
    spec: &Spec,
    ssrf_policy: SsrfPolicy,
    timeouts: TransportTimeouts,
    dns: loadbench_core::transport::SharedDnsResolver,
    tls: &loadbench_core::transport::TlsOptions,
    max_bundle_bytes: u64,
) -> Result<Option<ProtoBundleData>, ClusterError> {
    if !spec_requires_grpc(spec) {
        return Ok(None);
    }
    let Some(grpc_cfg) = &spec.grpc else {
        return Err(ClusterError::Config(
            loadbench_core::config::ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "gRPC steps require top-level 'grpc' configuration".to_string(),
            },
        ));
    };
    let connector = Arc::new(
        loadbench_core::protocols::ProtocolConnector::with_ssrf_policy(
            dns,
            ssrf_policy,
            timeouts,
            tls,
        )
        .map_err(|e| ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(e)))?,
    );
    let protocol_err = |e| ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(e));
    // Local descriptors cover every target; only reflection has to ask each one.
    let uses_reflection = grpc_cfg.descriptor_set.is_none() && grpc_cfg.proto_files.is_empty();
    let mut targets = loadbench_core::config::grpc_step_targets(spec);
    if targets.is_empty() {
        targets.push(spec.target.clone());
    }
    if !uses_reflection {
        targets.truncate(1);
    }
    let mut sets = Vec::with_capacity(targets.len());
    for target in &targets {
        let target_uri: tonic::transport::Uri = target.parse().map_err(|e| {
            ClusterError::Config(loadbench_core::config::ConfigError::SemanticValidation {
                instance_path: "/target".to_string(),
                message: format!("invalid gRPC target URI '{target}': {e}"),
            })
        })?;
        sets.push(
            loadbench_core::protocols::resolve_grpc_descriptor_bytes(
                grpc_cfg,
                Arc::clone(&connector),
                &target_uri,
            )
            .await
            .map_err(protocol_err)?,
        );
    }
    let bytes = match sets.as_slice() {
        [single] => single.clone(),
        many => loadbench_core::protocols::merge_descriptor_sets(many).map_err(protocol_err)?,
    };
    let bundle = ProtoBundleData::from_bytes("grpc-descriptors", &bytes, max_bundle_bytes)?;
    Ok(Some(bundle))
}

/// Download and reassemble a `<= 1 MB`-chunked gRPC `ProtoBundle` from the coordinator.
pub async fn fetch_proto_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    bundle_id: &str,
) -> Result<Vec<u8>, ClusterError> {
    fetch_proto_bundle_with_session(client, worker_id, run_id, bundle_id, None).await
}

/// Like [`fetch_proto_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_proto_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    bundle_id: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let mut stream = client
        .stream_proto_bundle(with_session_token(
            Request::new(ProtoBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                bundle_id: bundle_id.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    let mut assembler = ProtoBundleAssembler::new();
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(
        crate::data_sync::DataSyncError::InvalidConfig(format!(
            "proto bundle stream '{bundle_id}' ended before final chunk"
        )),
    ))
}

/// Download and reassemble a `<= 1 MB`-chunked gRPC `ProtoBundle` from the coordinator,
/// cross-checking expected `total_bytes`, non-empty `bundle_sha256`, and bounded size
/// against `StartRunCommand.proto_bundle`.
pub async fn fetch_verified_proto_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    expected: &crate::pb::ProtoBundle,
) -> Result<Vec<u8>, ClusterError> {
    fetch_verified_proto_bundle_with_session(client, worker_id, run_id, expected, None).await
}

/// Like [`fetch_verified_proto_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_verified_proto_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    expected: &crate::pb::ProtoBundle,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    if expected.bundle_sha256.trim().is_empty() {
        return Err(ClusterError::DataSync(DataSyncError::InvalidConfig(
            "ProtoBundle must include a non-empty bundle_sha256".to_string(),
        )));
    }
    let mut assembler = ProtoBundleAssembler::with_expected(
        DEFAULT_MAX_BUNDLE_BYTES,
        expected.total_bytes,
        &expected.bundle_sha256,
    )?;

    let mut stream = client
        .stream_proto_bundle(with_session_token(
            Request::new(ProtoBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                bundle_id: expected.bundle_id.clone(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(DataSyncError::IncompleteBundle {
        received: assembler.received_bytes(),
        expected: expected.total_bytes,
    }))
}

/// Download one `StreamWasmBundle` module by sha256 and verify its size (<= 4 MiB), chunk
/// sequence, and content hash. Mismatched hashes are refused.
///
/// # Errors
/// [`ClusterError`] on transport failure, oversize, malformed chunking, or hash mismatch.
pub async fn fetch_wasm_module_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    sha256: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let invalid = |msg: String| ClusterError::DataSync(DataSyncError::InvalidConfig(msg));
    let mut stream = client
        .stream_wasm_bundle(with_session_token(
            Request::new(WasmBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                sha256: sha256.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();
    let mut buf: Vec<u8> = Vec::new();
    let mut next_index = 0u64;
    while let Some(chunk) = stream.message().await? {
        if chunk.sha256 != sha256 || chunk.chunk_index != next_index {
            return Err(invalid(
                "wasm bundle chunk out of sequence or for another module".to_string(),
            ));
        }
        let total = usize::try_from(chunk.total_bytes).unwrap_or(usize::MAX);
        if total > MAX_WASM_BUNDLE_MODULE_BYTES
            || buf.len().saturating_add(chunk.data.len()) > MAX_WASM_BUNDLE_MODULE_BYTES
        {
            return Err(invalid(format!(
                "wasm bundle module exceeds the {MAX_WASM_BUNDLE_MODULE_BYTES} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk.data);
        next_index += 1;
        if chunk.is_last {
            if buf.len() != total || next_index != chunk.total_chunks {
                return Err(invalid("incomplete wasm bundle module".to_string()));
            }
            WasmBundle::default()
                .insert_verified(sha256, &buf)
                .map_err(ClusterError::DataSync)?;
            return Ok(buf);
        }
    }
    Err(invalid("wasm bundle stream ended early".to_string()))
}

/// Coordinator-side telemetry exporter configuration (`#[cfg(feature = "telemetry")]`).
#[cfg(feature = "telemetry")]
#[derive(Clone)]
pub struct CoordinatorTelemetryConfig {
    pub telemetry: loadbench_core::config::TelemetryConfig,
    pub operator_policy: OperatorPolicy,
    pub allow_non_loopback_metrics: bool,
    pub redactor: Redactor,
    pub dns: loadbench_core::transport::SharedDnsResolver,
    pub tls: loadbench_core::transport::TlsOptions,
}

#[cfg(feature = "telemetry")]
struct CompiledCoordRemoteWrite {
    interval: Duration,
    exporter: Arc<RemoteWriteExporter>,
}

#[cfg(feature = "telemetry")]
struct CompiledCoordOtlp {
    interval: Duration,
    exporter: Arc<OtlpExporter>,
}

#[cfg(feature = "telemetry")]
struct CompiledCoordMetricsServer {
    bind: SocketAddr,
    auth_token: Option<String>,
}

/// Validated, pre-compiled coordinator telemetry sinks ready to start exporting.
#[cfg(feature = "telemetry")]
pub struct CompiledCoordinatorTelemetry {
    region: String,
    redactor: Redactor,
    remote_write: Option<CompiledCoordRemoteWrite>,
    otlp: Option<CompiledCoordOtlp>,
    metrics_server: Option<CompiledCoordMetricsServer>,
}

#[cfg(feature = "telemetry")]
impl CompiledCoordinatorTelemetry {
    /// Validate and construct telemetry exporters against `ssrf_policy_for_telemetry(&operator_policy)`.
    pub fn compile(cfg: CoordinatorTelemetryConfig) -> Result<Self, ClusterError> {
        let tel_cfg = &cfg.telemetry;
        if let Some(ms) = &tel_cfg.metrics_server
            && let Some(tok) = &ms.auth_token
        {
            cfg.redactor.add_global_secret(tok);
        }
        if let Some(rw) = &tel_cfg.prometheus_remote_write {
            for val in rw.headers.values() {
                cfg.redactor.add_header_secret(val);
            }
        }
        if let Some(otlp) = &tel_cfg.otlp {
            for val in otlp.headers.values() {
                cfg.redactor.add_header_secret(val);
            }
        }

        let telemetry_ssrf = ssrf_policy_for_telemetry(&cfg.operator_policy);

        let remote_write = if let Some(rw) = &tel_cfg.prometheus_remote_write {
            let timeout = loadbench_core::config::parse_duration(
                &rw.timeout,
                "/telemetry/prometheus_remote_write/timeout",
            )?;
            let interval = loadbench_core::config::parse_duration(
                &rw.interval,
                "/telemetry/prometheus_remote_write/interval",
            )?;
            if timeout.is_zero() || interval.is_zero() {
                return Err(ClusterError::TelemetryConfig(
                    "telemetry.prometheus_remote_write timeout and interval must be > 0"
                        .to_string(),
                ));
            }
            let headers: Vec<(String, String)> = rw
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let exporter = RemoteWriteExporter::new_with_transport(
                RemoteWriteConfig {
                    endpoint: rw.endpoint.clone(),
                    headers,
                    timeout,
                },
                telemetry_ssrf.clone(),
                Arc::clone(&cfg.dns),
                cfg.tls.clone(),
                cfg.redactor.clone(),
            )?;
            Some(CompiledCoordRemoteWrite {
                interval,
                exporter: Arc::new(exporter),
            })
        } else {
            None
        };

        let otlp = if let Some(otlp_cfg) = &tel_cfg.otlp {
            let timeout = loadbench_core::config::parse_duration(
                &otlp_cfg.timeout,
                "/telemetry/otlp/timeout",
            )?;
            let interval = loadbench_core::config::parse_duration(
                &otlp_cfg.interval,
                "/telemetry/otlp/interval",
            )?;
            if timeout.is_zero() || interval.is_zero() {
                return Err(ClusterError::TelemetryConfig(
                    "telemetry.otlp timeout and interval must be > 0".to_string(),
                ));
            }
            let headers: Vec<(String, String)> = otlp_cfg
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let exporter = OtlpExporter::new_with_transport(
                OtlpConfig {
                    endpoint: otlp_cfg.endpoint.clone(),
                    headers,
                    timeout,
                },
                telemetry_ssrf,
                Arc::clone(&cfg.dns),
                cfg.tls.clone(),
                cfg.redactor.clone(),
            )?;
            Some(CompiledCoordOtlp {
                interval,
                exporter: Arc::new(exporter),
            })
        } else {
            None
        };

        let metrics_server = if let Some(ms) = &tel_cfg.metrics_server {
            let bind: SocketAddr = ms.bind.parse().map_err(|err| {
                ClusterError::TelemetryConfig(format!(
                    "invalid SocketAddr '{}' for telemetry.metrics_server.bind: {err}",
                    ms.bind
                ))
            })?;
            if !cfg.allow_non_loopback_metrics && !canonicalize_ip(bind.ip()).is_loopback() {
                return Err(ClusterError::TelemetryConfig(format!(
                    "telemetry.metrics_server.bind '{}' is non-loopback; pass --allow-non-loopback-metrics to permit non-loopback binding",
                    ms.bind
                )));
            }
            Some(CompiledCoordMetricsServer {
                bind,
                auth_token: ms.auth_token.clone(),
            })
        } else {
            None
        };

        Ok(Self {
            region: tel_cfg.region.clone(),
            redactor: cfg.redactor,
            remote_write,
            otlp,
            metrics_server,
        })
    }

    /// Bind optional `/metrics` server and spawn periodic Remote Write / OTLP export tasks
    /// using `MissedTickBehavior::Skip`.
    pub async fn start(
        self,
        state: Arc<CoordinatorState>,
    ) -> Result<CoordinatorTelemetryHandle, ClusterError> {
        let initial_snapshot = state.build_telemetry_snapshot(&self.region).await;
        let snapshot_lock = Arc::new(RwLock::new(initial_snapshot));

        let metrics_server = if let Some(ms_cfg) = &self.metrics_server {
            let server = MetricsServer::bind_with_auth(
                ms_cfg.bind,
                Arc::clone(&snapshot_lock),
                ms_cfg.auth_token.clone(),
            )
            .await?;
            let local_addr = server.local_addr();
            *state
                .active_metrics_server_addr
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(local_addr);
            Some(server)
        } else {
            None
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        if let Some(rw) = &self.remote_write {
            let st_c = Arc::clone(&state);
            let snap_c = Arc::clone(&snapshot_lock);
            let exporter = Arc::clone(&rw.exporter);
            let redactor = self.redactor.clone();
            let region = self.region.clone();
            let interval = rw.interval;
            let mut rx = stop_rx.clone();
            tasks.push(tokio::spawn(async move {
                let start = tokio::time::Instant::now() + interval;
                let mut ticker = tokio::time::interval_at(start, interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let snapshot = st_c.build_telemetry_snapshot(&region).await;
                            {
                                let mut guard = snap_c.write().await;
                                *guard = snapshot.clone();
                            }
                            let export_res = tokio::select! {
                                biased;
                                changed = rx.changed() => {
                                    if changed.is_err() || *rx.borrow() {
                                        break;
                                    }
                                    continue;
                                }
                                res = exporter.export(&snapshot) => res,
                            };
                            if let Err(err) = export_res {
                                st_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                                let scrubbed = redactor.scrub_str(&err.to_string());
                                eprintln!("warning: coordinator prometheus_remote_write export failed: {scrubbed}");
                            }
                        }
                    }
                }
            }));
        }

        if let Some(otlp) = &self.otlp {
            let st_c = Arc::clone(&state);
            let snap_c = Arc::clone(&snapshot_lock);
            let exporter = Arc::clone(&otlp.exporter);
            let redactor = self.redactor.clone();
            let region = self.region.clone();
            let interval = otlp.interval;
            let mut rx = stop_rx.clone();
            tasks.push(tokio::spawn(async move {
                let start = tokio::time::Instant::now() + interval;
                let mut ticker = tokio::time::interval_at(start, interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let snapshot = st_c.build_telemetry_snapshot(&region).await;
                            {
                                let mut guard = snap_c.write().await;
                                *guard = snapshot.clone();
                            }
                            let export_res = tokio::select! {
                                biased;
                                changed = rx.changed() => {
                                    if changed.is_err() || *rx.borrow() {
                                        break;
                                    }
                                    continue;
                                }
                                res = exporter.export(&snapshot) => res,
                            };
                            if let Err(err) = export_res {
                                st_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                                let scrubbed = redactor.scrub_str(&err.to_string());
                                eprintln!("warning: coordinator otlp export failed: {scrubbed}");
                            }
                        }
                    }
                }
            }));
        }

        if metrics_server.is_some() {
            let st_c = Arc::clone(&state);
            let snap_c = Arc::clone(&snapshot_lock);
            let region = self.region.clone();
            let mut rx = stop_rx;
            tasks.push(tokio::spawn(async move {
                let refresh = Duration::from_millis(100);
                let start = tokio::time::Instant::now() + refresh;
                let mut ticker = tokio::time::interval_at(start, refresh);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let snapshot = st_c.build_telemetry_snapshot(&region).await;
                            let mut guard = snap_c.write().await;
                            *guard = snapshot;
                        }
                    }
                }
            }));
        }

        Ok(CoordinatorTelemetryHandle {
            region: self.region,
            redactor: self.redactor,
            remote_write: self.remote_write.map(|r| r.exporter),
            otlp: self.otlp.map(|o| o.exporter),
            snapshot_lock,
            metrics_server,
            stop_tx,
            tasks,
        })
    }
}

/// Active coordinator-side telemetry export handle.
#[cfg(feature = "telemetry")]
pub struct CoordinatorTelemetryHandle {
    region: String,
    redactor: Redactor,
    remote_write: Option<Arc<RemoteWriteExporter>>,
    otlp: Option<Arc<OtlpExporter>>,
    snapshot_lock: Arc<RwLock<TelemetrySnapshot>>,
    metrics_server: Option<MetricsServer>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

#[cfg(feature = "telemetry")]
impl CoordinatorTelemetryHandle {
    /// Stop periodic exporters, perform a `graceful_stop`-bounded final `TelemetrySnapshot`
    /// export flush across configured sinks, and shut down `/metrics`.
    pub async fn finish(self, state: &Arc<CoordinatorState>, graceful_stop: Duration) {
        let _ = self.stop_tx.send(true);
        for handle in self.tasks {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(250), handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }

        let final_snapshot = state.build_telemetry_snapshot(&self.region).await;
        {
            let mut guard = self.snapshot_lock.write().await;
            *guard = final_snapshot.clone();
        }

        if self.remote_write.is_some() || self.otlp.is_some() {
            let flush_fut = async {
                let rw_fut = async {
                    if let Some(rw) = &self.remote_write
                        && let Err(err) = rw.export(&final_snapshot).await
                    {
                        state
                            .telemetry_export_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        let scrubbed = self.redactor.scrub_str(&err.to_string());
                        eprintln!(
                            "warning: final coordinator prometheus_remote_write export failed: {scrubbed}"
                        );
                    }
                };
                let otlp_fut = async {
                    if let Some(otlp) = &self.otlp
                        && let Err(err) = otlp.export(&final_snapshot).await
                    {
                        state
                            .telemetry_export_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        let scrubbed = self.redactor.scrub_str(&err.to_string());
                        eprintln!("warning: final coordinator otlp export failed: {scrubbed}");
                    }
                };
                tokio::join!(rw_fut, otlp_fut);
            };
            if tokio::time::timeout(graceful_stop, flush_fut)
                .await
                .is_err()
            {
                state
                    .telemetry_export_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "warning: final coordinator telemetry flush timed out after {:?}",
                    graceful_stop
                );
            }
        }

        if let Some(server) = self.metrics_server {
            server.shutdown().await;
            *state
                .active_metrics_server_addr
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
    }
}

/// Download and reassemble a `<= 1 MB`-chunked feeder bundle from the coordinator.
pub async fn fetch_feeder_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    feeder_name: &str,
) -> Result<Vec<u8>, ClusterError> {
    fetch_feeder_bundle_with_session(client, worker_id, run_id, feeder_name, None).await
}

/// Like [`fetch_feeder_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_feeder_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    feeder_name: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let mut stream = client
        .stream_feeder_bundle(with_session_token(
            Request::new(FeederBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                feeder_name: feeder_name.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    let mut assembler = FeederBundleAssembler::new();
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(
        crate::data_sync::DataSyncError::InvalidConfig(format!(
            "feeder bundle stream '{feeder_name}' ended before final chunk"
        )),
    ))
}

#[cfg(all(test, not(feature = "llm")))]
mod tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    #[tokio::test]
    async fn slim_worker_execute_worker_spec_run_rejects_cost_cap_and_operator_llm_flags() {
        let plain_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
        let spec = validate_str_with_env(plain_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let spec_json = serde_json::to_string(&spec).unwrap();
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy();

        for (label, cap, managed, pricing) in [
            ("cost_cap", Some(1_000), false, Vec::new()),
            ("operator_managed", None, true, Vec::new()),
            (
                "operator_pricing",
                None,
                false,
                vec![crate::pb::LlmModelPricing {
                    model: "test-model".to_string(),
                    input_per_1m: 1_000,
                    output_per_1m: 2_000,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                }],
            ),
        ] {
            let (_tx, rx) = watch::channel(false);
            let err = execute_worker_spec_run(
                ClusterServiceClient::new(channel.clone()),
                "w-slim".to_string(),
                WorkerPolicyCeiling::default(),
                Arc::new(WorkerRuntimeState::new("w-slim")),
                StartRunCommand {
                    run_id: "r1".to_string(),
                    target_url: spec.target.clone(),
                    rate_per_sec: 1,
                    vus: 1,
                    max_in_flight: 1,
                    max_rps: 1,
                    max_in_flight_limit: Some(1),
                    max_rps_limit: Some(1),
                    duration_ms: 1_000,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: spec_json.clone(),
                    proto_bundle: None,
                    connections: None,
                    max_estimated_cost_nano_usd: cap,
                    llm_operator_managed: managed,
                    llm_operator_pricing: pricing,
                    feeder_shards: Vec::new(),
                    feeder_secrets: Vec::new(),
                    phase_allocations: Vec::new(),
                },
                1,
                Some(1),
                Some(1),
                None,
                WorkerSessionOptions::default(),
                rx,
                0,
            )
            .await
            .expect_err("slim worker must reject LLM cost/policy StartRunCommand");
            assert!(
                matches!(
                    err,
                    ClusterError::Config(loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature: "llm",
                        ..
                    })
                ),
                "{label}: expected UnsupportedFeature(llm), got {err:?}"
            );
        }
    }
}

#[cfg(test)]
mod run_task_tests {
    use super::*;

    #[tokio::test]
    async fn join_run_task_aborts_a_slow_stopping_run_so_it_cannot_outlive_the_session() {
        let state = Arc::new(WorkerRuntimeState::new("w-slow"));
        let generation = state.begin_run_generation();
        let task_state = Arc::clone(&state);
        // A run that ignores its graceful stop for far longer than the grace period and
        // would then mark itself complete.
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            task_state.run_completed.store(true, Ordering::SeqCst);
            task_state.complete_run(generation);
        });
        let started = Instant::now();
        join_run_task(handle, Duration::from_millis(50)).await;
        assert!(started.elapsed() < Duration::from_millis(250));
        // The next session starts; the old task is gone and never touches its state.
        state.reset().await;
        let _next = state.begin_run_generation();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!state.run_completed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn join_run_task_waits_for_a_prompt_run() {
        let done = Arc::new(AtomicBool::new(false));
        let d = Arc::clone(&done);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            d.store(true, Ordering::SeqCst);
        });
        join_run_task(handle, Duration::from_secs(5)).await;
        assert!(done.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod safety_abort_tests {
    use super::*;
    use loadbench_core::config::AbortOnConfig;

    fn state(on_worker_drop: OnWorkerDrop, abort_on: Option<AbortOnEvaluator>) -> CoordinatorState {
        CoordinatorState::with_options(
            "run-safety",
            Duration::from_millis(100),
            None,
            on_worker_drop,
            abort_on,
        )
    }

    #[tokio::test]
    async fn operator_stop_is_not_a_safety_abort() {
        let s = state(OnWorkerDrop::Abort, None);
        assert!(!s.safety_aborted().await);
        let _ = s.broadcast_stop("run-safety", "operator stop").await;
        assert!(s.is_stopped());
        assert!(!s.safety_aborted().await);
    }

    #[tokio::test]
    async fn worker_drop_abort_is_a_safety_abort_but_continue_is_not() {
        let s = state(OnWorkerDrop::Continue, None);
        let _ = s.handle_worker_drop("w-1").await;
        assert!(!s.safety_aborted().await);

        let s = state(OnWorkerDrop::Abort, None);
        let action = s.handle_worker_drop("w-1").await;
        assert!(matches!(action, WorkerDropAction::Abort { .. }));
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn llm_cost_cap_is_a_safety_abort() {
        let s = state(OnWorkerDrop::Continue, None);
        assert!(s.record_worker_llm_cost("w-1", 0, true).is_some());
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn global_abort_on_trip_is_a_safety_abort() {
        let eval = AbortOnEvaluator::from_config(&AbortOnConfig {
            error_rate: 0.2,
            window: "10s".to_string(),
            min_samples: Some(3),
        })
        .expect("valid abort_on");
        let s = state(OnWorkerDrop::Continue, Some(eval));
        let decision = s
            .planner
            .lock()
            .await
            .evaluate_global_abort_on(Instant::now(), 10, 10)
            .expect("abort_on configured");
        assert!(decision.tripped);
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn terminal_abort_emits_aborted_live_event_without_safety_abort() {
        let s = state(OnWorkerDrop::Continue, None);
        {
            let mut dispatched = s.dispatched_workers.write().await;
            dispatched.insert("w-1".to_string());
            dispatched.insert("w-2".to_string());
            s.run_dispatched.store(true, Ordering::SeqCst);
        }
        {
            let mut merger = s.merger.lock().await;
            merger
                .merge_delta(&MetricsDeltaMsg {
                    worker_id: "w-1".to_string(),
                    run_id: "run-safety".to_string(),
                    bucket_seq: 1,
                    is_final: true,
                    ..MetricsDeltaMsg::default()
                })
                .expect("merge final delta for w-1");
        }

        assert!(!s.all_workers_finished().await);
        let missing = s.missing_final_frame_count().await;
        assert_eq!(missing, 1);

        let reason =
            format!("completion deadline exceeded: {missing} worker(s) missing final metrics");
        s.mark_terminal_aborted(reason.clone());

        assert!(s.is_stopped());
        assert!(!s.safety_aborted().await);
        assert!(!s.all_workers_finished().await);

        let ev = s.live_event().await;
        assert_eq!(ev.status, "aborted");
        assert_eq!(ev.abort_reason, reason);
    }
}

#[cfg(test)]
mod ceiling_presence_tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    fn parse_http_spec(extra: &str) -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\n{extra}phases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 4\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    #[test]
    fn start_run_ceiling_helpers_distinguish_some_zero_from_absent() {
        let absent = StartRunCommand::default();
        assert_eq!(start_run_max_in_flight(&absent), None);
        assert_eq!(start_run_max_rps(&absent), None);

        let legacy = StartRunCommand {
            max_in_flight: 10,
            max_rps: 20,
            ..StartRunCommand::default()
        };
        assert_eq!(start_run_max_in_flight(&legacy), Some(10));
        assert_eq!(start_run_max_rps(&legacy), Some(20));

        let explicit_zero = StartRunCommand {
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: Some(0),
            max_rps_limit: Some(0),
            ..StartRunCommand::default()
        };
        assert_eq!(start_run_max_in_flight(&explicit_zero), Some(0));
        assert_eq!(start_run_max_rps(&explicit_zero), Some(0));

        assert_eq!(clamp_optional_u64(None, None), None);
        assert_eq!(clamp_optional_u64(Some(0), None), Some(0));
        assert_eq!(clamp_optional_u64(None, Some(0)), Some(0));
        assert_eq!(clamp_optional_u64(Some(5), Some(2)), Some(2));
        assert_eq!(clamp_optional_u64(Some(0), Some(10)), Some(0));
    }

    #[test]
    fn apply_slice_to_worker_spec_preserves_none_zero_and_positive_ceilings() {
        // 1. None leaves spec and phase ceilings untouched (absent remains absent).
        let mut uncapped = parse_http_spec("");
        apply_slice_to_worker_spec(&mut uncapped, 0, 2, None, None);
        assert_eq!(uncapped.phases[0].max_in_flight, None);
        assert_eq!(uncapped.safety.max_in_flight, None);
        assert_eq!(uncapped.safety.max_rps, None);

        // 2. None does not erase existing spec-level ceilings.
        let mut spec_capped = parse_http_spec("safety:\n  max_in_flight: 8\n  max_rps: 50\n");
        apply_slice_to_worker_spec(&mut spec_capped, 0, 2, None, None);
        assert_eq!(spec_capped.phases[0].max_in_flight, None);
        assert_eq!(spec_capped.safety.max_in_flight, Some(8));
        assert_eq!(spec_capped.safety.max_rps, Some(50));

        // 3. Some(0) enforces zero ceiling on phases and spec safety even when spec has none.
        let mut zero_capped = parse_http_spec("");
        apply_slice_to_worker_spec(&mut zero_capped, 0, 2, Some(0), Some(0));
        assert_eq!(zero_capped.phases[0].max_in_flight, Some(0));
        assert_eq!(zero_capped.safety.max_in_flight, Some(0));
        assert_eq!(zero_capped.safety.max_rps, Some(0));

        // 4. Some(n) clamps against tighter spec limits and sets missing ones.
        let mut positive_capped = parse_http_spec("safety:\n  max_in_flight: 10\n  max_rps: 3\n");
        apply_slice_to_worker_spec(&mut positive_capped, 0, 2, Some(4), Some(12));
        assert_eq!(positive_capped.phases[0].max_in_flight, Some(4));
        assert_eq!(positive_capped.safety.max_in_flight, Some(4));
        assert_eq!(positive_capped.safety.max_rps, Some(3));
    }
}

#[cfg(test)]
mod metrics_ack_and_sharding_tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    #[derive(Clone, Copy)]
    enum MockStreamMode {
        Unavailable,
        RejectedAck,
        StaleAck,
        HangPastDeadline,
        AcceptValid,
    }

    struct MockMetricsClusterService {
        mode: MockStreamMode,
    }

    #[tonic::async_trait]
    impl crate::pb::cluster_service_server::ClusterService for MockMetricsClusterService {
        type ControlStreamStream =
            tokio_stream::wrappers::ReceiverStream<Result<ControlCommand, Status>>;
        type StreamFeederBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::FeederBundleChunk, Status>>;
        type StreamProtoBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::ProtoBundleChunk, Status>>;
        type StreamWasmBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::WasmBundleChunk, Status>>;
        type ObserveClusterStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::ClusterLiveEvent, Status>>;

        async fn register_worker(
            &self,
            _request: Request<RegisterWorkerRequest>,
        ) -> Result<Response<RegisterWorkerResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn heartbeat(
            &self,
            _request: Request<HeartbeatRequest>,
        ) -> Result<Response<HeartbeatResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn control_stream(
            &self,
            _request: Request<ControlSubscribeRequest>,
        ) -> Result<Response<Self::ControlStreamStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_metrics(
            &self,
            request: Request<tonic::Streaming<MetricsDeltaMsg>>,
        ) -> Result<Response<MetricsAck>, Status> {
            let mut stream = request.into_inner();
            let mut last_seq = 0u64;
            match self.mode {
                MockStreamMode::Unavailable => {
                    return Err(Status::unavailable("coordinator shutting down"));
                }
                MockStreamMode::HangPastDeadline => {
                    while let Ok(Some(_)) = stream.message().await {}
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return Ok(Response::new(MetricsAck {
                        last_bucket_seq: last_seq,
                        accepted: true,
                    }));
                }
                MockStreamMode::RejectedAck
                | MockStreamMode::StaleAck
                | MockStreamMode::AcceptValid => {
                    while let Some(msg) = stream.message().await? {
                        last_seq = msg.bucket_seq;
                    }
                }
            }
            match self.mode {
                MockStreamMode::RejectedAck => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq,
                    accepted: false,
                })),
                MockStreamMode::StaleAck => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq.saturating_sub(1),
                    accepted: true,
                })),
                MockStreamMode::AcceptValid => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq,
                    accepted: true,
                })),
                MockStreamMode::Unavailable | MockStreamMode::HangPastDeadline => unreachable!(),
            }
        }

        async fn scale_rate(
            &self,
            _request: Request<ScaleRateRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn pause(
            &self,
            _request: Request<PauseRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn resume(
            &self,
            _request: Request<ResumeRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stop(
            &self,
            _request: Request<StopRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn force_stop(
            &self,
            _request: Request<StopRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_feeder_bundle(
            &self,
            _request: Request<crate::pb::FeederBundleRequest>,
        ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_proto_bundle(
            &self,
            _request: Request<crate::pb::ProtoBundleRequest>,
        ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_wasm_bundle(
            &self,
            _request: Request<crate::pb::WasmBundleRequest>,
        ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn lease_unique_batch(
            &self,
            _request: Request<crate::pb::LeaseUniqueBatchRequest>,
        ) -> Result<Response<crate::pb::LeaseUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn ack_unique_batch(
            &self,
            _request: Request<crate::pb::AckUniqueBatchRequest>,
        ) -> Result<Response<crate::pb::AckUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn observe_cluster(
            &self,
            _request: Request<crate::pb::ObserveClusterRequest>,
        ) -> Result<Response<Self::ObserveClusterStream>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    async fn spawn_mock_cluster(
        mode: MockStreamMode,
    ) -> (
        ClusterServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    crate::pb::cluster_service_server::ClusterServiceServer::new(
                        MockMetricsClusterService { mode },
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        });
        let client = ClusterServiceClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        (client, handle)
    }

    fn zero_work_spec_json(with_failing_setup: bool) -> (String, String) {
        let setup_yaml = if with_failing_setup {
            "setup:\n  - get: \"http://127.0.0.1:1/fail\"\n"
        } else {
            ""
        };
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\n{setup_yaml}phases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 0\n    duration: \"10ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let target = spec.target.clone();
        let worker_spec = crate::data_sync::prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        (target, spec_yaml)
    }

    fn test_start_cmd(target_url: String, spec_yaml: String) -> StartRunCommand {
        StartRunCommand {
            run_id: "r-ack".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 1,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: Some(0),
            max_rps_limit: None,
            duration_ms: 10,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml,
            proto_bundle: None,
            connections: None,
            max_estimated_cost_nano_usd: None,
            llm_operator_managed: false,
            llm_operator_pricing: Vec::new(),
            feeder_shards: Vec::new(),
            feeder_secrets: Vec::new(),
            phase_allocations: Vec::new(),
        }
    }

    #[tokio::test]
    async fn worker_requires_final_metrics_ack_before_recording_completion() {
        let (target, spec_yaml) = zero_work_spec_json(false);

        for mode in [
            MockStreamMode::Unavailable,
            MockStreamMode::RejectedAck,
            MockStreamMode::StaleAck,
            MockStreamMode::HangPastDeadline,
        ] {
            let (client, srv_handle) = spawn_mock_cluster(mode).await;
            let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
            let (_tx, rx) = watch::channel(false);
            let opts = WorkerSessionOptions {
                metrics_ack_timeout: Some(Duration::from_millis(120)),
                ..Default::default()
            };
            let err = execute_worker_spec_run(
                client,
                "w1".to_string(),
                WorkerPolicyCeiling::default(),
                Arc::clone(&runtime_state),
                test_start_cmd(target.clone(), spec_yaml.clone()),
                0,
                Some(0),
                None,
                None,
                opts,
                rx,
                0,
            )
            .await
            .expect_err("worker must fail when MetricsAck is missing/rejected/stale/timed out");

            assert!(
                !runtime_state.run_completed.load(Ordering::SeqCst),
                "run_completed must remain false on ack failure"
            );
            assert!(
                crate::worker_reset::is_recoverable_session_error(&err),
                "transient metrics upload/ack failure must be recoverable: {err:?}"
            );
            srv_handle.abort();
        }

        // Valid MetricsAck marks run_completed = true.
        let (client, srv_handle) = spawn_mock_cluster(MockStreamMode::AcceptValid).await;
        let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_tx, rx) = watch::channel(false);
        execute_worker_spec_run(
            client,
            "w1".to_string(),
            WorkerPolicyCeiling::default(),
            Arc::clone(&runtime_state),
            test_start_cmd(target, spec_yaml),
            0,
            Some(0),
            None,
            None,
            WorkerSessionOptions::default(),
            rx,
            0,
        )
        .await
        .expect("valid MetricsAck must succeed");
        assert!(runtime_state.run_completed.load(Ordering::SeqCst));
        srv_handle.abort();
    }

    #[tokio::test]
    async fn dual_failure_preserves_cluster_error_runner_and_does_not_complete_run() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 0\n    duration: \"10ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/fail\"\n";
        let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let target = spec.target.clone();
        let mut worker_spec = crate::data_sync::prepare_worker_spec(&spec).unwrap();
        // Force `runner.run(false)` to fail in `build_phase_schedule` with `RunnerError::Config`.
        worker_spec.phases[0].duration = "invalid-duration".to_string();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let (client, srv_handle) = spawn_mock_cluster(MockStreamMode::Unavailable).await;
        let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_tx, rx) = watch::channel(false);
        let cmd = test_start_cmd(target, spec_yaml);
        let err = execute_worker_spec_run(
            client,
            "w1".to_string(),
            WorkerPolicyCeiling::default(),
            Arc::clone(&runtime_state),
            cmd,
            0,
            Some(0),
            None,
            None,
            WorkerSessionOptions::default(),
            rx,
            0,
        )
        .await
        .expect_err("dual failure must return Err");

        assert!(
            matches!(err, ClusterError::Runner(_)),
            "dual failure must preserve ClusterError::Runner, got {err:?}"
        );
        assert!(!runtime_state.run_completed.load(Ordering::SeqCst));
        srv_handle.abort();
    }

    #[tokio::test]
    async fn coordinator_feature_parity_rejects_old_worker_on_multiphase_but_allows_single_phase() {
        let single_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let multi_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\n  - name: \"p2\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";

        let state = Arc::new(CoordinatorState::new(
            "r-parity",
            Duration::from_secs(5),
            None,
        ));
        let (tx, _rx) = mpsc::channel(8);
        {
            let mut workers = state.workers.write().await;
            workers.insert(
                "w-old".to_string(),
                RegisteredWorker {
                    control_tx: Some(tx),
                    last_heartbeat_unix_ms: unix_ms_now(),
                    active_vus: 0,
                    sent_requests: 0,
                    features: CompiledFeatures::current(),
                    feeder_sharding: true,
                    per_phase_sharding: false,
                },
            );
        }

        let multi_spec = validate_str_with_env(multi_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let multi_cmd = StartRunCommand {
            run_id: "r-parity".to_string(),
            target_url: multi_spec.target.clone(),
            vus: 2,
            spec_yaml: serde_json::to_string(&multi_spec).unwrap(),
            ..StartRunCommand::default()
        };
        let err = state
            .prepare_start_run_slices_checked(
                &multi_cmd,
                ClusterWorkload {
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: None,
                    max_rps: None,
                    connections: None,
                },
                unix_ms_now(),
                false,
            )
            .await
            .expect_err("multi-phase spec must reject worker without per_phase_sharding");
        assert!(matches!(
            err,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "w-old" && feature == "per-phase-sharding"
        ));

        let single_spec = validate_str_with_env(single_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let single_cmd = StartRunCommand {
            run_id: "r-parity".to_string(),
            target_url: single_spec.target.clone(),
            vus: 2,
            spec_yaml: serde_json::to_string(&single_spec).unwrap(),
            ..StartRunCommand::default()
        };
        state
            .prepare_start_run_slices_checked(
                &single_cmd,
                ClusterWorkload {
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: None,
                    max_rps: None,
                    connections: None,
                },
                unix_ms_now(),
                false,
            )
            .await
            .expect("single-phase spec must remain backward-compatible for older workers");
    }

    #[test]
    fn apply_phase_allocations_to_worker_spec_applies_exact_phase_targets_and_clamps_ceilings() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 10\n    duration: \"1s\"\n  - name: \"p2\"\n    executor: \"ramping-arrival-rate\"\n    start_rate: 2\n    end_rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let mut spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let allocs = vec![
            crate::pb::PhaseAllocation {
                vus: Some(0),
                max_in_flight: Some(4),
                ..Default::default()
            },
            crate::pb::PhaseAllocation {
                start_rate: Some(1),
                end_rate: Some(3),
                max_in_flight: None,
                ..Default::default()
            },
        ];
        apply_phase_allocations_to_worker_spec(&mut spec, &allocs, Some(3), Some(5));
        assert_eq!(spec.phases[0].vus, Some(0));
        assert_eq!(spec.phases[0].max_in_flight, Some(3));
        assert_eq!(spec.phases[1].start_rate, Some(1));
        assert_eq!(spec.phases[1].end_rate, Some(3));
        assert_eq!(spec.phases[1].max_in_flight, Some(3));
        assert_eq!(spec.safety.max_rps, Some(5));
        assert_eq!(spec.safety.max_in_flight, Some(3));
    }

    #[tokio::test]
    async fn coordinator_state_and_service_redact_secrets_in_debug_output() {
        let token = format!("{}_{}", "coord", "synthetic-join-token-777");
        let taint = format!("{}_{}", "taint", "synthetic-env-secret-888");
        let state = Arc::new(CoordinatorState::new(
            "run-dbg-1",
            Duration::from_secs(1),
            Some(token.clone()),
        ));
        state.set_env_taint_secrets(vec![taint.clone()]).await;
        let state_dbg = format!("{state:?}");
        assert!(!state_dbg.contains(&token), "{state_dbg}");
        assert!(!state_dbg.contains(&taint), "{state_dbg}");
        assert!(
            state_dbg.contains("expected_token: Some(\"<redacted>\")"),
            "{state_dbg}"
        );
        assert!(
            state_dbg.contains("base_taint_secrets: \"<redacted>\""),
            "{state_dbg}"
        );

        let svc = CoordinatorService::new(Arc::clone(&state));
        let svc_dbg = format!("{svc:?}");
        assert!(!svc_dbg.contains(&token), "{svc_dbg}");
        assert!(!svc_dbg.contains(&taint), "{svc_dbg}");
    }
}
