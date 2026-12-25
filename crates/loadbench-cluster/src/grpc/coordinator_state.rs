//! Shared coordinator state, TLS configuration, metrics aggregation, and feature parity checks.

use std::collections::{HashMap, HashSet};
#[cfg(feature = "telemetry")]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use loadbench_core::config::{CompiledFeatures, Spec};
use loadbench_core::safety::{EffectivePolicy, OperatorPolicy, Redactor};
#[cfg(feature = "telemetry")]
use loadbench_core::telemetry::TelemetrySnapshot;
use loadbench_core::thresholds::AbortOnEvaluator;
use tokio::sync::{Mutex, RwLock, mpsc};
use tonic::Status;

use super::unix_ms_now;
use crate::ClusterError;
use crate::authz::{OidcVerifier, SessionBinding};
use crate::coordinator::{ClusterWorkload, CoordinatorClusterPlanner, OnWorkerDrop};
use crate::data_sync::{FeederBundle, ProtoBundleData, SecretSet, UniqueBatchLeaser, WasmBundle};
use crate::merge::{ClusterMetricsMerger, sanitize_error_tail_entry};
use crate::pb::{
    ClusterLiveEvent, ControlCommand, HeartbeatPingCommand, PauseRunCommand, ResumeRunCommand,
    WorkerLiveStatus, control_command,
};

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
pub(super) struct RegisteredWorker {
    pub(super) control_tx: Option<mpsc::Sender<Result<ControlCommand, Status>>>,
    pub(super) last_heartbeat_unix_ms: u64,
    pub(super) active_vus: u64,
    pub(super) sent_requests: u64,
    pub(super) features: CompiledFeatures,
    /// Worker reported `CompiledFeatures.feeder_sharding` (M9 #151).
    pub(super) feeder_sharding: bool,
    /// Worker reported `CompiledFeatures.per_phase_sharding` (#235).
    pub(super) per_phase_sharding: bool,
}

/// Shared coordinator state.
pub struct CoordinatorState {
    pub run_id: String,
    pub heartbeat_interval: Duration,
    pub(super) expected_token: Option<String>,
    pub(super) stopped: AtomicBool,
    pub(super) terminal_aborted: AtomicBool,
    pub(super) abort_reason: std::sync::Mutex<Option<String>>,
    pub(super) command_seq: AtomicU64,
    pub(super) workers: RwLock<HashMap<String, RegisteredWorker>>,
    pub(super) planner: Mutex<CoordinatorClusterPlanner>,
    pub(super) merger: Mutex<ClusterMetricsMerger>,
    pub(super) dispatched_workers: RwLock<HashSet<String>>,
    pub(super) run_dispatched: AtomicBool,
    pub(super) secret_set: RwLock<SecretSet>,
    pub(super) base_taint_secrets: RwLock<Vec<String>>,
    pub(super) redactor: Redactor,
    pub(super) bound_spec_features: RwLock<Option<Vec<(&'static str, &'static str)>>>,
    pub(super) feeder_bundles: RwLock<HashMap<String, FeederBundle>>,
    pub(super) proto_bundles: RwLock<HashMap<String, ProtoBundleData>>,
    /// Content-addressed WASM hook modules served by `StreamWasmBundle` (M9 #155).
    pub(super) wasm_bundle: RwLock<WasmBundle>,
    pub(super) unique_leasers: Mutex<HashMap<String, UniqueBatchLeaser>>,
    pub(super) total_http_reqs: AtomicU64,
    pub(super) total_http_failed: AtomicU64,
    pub(super) telemetry_export_errors_total: AtomicU64,
    /// Global LLM cost cap (nano-USD) from the dispatched `StartRunCommand` template (#181).
    pub(super) llm_cost_cap_nano_usd: std::sync::Mutex<Option<u64>>,
    /// Deduplicated cumulative settled LLM spend reported by every worker (nano-USD).
    pub(super) total_llm_cost_nano_usd: AtomicU64,
    /// Set once the global LLM budget was breached or a worker exhausted its shard.
    pub(super) llm_budget_exhausted: AtomicBool,
    /// Coordinator operator policy (`--policy`); clamps live `ScaleRate` (M8 #135).
    pub(super) operator_policy: OperatorPolicy,
    /// Base object-store options for coordinator-side feeder index loads (custom CA, secret
    /// file source).
    pub(super) feeder_auth: loadbench_core::feeders::ObjectStoreAuthOptions,
    /// `true` while the run is paused via `Pause` (M8 #135).
    pub(super) paused: AtomicBool,
    /// Pooled-worker session bindings keyed by `worker_id` (M8 #135).
    pub(super) session_bindings: std::sync::Mutex<HashMap<String, SessionBinding>>,
    /// Optional OIDC bearer verifier for control RPCs (M9 #148).
    pub(super) oidc: Option<Arc<OidcVerifier>>,
    #[cfg(feature = "telemetry")]
    pub(super) active_metrics_server_addr: std::sync::Mutex<Option<SocketAddr>>,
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

    pub(super) fn remove_session_binding(&self, worker_id: &str) {
        if let Ok(mut guard) = self.session_bindings.lock() {
            guard.remove(worker_id);
        }
    }

    pub(super) fn is_token_valid(&self, provided: &str) -> bool {
        let Some(expected) = &self.expected_token else {
            return true;
        };
        loadbench_core::util::crypto::constant_time_eq(expected.as_bytes(), provided.as_bytes())
    }
}
