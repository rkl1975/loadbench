//! Worker runtime state, control/heartbeat session loop, and dead-man lease handling.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use loadbench_core::config::CompiledFeatures;
use loadbench_core::engine::ScenarioRunner;
use tokio::sync::{mpsc, watch};
use tonic::Request;
use tonic::metadata::MetadataValue;

use super::retry::{ConnectRetryConfig, connect_coordinator_client_inner};
use super::unix_ms_now;
use super::worker_exec::{
    clamp_optional_u64, execute_worker_spec_run, start_run_max_in_flight, start_run_max_rps,
};
use crate::authz::SESSION_TOKEN_METADATA;
use crate::data_sync::{
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretSet, WasmBundle,
    WorkerSecretStore,
};
use crate::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, HeartbeatRequest,
    RegisterWorkerRequest, control_command,
};
use crate::{ClusterError, DeadManLease, EndpointSecurityConfig, WorkerPolicyCeiling};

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
    let mut reg_req = Request::new(RegisterWorkerRequest {
        worker_id: worker_id.clone(),
        join_token: token.clone(),
        max_rps_cap: policy_ceiling.policy.max_rps.unwrap_or(0),
        max_in_flight_cap: policy_ceiling.policy.max_in_flight.unwrap_or(0),
        client_time_unix_ms: unix_ms_now(),
        features: Some(PbCompiledFeatures::from(CompiledFeatures::current())),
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
pub(super) async fn join_run_task(mut handle: tokio::task::JoinHandle<()>, grace: Duration) {
    if tokio::time::timeout(grace, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Attach the pooled-worker session token (if any) to an outgoing request.
pub(super) fn with_session_token<T>(mut req: Request<T>, token: Option<&str>) -> Request<T> {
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
