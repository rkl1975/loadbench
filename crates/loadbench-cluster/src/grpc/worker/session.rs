//! Worker control/heartbeat session loop and dead-man lease handling.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_core::config::CompiledFeatures;
use tokio::sync::{mpsc, watch};
use tonic::Request;
use tonic::metadata::MetadataValue;

use super::exec::execute_worker_spec_run;
use super::runtime_state::WorkerRuntimeState;
use super::slice::{clamp_optional_u64, start_run_max_in_flight, start_run_max_rps};
use crate::authz::SESSION_TOKEN_METADATA;
use crate::data_sync::{
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretSet,
};
use crate::grpc::retry::{ConnectRetryConfig, connect_coordinator_client_inner};
use crate::grpc::unix_ms_now;
use crate::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, HeartbeatRequest,
    RegisterWorkerRequest, control_command,
};
use crate::{ClusterError, DeadManLease, EndpointSecurityConfig, WorkerPolicyCeiling};

/// Optional worker execution settings passed to [`run_worker_session_with_options`].
#[derive(Debug, Clone)]
pub struct WorkerSessionOptions {
    /// Custom target CA PEM bundle (`--tls-ca`) for HTTP/gRPC/WS/SSE/HTTP3 target connections.
    pub tls_ca_pem: Option<Vec<u8>>,
    /// Periodic `StreamMetrics` delta flush interval (defaults to `200ms`).
    pub metrics_flush_interval: Option<Duration>,
    /// Bounded deadline to wait for the coordinator's final `MetricsAck` after closing the
    /// metrics stream (defaults to `10s`).
    pub metrics_ack_timeout: Option<Duration>,
    /// Enforce ADR-0022 strict operator asset boundary (zero scenario filesystem reads).
    pub strict_operator_assets: bool,
    /// Per-bundle and aggregate local feeder byte ceiling (`--max-bundle-bytes`).
    pub max_bundle_bytes: u64,
}

impl Default for WorkerSessionOptions {
    fn default() -> Self {
        Self {
            tls_ca_pem: None,
            metrics_flush_interval: None,
            metrics_ack_timeout: None,
            strict_operator_assets: false,
            max_bundle_bytes: crate::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
        }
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
pub(in crate::grpc) async fn join_run_task(
    mut handle: tokio::task::JoinHandle<()>,
    grace: Duration,
) {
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
