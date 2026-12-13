//! Worker-side spec slicing, scenario execution, and chunked bundle fetching.

use std::sync::Arc;
use std::time::{Duration, Instant};

use loadbench_core::config::{Spec, scenario_targets, spec_requires_grpc, spec_requires_ws};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
#[cfg(feature = "protocols")]
use loadbench_core::safety::SsrfPolicy;
use loadbench_core::safety::ssrf_policy_from_effective;
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::sync::{Mutex, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;

use super::unix_ms_now;
use super::worker_session::{
    ClientCertReloadState, WorkerRuntimeState, WorkerSessionOptions, with_session_token,
};
use crate::data_sync::{
    DEFAULT_MAX_BUNDLE_BYTES, DataSyncError, FeederBundleAssembler, MAX_WASM_BUNDLE_MODULE_BYTES,
    ProtoBundleAssembler, SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY,
    SECRET_KEY_AWS_SESSION_TOKEN, SECRET_KEY_AWS_WEB_IDENTITY_TOKEN,
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, WasmBundle,
    worker_spec_wasm_hashes,
};
#[cfg(feature = "protocols")]
use crate::data_sync::{ProtoBundleData, verify_inline_proto_bundle};
use crate::merge::WorkerMetricsDeltaExtractor;
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::{
    FeederBundleRequest, MetricsDeltaMsg, ProtoBundleRequest, StartRunCommand, WasmBundleRequest,
};
use crate::{ClusterError, WorkerPolicyCeiling};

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

pub(super) fn start_run_max_in_flight(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_in_flight_limit
        .or_else(|| (cmd.max_in_flight > 0).then_some(cmd.max_in_flight))
}

pub(super) fn start_run_max_rps(cmd: &StartRunCommand) -> Option<u64> {
    cmd.max_rps_limit
        .or_else(|| (cmd.max_rps > 0).then_some(cmd.max_rps))
}

pub(super) fn clamp_optional_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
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
pub(super) async fn execute_worker_spec_run(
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
