//! Worker-side scenario execution and metrics delta streaming.

use std::sync::Arc;
use std::time::{Duration, Instant};

use loadbench_core::config::{Spec, scenario_targets, spec_requires_grpc, spec_requires_ws};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::ssrf_policy_from_effective;
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::sync::{Mutex, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;

#[cfg(feature = "protocols")]
use super::fetch_bundles::fetch_verified_proto_bundle_with_limit;
use super::fetch_bundles::{
    fetch_verified_feeder_bundle_with_session, fetch_wasm_module_with_session,
};
use super::runtime_state::{ClientCertReloadState, WorkerRuntimeState};
use super::session::{WorkerSessionOptions, with_session_token};
use super::slice::{apply_phase_allocations_to_worker_spec, apply_slice_to_worker_spec};
#[cfg(feature = "protocols")]
use crate::data_sync::verify_inline_proto_bundle_with_limit;
use crate::data_sync::{
    DataSyncError, SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY,
    SECRET_KEY_AWS_SESSION_TOKEN, SECRET_KEY_AWS_WEB_IDENTITY_TOKEN,
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, WasmBundle,
    worker_spec_wasm_hashes,
};
use crate::grpc::unix_ms_now;
use crate::merge::WorkerMetricsDeltaExtractor;
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::{MetricsDeltaMsg, StartRunCommand};
use crate::{ClusterError, WorkerPolicyCeiling};

#[allow(clippy::too_many_arguments)]
pub(in crate::grpc) async fn execute_worker_spec_run(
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
        ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
            "invalid serialized worker spec: {e}"
        )))
    })?;
    policy_ceiling.check_target_url(&worker_spec.target)?;
    for (_, target) in scenario_targets(&worker_spec) {
        policy_ceiling.check_target_url(&target)?;
    }
    let worker_secrets = runtime_state.secret_store.current_secret_set();
    if session_options.strict_operator_assets {
        crate::operator_assets::validate_strict_worker_spec(
            &worker_spec,
            &start,
            &worker_secrets,
            session_options.max_bundle_bytes,
        )
        .map_err(ClusterError::DataSync)?;
    } else if !start.feeder_bundles.is_empty() {
        let _ = crate::operator_assets::validate_feeder_bundle_metas(
            &worker_spec,
            &start.feeder_bundles,
            session_options.max_bundle_bytes,
        )
        .map_err(ClusterError::DataSync)?;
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
            fetch_verified_proto_bundle_with_limit(
                &mut client,
                &worker_id,
                &start.run_id,
                bundle,
                session_options.max_bundle_bytes,
                runtime_state.session_token().as_deref(),
            )
            .await?
        } else {
            verify_inline_proto_bundle_with_limit(bundle, session_options.max_bundle_bytes)?
        };
        Some(
            loadbench_core::protocols::load_descriptor_pool_from_bytes(&bytes).map_err(|e| {
                ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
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

    let preloaded_feeders =
        if session_options.strict_operator_assets || !start.feeder_bundles.is_empty() {
            Some(
                fetch_preloaded_feeders(
                    &mut client,
                    &worker_id,
                    &start.run_id,
                    &start.feeder_bundles,
                    session_options.max_bundle_bytes,
                    runtime_state.session_token().as_deref(),
                )
                .await?,
            )
        } else {
            None
        };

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
    } else if session_options.strict_operator_assets {
        runner_options =
            runner_options.with_aws_env(crate::operator_assets::strict_aws_env_filter());
    }
    if let Some(feeders) = preloaded_feeders {
        runner_options = runner_options.with_preloaded_feeder_bytes(feeders);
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

async fn fetch_preloaded_feeders(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    metas: &[crate::pb::FeederBundleMeta],
    max_bundle_bytes: u64,
    session_token: Option<&str>,
) -> Result<
    std::collections::BTreeMap<String, loadbench_core::feeders::PreloadedFeederBytes>,
    ClusterError,
> {
    let mut map = std::collections::BTreeMap::new();
    let mut total_downloaded = 0u64;
    for meta in metas {
        let format = crate::operator_assets::parse_feeder_format(&meta.format)
            .map_err(ClusterError::DataSync)?;
        let bytes = fetch_verified_feeder_bundle_with_session(
            client,
            worker_id,
            run_id,
            meta,
            max_bundle_bytes,
            session_token,
        )
        .await?;
        total_downloaded = total_downloaded
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| {
                ClusterError::DataSync(DataSyncError::BundleTooLarge {
                    path: "aggregate-feeders".to_string(),
                    size_bytes: u64::MAX,
                    max_bytes: max_bundle_bytes,
                })
            })?;
        if total_downloaded > max_bundle_bytes {
            return Err(ClusterError::DataSync(DataSyncError::BundleTooLarge {
                path: "aggregate-feeders".to_string(),
                size_bytes: total_downloaded,
                max_bytes: max_bundle_bytes,
            }));
        }
        map.insert(
            meta.feeder_name.clone(),
            loadbench_core::feeders::PreloadedFeederBytes {
                format,
                bytes: Arc::from(bytes),
                diagnostic_label: meta.diagnostic_label.clone(),
            },
        );
    }
    Ok(map)
}
