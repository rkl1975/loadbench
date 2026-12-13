//! Telemetry export (`prometheus_remote_write`, `otlp`) and live `/metrics`
//! server orchestration for [`ScenarioRunner`](super::ScenarioRunner), paired
//! with a zero-sized no-op stub when the `telemetry` feature is disabled.

#[cfg(feature = "telemetry")]
mod imp {
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::sync::watch;

    use crate::config::{ConfigError, Spec, parse_duration};
    use crate::safety::{EffectivePolicy, Redactor, SsrfPolicy};
    use crate::telemetry::{
        GeneratorHealth, MetricsServer, OtlpConfig, OtlpExporter, RemoteWriteConfig,
        RemoteWriteExporter, TelemetrySnapshot, validate_collector_url,
    };

    use super::super::runtime::RunnerRuntime;
    use super::super::types::{RunnerError, RunnerOptions};
    use super::super::wait_for_hard_stop;

    struct CompiledRemoteWrite {
        endpoint: String,
        interval: Duration,
        exporter: Arc<RemoteWriteExporter>,
    }

    struct CompiledOtlp {
        endpoint: String,
        interval: Duration,
        exporter: Arc<OtlpExporter>,
    }

    struct CompiledMetricsServer {
        bind: SocketAddr,
        auth_token: Option<String>,
    }

    struct TelemetryRuntimeInner {
        region: String,
        ssrf_policy: SsrfPolicy,
        remote_write: Option<CompiledRemoteWrite>,
        otlp: Option<CompiledOtlp>,
        metrics_server: Option<CompiledMetricsServer>,
        active_metrics_server_addr: Mutex<Option<SocketAddr>>,
    }

    pub(in super::super) struct TelemetryRuntime {
        allow_metrics_server: bool,
        inner: Option<TelemetryRuntimeInner>,
    }

    impl TelemetryRuntime {
        pub(in super::super) fn validate_dry_run(&self) -> Result<(), RunnerError> {
            let Some(tel) = &self.inner else {
                return Ok(());
            };
            if !self.allow_metrics_server && tel.metrics_server.is_some() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server".to_string(),
                    message: "telemetry.metrics_server is disabled by runner policy".to_string(),
                }));
            }
            if let Some(rw) = &tel.remote_write {
                validate_collector_url(&rw.endpoint, &tel.ssrf_policy)?;
            }
            if let Some(otlp) = &tel.otlp {
                validate_collector_url(&otlp.endpoint, &tel.ssrf_policy)?;
            }
            Ok(())
        }

        pub(in super::super) fn active_metrics_server_addr(&self) -> Option<SocketAddr> {
            self.inner.as_ref().and_then(|tel| {
                *tel.active_metrics_server_addr
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
            })
        }
    }

    fn fallback_telemetry_ssrf_policy(effective: &EffectivePolicy) -> SsrfPolicy {
        SsrfPolicy {
            allow_hosts: Vec::new(),
            allow_loopback: if effective.cidrs.allow_loopback {
                Some(effective.cidrs.allow_loopback_ports.clone())
            } else {
                None
            },
            allow_private_cidrs: effective.cidrs.allow_private_cidrs,
            allow_metadata: effective.cidrs.allow_metadata,
            respect_proxy_env: effective.cidrs.allow_proxy_env,
            ..SsrfPolicy::default()
        }
    }

    pub(in super::super) fn compile_telemetry_runtime(
        spec: &Spec,
        effective_policy: &EffectivePolicy,
        options: &RunnerOptions,
        redactor: &Redactor,
        dns: &crate::transport::SharedDnsResolver,
        tls: &crate::transport::TlsOptions,
    ) -> Result<TelemetryRuntime, RunnerError> {
        let allow_metrics_server = options.allow_metrics_server;
        if !options.allow_telemetry_export {
            return Ok(TelemetryRuntime {
                allow_metrics_server,
                inner: None,
            });
        }
        let Some(tel_cfg) = &spec.telemetry else {
            return Ok(TelemetryRuntime {
                allow_metrics_server,
                inner: None,
            });
        };

        if !allow_metrics_server && tel_cfg.metrics_server.is_some() {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/telemetry/metrics_server".to_string(),
                message: "telemetry.metrics_server is disabled by runner policy".to_string(),
            }));
        }

        if let Some(ms) = &tel_cfg.metrics_server
            && let Some(tok) = &ms.auth_token
        {
            redactor.add_global_secret(tok);
        }
        if let Some(rw) = &tel_cfg.prometheus_remote_write {
            for val in rw.headers.values() {
                redactor.add_header_secret(val);
            }
        }
        if let Some(otlp) = &tel_cfg.otlp {
            for val in otlp.headers.values() {
                redactor.add_header_secret(val);
            }
        }

        let telemetry_ssrf = options
            .telemetry_ssrf_policy
            .clone()
            .unwrap_or_else(|| fallback_telemetry_ssrf_policy(effective_policy));

        let remote_write = if let Some(rw) = &tel_cfg.prometheus_remote_write {
            let timeout =
                parse_duration(&rw.timeout, "/telemetry/prometheus_remote_write/timeout")?;
            let interval =
                parse_duration(&rw.interval, "/telemetry/prometheus_remote_write/interval")?;
            if timeout.is_zero() || interval.is_zero() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/prometheus_remote_write".to_string(),
                    message: "telemetry.prometheus_remote_write timeout and interval must be > 0"
                        .to_string(),
                }));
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
                Arc::clone(dns),
                tls.clone(),
                redactor.clone(),
            )?;
            Some(CompiledRemoteWrite {
                endpoint: rw.endpoint.clone(),
                interval,
                exporter: Arc::new(exporter),
            })
        } else {
            None
        };

        let otlp = if let Some(otlp_cfg) = &tel_cfg.otlp {
            let timeout = parse_duration(&otlp_cfg.timeout, "/telemetry/otlp/timeout")?;
            let interval = parse_duration(&otlp_cfg.interval, "/telemetry/otlp/interval")?;
            if timeout.is_zero() || interval.is_zero() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/otlp".to_string(),
                    message: "telemetry.otlp timeout and interval must be > 0".to_string(),
                }));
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
                telemetry_ssrf.clone(),
                Arc::clone(dns),
                tls.clone(),
                redactor.clone(),
            )?;
            Some(CompiledOtlp {
                endpoint: otlp_cfg.endpoint.clone(),
                interval,
                exporter: Arc::new(exporter),
            })
        } else {
            None
        };

        let metrics_server = if let Some(ms) = &tel_cfg.metrics_server {
            let bind: SocketAddr = ms.bind.parse().map_err(|err| {
                RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server/bind".to_string(),
                    message: format!(
                        "invalid SocketAddr '{}' for telemetry.metrics_server.bind: {err}",
                        ms.bind
                    ),
                })
            })?;
            Some(CompiledMetricsServer {
                bind,
                auth_token: ms.auth_token.clone(),
            })
        } else {
            None
        };

        Ok(TelemetryRuntime {
            allow_metrics_server,
            inner: Some(TelemetryRuntimeInner {
                region: tel_cfg.region.clone(),
                ssrf_policy: telemetry_ssrf,
                remote_write,
                otlp,
                metrics_server,
                active_metrics_server_addr: Mutex::new(None),
            }),
        })
    }

    fn build_telemetry_snapshot(rt: &RunnerRuntime, region: &str) -> TelemetrySnapshot {
        let health = GeneratorHealth {
            active_vus: rt.active_vus.load(Ordering::Relaxed),
            in_flight_requests: (rt.pool.shutdown().in_flight() as u64)
                .saturating_add(rt.protocol_in_flight.load(Ordering::Relaxed)),
            retries_total: rt.retries_total.load(Ordering::Relaxed),
            policy_throttled_total: rt.policy_throttled_total.load(Ordering::Relaxed),
            histogram_overflow_total: 0,
            interrupted_iterations_total: rt.pool.shutdown().interrupted_iterations(),
        };
        let agg = rt
            .histogram_aggregator
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        TelemetrySnapshot::from_aggregator(&agg, region, health)
    }

    struct TelemetryRunHandleInner {
        snapshot_lock: Arc<tokio::sync::RwLock<TelemetrySnapshot>>,
        metrics_server: Option<MetricsServer>,
        stop_tx: watch::Sender<bool>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    pub(in super::super) struct TelemetryRunHandle {
        inner: Option<TelemetryRunHandleInner>,
    }

    pub(in super::super) async fn start_telemetry_run(
        rt: &Arc<RunnerRuntime>,
    ) -> Result<TelemetryRunHandle, RunnerError> {
        let Some(tel) = &rt.telemetry.inner else {
            return Ok(TelemetryRunHandle { inner: None });
        };

        let initial_snapshot = build_telemetry_snapshot(rt, &tel.region);
        let snapshot_lock = Arc::new(tokio::sync::RwLock::new(initial_snapshot));

        let metrics_server = if let Some(ms_cfg) = &tel.metrics_server {
            let server = MetricsServer::bind_with_auth(
                ms_cfg.bind,
                Arc::clone(&snapshot_lock),
                ms_cfg.auth_token.clone(),
            )
            .await?;
            let local_addr = server.local_addr();
            *tel.active_metrics_server_addr
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(local_addr);
            Some(server)
        } else {
            None
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        if let Some(rw) = &tel.remote_write {
            let rt_c = Arc::clone(rt);
            let snap_c = Arc::clone(&snapshot_lock);
            let exporter = Arc::clone(&rw.exporter);
            let region = tel.region.clone();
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
                            let snapshot = build_telemetry_snapshot(&rt_c, &region);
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
                                rt_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                                let scrubbed = rt_c.redactor.scrub_str(&err.to_string());
                                eprintln!("warning: prometheus_remote_write telemetry export failed: {scrubbed}");
                            }
                        }
                    }
                }
            }));
        }

        if let Some(otlp) = &tel.otlp {
            let rt_c = Arc::clone(rt);
            let snap_c = Arc::clone(&snapshot_lock);
            let exporter = Arc::clone(&otlp.exporter);
            let region = tel.region.clone();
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
                            let snapshot = build_telemetry_snapshot(&rt_c, &region);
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
                                rt_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                                let scrubbed = rt_c.redactor.scrub_str(&err.to_string());
                                eprintln!("warning: otlp telemetry export failed: {scrubbed}");
                            }
                        }
                    }
                }
            }));
        }

        if metrics_server.is_some() {
            let rt_c = Arc::clone(rt);
            let snap_c = Arc::clone(&snapshot_lock);
            let region = tel.region.clone();
            let mut rx = stop_rx;
            tasks.push(tokio::spawn(async move {
                let refresh_interval = Duration::from_millis(100);
                let start = tokio::time::Instant::now() + refresh_interval;
                let mut ticker = tokio::time::interval_at(start, refresh_interval);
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
                            let snapshot = build_telemetry_snapshot(&rt_c, &region);
                            let mut guard = snap_c.write().await;
                            *guard = snapshot;
                        }
                    }
                }
            }));
        }

        Ok(TelemetryRunHandle {
            inner: Some(TelemetryRunHandleInner {
                snapshot_lock,
                metrics_server,
                stop_tx,
                tasks,
            }),
        })
    }

    impl TelemetryRunHandle {
        pub(in super::super) async fn finish(
            self,
            rt: &Arc<RunnerRuntime>,
            graceful_stop: Duration,
        ) {
            let Some(inner) = self.inner else {
                return;
            };
            let _ = inner.stop_tx.send(true);
            for handle in inner.tasks {
                let abort_handle = handle.abort_handle();
                if tokio::time::timeout(Duration::from_millis(250), handle)
                    .await
                    .is_err()
                {
                    abort_handle.abort();
                }
            }

            let Some(tel) = &rt.telemetry.inner else {
                return;
            };

            let final_snapshot = build_telemetry_snapshot(rt, &tel.region);
            {
                let mut guard = inner.snapshot_lock.write().await;
                *guard = final_snapshot.clone();
            }

            if tel.remote_write.is_some() || tel.otlp.is_some() {
                let mut sig_rx = rt.shutdown_signal.subscribe();
                let flush_fut = async {
                    let rw_fut = async {
                        if let Some(rw) = &tel.remote_write
                            && let Err(err) = rw.exporter.export(&final_snapshot).await
                        {
                            rt.telemetry_export_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                            let scrubbed = rt.redactor.scrub_str(&err.to_string());
                            eprintln!(
                                "warning: final prometheus_remote_write telemetry export failed: {scrubbed}"
                            );
                        }
                    };
                    let otlp_fut = async {
                        if let Some(otlp) = &tel.otlp
                            && let Err(err) = otlp.exporter.export(&final_snapshot).await
                        {
                            rt.telemetry_export_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                            let scrubbed = rt.redactor.scrub_str(&err.to_string());
                            eprintln!("warning: final otlp telemetry export failed: {scrubbed}");
                        }
                    };
                    tokio::join!(rw_fut, otlp_fut);
                };
                tokio::select! {
                    biased;
                    _ = wait_for_hard_stop(&mut sig_rx) => {
                        rt.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                        eprintln!("warning: final telemetry flush aborted by hard stop");
                    }
                    res = tokio::time::timeout(graceful_stop, flush_fut) => {
                        if res.is_err() {
                            rt.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "warning: final telemetry flush timed out after {:?}",
                                graceful_stop
                            );
                        }
                    }
                }
            }

            if let Some(server) = inner.metrics_server {
                server.shutdown().await;
                *tel.active_metrics_server_addr
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = None;
            }
        }
    }
}

#[cfg(not(feature = "telemetry"))]
mod imp {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::config::Spec;
    use crate::safety::{EffectivePolicy, Redactor};

    use super::super::runtime::RunnerRuntime;
    use super::super::types::{RunnerError, RunnerOptions};

    pub(in super::super) struct TelemetryRuntime;

    impl TelemetryRuntime {
        #[inline]
        pub(in super::super) fn validate_dry_run(&self) -> Result<(), RunnerError> {
            Ok(())
        }
    }

    #[inline]
    pub(in super::super) fn compile_telemetry_runtime(
        _spec: &Spec,
        _effective_policy: &EffectivePolicy,
        _options: &RunnerOptions,
        _redactor: &Redactor,
        _dns: &crate::transport::SharedDnsResolver,
        _tls: &crate::transport::TlsOptions,
    ) -> Result<TelemetryRuntime, RunnerError> {
        Ok(TelemetryRuntime)
    }

    pub(in super::super) struct TelemetryRunHandle;

    #[inline]
    pub(in super::super) async fn start_telemetry_run(
        _rt: &Arc<RunnerRuntime>,
    ) -> Result<TelemetryRunHandle, RunnerError> {
        Ok(TelemetryRunHandle)
    }

    impl TelemetryRunHandle {
        #[inline]
        pub(in super::super) async fn finish(
            self,
            _rt: &Arc<RunnerRuntime>,
            _graceful_stop: Duration,
        ) {
        }
    }
}

pub(super) use imp::{TelemetryRuntime, compile_telemetry_runtime, start_telemetry_run};

#[cfg(all(test, not(feature = "telemetry")))]
mod tests {
    use super::imp::{TelemetryRunHandle, TelemetryRuntime};

    #[test]
    fn telemetry_stubs_are_zero_sized() {
        assert_eq!(std::mem::size_of::<TelemetryRuntime>(), 0);
        assert_eq!(std::mem::size_of::<TelemetryRunHandle>(), 0);
    }
}
