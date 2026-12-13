//! Coordinator-side telemetry exporter compilation and lifecycle handle.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_core::safety::{
    OperatorPolicy, Redactor, canonicalize_ip, ssrf_policy_for_telemetry,
};
use loadbench_core::telemetry::{
    MetricsServer, OtlpConfig, OtlpExporter, RemoteWriteConfig, RemoteWriteExporter,
    TelemetrySnapshot,
};
use tokio::sync::{RwLock, watch};

use super::coordinator_state::CoordinatorState;
use crate::ClusterError;

/// Coordinator-side telemetry exporter configuration (`#[cfg(feature = "telemetry")]`).
#[derive(Clone)]
pub struct CoordinatorTelemetryConfig {
    pub telemetry: loadbench_core::config::TelemetryConfig,
    pub operator_policy: OperatorPolicy,
    pub allow_non_loopback_metrics: bool,
    pub redactor: Redactor,
    pub dns: loadbench_core::transport::SharedDnsResolver,
    pub tls: loadbench_core::transport::TlsOptions,
}

struct CompiledCoordRemoteWrite {
    interval: Duration,
    exporter: Arc<RemoteWriteExporter>,
}

struct CompiledCoordOtlp {
    interval: Duration,
    exporter: Arc<OtlpExporter>,
}

struct CompiledCoordMetricsServer {
    bind: SocketAddr,
    auth_token: Option<String>,
}

/// Validated, pre-compiled coordinator telemetry sinks ready to start exporting.
pub struct CompiledCoordinatorTelemetry {
    region: String,
    redactor: Redactor,
    remote_write: Option<CompiledCoordRemoteWrite>,
    otlp: Option<CompiledCoordOtlp>,
    metrics_server: Option<CompiledCoordMetricsServer>,
}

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
