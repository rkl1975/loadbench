//! Open-loop HTTP/1.1 loopback throughput and p99 timer-lag benchmark runner.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use http::{HeaderMap, Method, Uri};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::engine::{PacerConfig, PhaseSchedule, run_phase};
use crate::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use crate::transport::{
    DnsMode, DnsResolver, PoolMode, RequestBody, ShutdownController, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};

use super::BenchError;
use super::rss::read_process_rss_bytes;

/// Configuration for [`run_loopback_benchmark`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    pub target_rps: f64,
    pub duration: Duration,
    pub max_in_flight: usize,
    pub pool_connections: usize,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            target_rps: 2_000.0,
            duration: Duration::from_millis(500),
            max_in_flight: 128,
            pool_connections: 16,
        }
    }
}

/// Aggregated metrics from a loopback throughput & timer-lag benchmark run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub target_rps: f64,
    pub duration_ms: f64,
    pub achieved_rps: f64,
    pub dispatched_iterations: u64,
    pub completed_requests: u64,
    pub failed_requests: u64,
    pub dropped_iterations: u64,
    pub p50_latency_us: u64,
    pub p95_latency_us: u64,
    pub p99_latency_us: u64,
    pub p50_timer_lag_us: u64,
    pub p99_timer_lag_us: u64,
    pub max_timer_lag_us: u64,
    pub rss_before_bytes: u64,
    pub rss_after_bytes: u64,
    pub rss_delta_bytes: i64,
}

async fn start_loopback_http1_server()
-> Result<(SocketAddr, tokio::task::JoinHandle<()>), BenchError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        const RESPONSE: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut filled = 0usize;
                loop {
                    let n = match stream.read(&mut buf[filled..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    filled += n;
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                        if stream.write_all(RESPONSE).await.is_err() {
                            break;
                        }
                        filled = 0;
                    } else if filled == buf.len() {
                        filled = 0;
                    }
                }
            });
        }
    });

    Ok((addr, handle))
}

fn record_clamped(hist: &Mutex<Histogram<u64>>, value_us: u64) {
    let clamped = value_us.clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    if let Ok(mut guard) = hist.lock() {
        let _ = guard.record(clamped);
    }
}

/// Run an open-loop HTTP/1.1 keep-alive benchmark against an in-process loopback server.
///
/// Measures achieved RPS, request latency percentiles, pacer timer dispatch lag percentiles,
/// and process RSS before/after execution.
pub async fn run_loopback_benchmark(
    config: BenchmarkConfig,
) -> Result<BenchmarkResult, BenchError> {
    if !config.target_rps.is_finite() || config.target_rps <= 0.0 {
        return Err(BenchError::InvalidConfig(
            "target_rps must be a finite positive number".into(),
        ));
    }
    if config.duration.is_zero() {
        return Err(BenchError::InvalidConfig(
            "duration must be greater than zero".into(),
        ));
    }
    if config.max_in_flight == 0 {
        return Err(BenchError::InvalidConfig(
            "max_in_flight must be greater than zero".into(),
        ));
    }

    let rss_before_bytes = read_process_rss_bytes()?;
    let (addr, server_handle) = start_loopback_http1_server().await?;

    let uri: Uri = format!("http://{addr}/bench")
        .parse()
        .map_err(|e| BenchError::InvalidConfig(format!("invalid loopback uri: {e}")))?;

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let shutdown = ShutdownController::new();
    let transport_cfg = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: config.pool_connections.max(1),
        },
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(5),
            graceful_stop: Duration::from_secs(2),
        },
        ..TransportConfig::default()
    };
    let pool = Arc::new(TransportPool::new(
        transport_cfg,
        dns,
        Arc::clone(&shutdown),
    )?);

    let latency_hist = Arc::new(Mutex::new(
        new_u64_aggregate().map_err(|e| BenchError::Histogram(e.to_string()))?,
    ));
    let lag_hist = Arc::new(Mutex::new(
        new_u64_aggregate().map_err(|e| BenchError::Histogram(e.to_string()))?,
    ));
    let completed_requests = Arc::new(AtomicU64::new(0));
    let failed_requests = Arc::new(AtomicU64::new(0));

    let (_tx, rx) = watch::channel(false);
    let wall_start = Instant::now();
    let phase_summary = run_phase(
        PhaseSchedule::ConstantArrivalRate {
            rate: config.target_rps,
            duration: config.duration,
            max_in_flight: config.max_in_flight,
        },
        PacerConfig::default(),
        rx,
        {
            let pool = Arc::clone(&pool);
            let latency_hist = Arc::clone(&latency_hist);
            let lag_hist = Arc::clone(&lag_hist);
            let completed_requests = Arc::clone(&completed_requests);
            let failed_requests = Arc::clone(&failed_requests);
            move |ctx| {
                let pool = Arc::clone(&pool);
                let uri = uri.clone();
                let latency_hist = Arc::clone(&latency_hist);
                let lag_hist = Arc::clone(&lag_hist);
                let completed_requests = Arc::clone(&completed_requests);
                let failed_requests = Arc::clone(&failed_requests);
                async move {
                    let lag_us = ctx.clock.dispatch_lag().as_micros() as u64;
                    record_clamped(&lag_hist, lag_us);

                    let req = TransportRequest {
                        method: Method::GET,
                        uri,
                        headers: HeaderMap::new(),
                        body: RequestBody::Empty,
                    };
                    let req_start = Instant::now();
                    match pool.execute(ctx.vu_id as u64, ctx.vu_id, req, None).await {
                        Ok(resp) if resp.status.is_success() => {
                            completed_requests.fetch_add(1, Ordering::Relaxed);
                            let lat_us = req_start.elapsed().as_micros() as u64;
                            record_clamped(&latency_hist, lat_us);
                        }
                        _ => {
                            failed_requests.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        },
    )
    .await;
    let elapsed = wall_start.elapsed();

    shutdown.trigger_shutdown();
    server_handle.abort();

    let rss_after_bytes = read_process_rss_bytes()?;
    let rss_delta_bytes = rss_after_bytes as i64 - rss_before_bytes as i64;

    let completed = completed_requests.load(Ordering::Relaxed);
    let failed = failed_requests.load(Ordering::Relaxed);
    let elapsed_secs = elapsed.as_secs_f64().max(f64::EPSILON);
    let achieved_rps = completed as f64 / elapsed_secs;

    let (p50_latency_us, p95_latency_us, p99_latency_us) = {
        let guard = latency_hist
            .lock()
            .map_err(|_| BenchError::Histogram("latency histogram lock poisoned".into()))?;
        if guard.is_empty() {
            (0, 0, 0)
        } else {
            (
                guard.value_at_quantile(0.50),
                guard.value_at_quantile(0.95),
                guard.value_at_quantile(0.99),
            )
        }
    };

    let (p50_timer_lag_us, p99_timer_lag_us, max_timer_lag_us) = {
        let guard = lag_hist
            .lock()
            .map_err(|_| BenchError::Histogram("lag histogram lock poisoned".into()))?;
        if guard.is_empty() {
            (0, 0, 0)
        } else {
            (
                guard.value_at_quantile(0.50),
                guard.value_at_quantile(0.99),
                guard.max(),
            )
        }
    };

    Ok(BenchmarkResult {
        target_rps: config.target_rps,
        duration_ms: elapsed.as_secs_f64() * 1_000.0,
        achieved_rps,
        dispatched_iterations: phase_summary.dispatched_iterations,
        completed_requests: completed,
        failed_requests: failed,
        dropped_iterations: phase_summary.dropped_iterations,
        p50_latency_us,
        p95_latency_us,
        p99_latency_us,
        p50_timer_lag_us,
        p99_timer_lag_us,
        max_timer_lag_us,
        rss_before_bytes,
        rss_after_bytes,
        rss_delta_bytes,
    })
}
