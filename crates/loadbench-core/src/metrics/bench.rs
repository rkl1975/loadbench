//! Automated loopback throughput, p99 timer-lag, RSS memory, and binary-size benchmark suite.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use http::{HeaderMap, Method, Uri};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::engine::{PacerConfig, PhaseSchedule, run_phase};
use crate::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use crate::transport::{
    DnsMode, DnsResolver, PoolMode, RequestBody, ShutdownController, TransportConfig,
    TransportError, TransportPool, TransportRequest, TransportTimeouts,
};

/// Default binary-size budget for the slim `loadbench` binary (15 MiB).
pub const DEFAULT_SLIM_BINARY_BUDGET_BYTES: u64 = 15 * 1024 * 1024;

/// Default binary-size budget for the full-featured `loadbench` binary (30 MiB).
pub const DEFAULT_FULL_BINARY_BUDGET_BYTES: u64 = 30 * 1024 * 1024;

/// Errors returned by the benchmark harness, RSS reader, or binary-size checker.
#[derive(Debug, Error)]
pub enum BenchError {
    #[error("invalid benchmark configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to read process RSS: {0}")]
    RssUnavailable(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("histogram error: {0}")]
    Histogram(String),
    #[error(
        "binary '{name}' at {path} is {actual_bytes} bytes, exceeding budget of {max_bytes} bytes"
    )]
    BinarySizeBudgetExceeded {
        name: String,
        path: PathBuf,
        actual_bytes: u64,
        max_bytes: u64,
    },
}

/// Binary-size budget specification for a compiled artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySizeBudget {
    pub name: String,
    pub max_bytes: u64,
}

impl BinarySizeBudget {
    /// Construct a new [`BinarySizeBudget`].
    #[must_use]
    pub fn new(name: impl Into<String>, max_bytes: u64) -> Self {
        Self {
            name: name.into(),
            max_bytes,
        }
    }

    /// Default budget for the slim `loadbench` binary.
    #[must_use]
    pub fn slim() -> Self {
        Self::new("loadbench-slim", DEFAULT_SLIM_BINARY_BUDGET_BYTES)
    }

    /// Default budget for the full-featured `loadbench` binary.
    #[must_use]
    pub fn full() -> Self {
        Self::new("loadbench-full", DEFAULT_FULL_BINARY_BUDGET_BYTES)
    }
}

/// Result of checking a binary file against a [`BinarySizeBudget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySizeCheck {
    pub name: String,
    pub path: PathBuf,
    pub actual_bytes: u64,
    pub max_bytes: u64,
    pub within_budget: bool,
}

/// Check the size of `path` against `budget` without failing if over budget.
pub fn check_binary_size_budget(
    path: &Path,
    budget: &BinarySizeBudget,
) -> Result<BinarySizeCheck, BenchError> {
    let meta = std::fs::metadata(path)?;
    let actual_bytes = meta.len();
    Ok(BinarySizeCheck {
        name: budget.name.clone(),
        path: path.to_path_buf(),
        actual_bytes,
        max_bytes: budget.max_bytes,
        within_budget: actual_bytes <= budget.max_bytes,
    })
}

/// Check the size of `path` against `budget`, returning [`BenchError::BinarySizeBudgetExceeded`] if exceeded.
pub fn enforce_binary_size_budget(
    path: &Path,
    budget: &BinarySizeBudget,
) -> Result<BinarySizeCheck, BenchError> {
    let check = check_binary_size_budget(path, budget)?;
    if !check.within_budget {
        return Err(BenchError::BinarySizeBudgetExceeded {
            name: check.name,
            path: check.path,
            actual_bytes: check.actual_bytes,
            max_bytes: check.max_bytes,
        });
    }
    Ok(check)
}

/// Parse resident pages from Linux `/proc/self/statm` contents and convert to bytes.
pub fn parse_proc_statm_rss_bytes(contents: &str, page_size: u64) -> Result<u64, BenchError> {
    let resident_pages_str = contents
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| BenchError::RssUnavailable("missing resident field in statm".into()))?;
    let resident_pages: u64 = resident_pages_str
        .parse()
        .map_err(|e| BenchError::RssUnavailable(format!("invalid statm resident pages: {e}")))?;
    Ok(resident_pages.saturating_mul(page_size))
}

/// Parse resident set size in KiB from `ps -o rss= -p <pid>` output and convert to bytes.
pub fn parse_ps_rss_kib(output: &str) -> Result<u64, BenchError> {
    let trimmed = output.trim();
    let kib: u64 = trimmed.parse().map_err(|e| {
        BenchError::RssUnavailable(format!("invalid ps rss output '{trimmed}': {e}"))
    })?;
    Ok(kib.saturating_mul(1024))
}

/// Read the current process's resident set size (RSS) in bytes.
///
/// Uses `/proc/self/statm` on Linux and `ps -o rss= -p <pid>` on macOS.
pub fn read_process_rss_bytes() -> Result<u64, BenchError> {
    #[cfg(target_os = "linux")]
    {
        const DEFAULT_PAGE_SIZE: u64 = 4096;
        let contents = std::fs::read_to_string("/proc/self/statm").map_err(|e| {
            BenchError::RssUnavailable(format!("failed to read /proc/self/statm: {e}"))
        })?;
        parse_proc_statm_rss_bytes(&contents, DEFAULT_PAGE_SIZE)
    }

    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .map_err(|e| BenchError::RssUnavailable(format!("failed to execute ps: {e}")))?;
        if !out.status.success() {
            return Err(BenchError::RssUnavailable(format!(
                "ps exited with status {}",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_ps_rss_kib(&stdout)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(BenchError::RssUnavailable(
            "RSS reader is only supported on Linux and macOS".into(),
        ))
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_statm_rss_bytes() {
        let bytes =
            parse_proc_statm_rss_bytes("12345 1024 512 100 0 800 0\n", 4096).expect("valid statm");
        assert_eq!(bytes, 1024 * 4096);
    }

    #[test]
    fn parses_macos_ps_rss_kib() {
        let bytes = parse_ps_rss_kib("  16384 \n").expect("valid ps output");
        assert_eq!(bytes, 16384 * 1024);
    }

    #[test]
    fn reads_current_process_rss_nonzero() {
        let rss = read_process_rss_bytes().expect("RSS should be readable on Linux/macOS");
        assert!(rss > 0, "expected non-zero RSS, got {rss}");
    }

    #[test]
    fn binary_size_budget_check_passes_and_fails_accurately() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("loadbench-size-test-{}.bin", std::process::id()));
        std::fs::write(&path, vec![0u8; 4096]).expect("write temp file");

        let ok = enforce_binary_size_budget(&path, &BinarySizeBudget::new("test-ok", 4096))
            .expect("exact budget should pass");
        assert!(ok.within_budget);
        assert_eq!(ok.actual_bytes, 4096);

        let err = enforce_binary_size_budget(&path, &BinarySizeBudget::new("test-small", 1024))
            .expect_err("over-budget file must fail");
        assert!(matches!(
            err,
            BenchError::BinarySizeBudgetExceeded {
                actual_bytes: 4096,
                max_bytes: 1024,
                ..
            }
        ));

        let _ = std::fs::remove_file(&path);
    }
}
