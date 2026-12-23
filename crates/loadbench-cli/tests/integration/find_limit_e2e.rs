//! `loadbench find-limit` E2E (#125, ADR-0013): a local hyper server whose `/work` endpoint is
//! guarded by `tokio::sync::Semaphore(N)` with a fixed service time `S` (excess requests queue),
//! so latency rises sharply above `N / S` requests per second. Also covers operator `max_rps`
//! clamping, `--max-probes`, operator `max_duration`, `failed_at_start`, and history persistence.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_report::{CapacityBottleneck, CapacityStopReason, RunReport};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Concurrency limit of the synthetic target.
const PERMITS: usize = 4;
/// Fixed service time per request while holding a permit.
const SERVICE_TIME: Duration = Duration::from_millis(20);
/// Theoretical capacity `N / S` = 4 / 0.020 s = 200 requests per second.
const EXPECTED_RPS: f64 = PERMITS as f64 / 0.020;
/// ADR-0013 accuracy band.
const BAND: f64 = 0.15;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "loadbench_find_limit_e2e_{label}_{}_{nanos}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.path.join(name);
        std::fs::write(&p, contents).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// Minimal tokio AsyncRead/AsyncWrite -> hyper::rt::{Read, Write} adapter.
struct TokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // SAFETY: `ReadBuf::uninit` only exposes the uninitialized tail to tokio, which reports
        // how many bytes it initialized; `advance(n)` marks exactly those bytes as filled.
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        unsafe {
            buf.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}

/// Start the synthetic target on a dedicated thread + runtime (independent of the CLI process).
/// `/work`: `Semaphore(PERMITS)` + `SERVICE_TIME`, queueing beyond `PERMITS`; `/fast`: 200 now;
/// `/fail`: 500 now.
fn spawn_target() -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("server runtime");
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            tx.send(listener.local_addr().expect("addr"))
                .expect("send addr");
            let permits = Arc::new(Semaphore::new(PERMITS));
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let permits = Arc::clone(&permits);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let permits = Arc::clone(&permits);
                        async move {
                            let status = match req.uri().path() {
                                "/work" => {
                                    let _permit = permits.acquire().await.expect("semaphore");
                                    tokio::time::sleep(SERVICE_TIME).await;
                                    StatusCode::OK
                                }
                                "/fail" => StatusCode::INTERNAL_SERVER_ERROR,
                                _ => StatusCode::OK,
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("response"),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(stream), svc)
                        .await;
                });
            }
        });
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("server address")
}

fn spec_yaml(addr: SocketAddr, path: &str, thresholds: &[&str]) -> String {
    let thresholds: String = thresholds
        .iter()
        .map(|t| format!("  - \"{t}\"\n"))
        .collect();
    format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://{addr}\"\ntimeouts:\n  request: \"5s\"\n  graceful_stop: \"2s\"\nphases:\n  - name: \"placeholder\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nthresholds:\n{thresholds}scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"{path}\"\n"
    )
}

struct CliRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    elapsed: Duration,
}

fn find_limit(args: &[&str]) -> CliRun {
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .arg("find-limit")
        .args(args)
        .output()
        .expect("spawn loadbench");
    CliRun {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        elapsed: started.elapsed(),
    }
}

fn load_report(path: &Path, run: &CliRun) -> RunReport {
    RunReport::from_json_file(path).unwrap_or_else(|e| {
        panic!(
            "report {}: {e}\nstdout={}\nstderr={}",
            path.display(),
            run.stdout,
            run.stderr
        )
    })
}

#[test]
fn semaphore_target_converges_on_capacity_and_knee_within_band() {
    let addr = spawn_target();
    let dir = TempDir::new("knee");
    let spec = dir.write(
        "spec.yaml",
        &spec_yaml(
            addr,
            "/work",
            &[
                "http_req_duration{quantile:p99} < 100ms",
                "http_req_failed < 0.01",
            ],
        ),
    );
    let out = dir.path().join("report.json");
    let runs = dir.path().join("runs");
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--start-rate",
        "50",
        "--max-rate",
        "800",
        "--step-duration",
        "750ms",
        "--warmup",
        "100ms",
        "--cooldown",
        "100ms",
        "--precision",
        "0.08",
        "--max-probes",
        "14",
        "--max-total-duration",
        "90s",
        // The host running this suite is heavily loaded; relax only the dispatch-lag gate so
        // generator scheduling jitter cannot masquerade as the target's limit.
        "--max-dispatch-lag-ms",
        "250",
        "--output",
        out.to_str().unwrap(),
        "--runs-dir",
        runs.to_str().unwrap(),
        "--tag",
        "find-limit-e2e",
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );

    println!("{}", run.stdout);
    let report = load_report(&out, &run);
    let cap = report
        .capacity
        .clone()
        .expect("capacity embedded in RunReport");
    let ctx = format!("{cap:#?}\nstdout={}", run.stdout);
    assert_eq!(cap.stop_reason, CapacityStopReason::Converged, "{ctx}");
    let lo = EXPECTED_RPS * (1.0 - BAND);
    let hi = EXPECTED_RPS * (1.0 + BAND);
    assert!(
        (lo..=hi).contains(&cap.max_sustainable_rps),
        "max_sustainable_rps {} outside [{lo}, {hi}]\n{ctx}",
        cap.max_sustainable_rps
    );
    let knee = cap.knee_rps.expect("knee detected");
    assert!(
        (lo..=hi).contains(&knee),
        "knee_rps {knee} outside [{lo}, {hi}]\n{ctx}"
    );
    assert!(cap.knee_p99_ms.is_some_and(|p| p > 0.0), "{ctx}");
    assert_ne!(cap.bottleneck, CapacityBottleneck::Unknown, "{ctx}");
    assert!(cap.probes.len() >= 4, "{ctx}");
    assert!(cap.probes.iter().any(|p| !p.passed), "{ctx}");
    assert!(cap.probes.iter().all(|p| p.target_rps <= 800.0), "{ctx}");
    // The best passing probe is the max sustainable rate.
    assert!(
        cap.probes
            .iter()
            .any(|p| p.passed && p.target_rps == cap.max_sustainable_rps),
        "{ctx}"
    );
    // Open-loop probes populate dispatch lag in the report and generator health.
    assert!(
        cap.probes.iter().all(|p| p.dispatch_lag_p99_ms > 0.0),
        "{ctx}"
    );
    assert!(report.generator_health.dispatch_lag_p99_ms > 0.0);
    assert!(report.summary.http_reqs_total > 0);

    // Persisted to the run history and indexed with its tag.
    let redactor = loadbench_core::safety::Redactor::new();
    let store = loadbench_report::RunHistoryStore::open(&runs, &redactor).expect("open store");
    let entry = store
        .list_runs()
        .iter()
        .find(|r| r.run_id == report.run_id)
        .expect("run indexed");
    assert_eq!(entry.tags, vec!["find-limit-e2e".to_string()]);
    let stored = store
        .load_report(&report.run_id, &redactor)
        .expect("load stored report");
    assert_eq!(stored.capacity, report.capacity);
}

#[test]
fn every_probe_is_clamped_to_operator_max_rps() {
    let addr = spawn_target();
    let dir = TempDir::new("clamp");
    let spec = dir.write(
        "spec.yaml",
        &spec_yaml(addr, "/fast", &["http_req_failed < 0.01"]),
    );
    let out = dir.path().join("report.json");
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--max-rps",
        "60",
        "--start-rate",
        "20",
        "--max-rate",
        "1000",
        "--step-duration",
        "100ms",
        "--warmup",
        "0s",
        "--cooldown",
        "0s",
        "--max-dispatch-lag-ms",
        "250",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    let ctx = format!("{cap:#?}");
    assert_eq!(cap.policy_max_rps, Some(60), "{ctx}");
    assert!(cap.probes.iter().all(|p| p.target_rps <= 60.0), "{ctx}");
    let rates: Vec<f64> = cap.probes.iter().map(|p| p.target_rps).collect();
    // Loopback OS scheduling jitter can push probe 1 (40 rps) >5 ms above probe 0's sub-ms
    // baseline p99 and switch AIMD to additive (+25% = +10 rps); both trajectories are valid.
    assert_eq!(rates.first().copied(), Some(20.0), "{ctx}");
    assert_eq!(rates.last().copied(), Some(60.0), "{ctx}");
    assert!(
        rates.windows(2).all(|w| w[1] > w[0] && w[1] <= 60.0),
        "expected strictly increasing clamped ramp: {rates:?}\n{ctx}"
    );
    assert!(
        rates == vec![20.0, 40.0, 60.0] || rates == vec![20.0, 40.0, 50.0, 60.0],
        "unexpected AIMD trajectory to policy_max_rps=60: {rates:?}\n{ctx}"
    );
    assert_eq!(cap.stop_reason, CapacityStopReason::PolicyCeiling, "{ctx}");
    assert_eq!(cap.max_sustainable_rps, 60.0, "{ctx}");
    assert_eq!(cap.bottleneck, CapacityBottleneck::Unknown, "{ctx}");

    // A start rate above the operator ceiling is clamped down before the first probe.
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--max-rps",
        "30",
        "--start-rate",
        "500",
        "--max-rate",
        "1000",
        "--step-duration",
        "100ms",
        "--warmup",
        "0s",
        "--cooldown",
        "0s",
        "--max-dispatch-lag-ms",
        "250",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    assert_eq!(cap.probes.len(), 1, "{cap:#?}");
    assert_eq!(cap.probes[0].target_rps, 30.0);
    assert_eq!(cap.stop_reason, CapacityStopReason::PolicyCeiling);
}

#[test]
fn max_probes_and_operator_max_duration_stop_the_search() {
    let addr = spawn_target();
    let dir = TempDir::new("budget");
    let spec = dir.write(
        "spec.yaml",
        &spec_yaml(addr, "/fast", &["http_req_failed < 0.01"]),
    );
    let out = dir.path().join("report.json");

    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--start-rate",
        "20",
        "--max-rate",
        "1000",
        "--max-probes",
        "2",
        "--step-duration",
        "100ms",
        "--warmup",
        "0s",
        "--cooldown",
        "0s",
        "--max-dispatch-lag-ms",
        "250",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    assert_eq!(cap.stop_reason, CapacityStopReason::MaxProbes, "{cap:#?}");
    assert_eq!(cap.probes.len(), 2);
    assert_eq!(cap.max_sustainable_rps, 40.0);

    // Operator policy max_duration (3 s) narrows --max-total-duration (10 m): with a 500 ms
    // step, a 1 s overhead allowance, and this cooldown, one probe fits and a second would not.
    let policy = dir.write(
        "policy.yaml",
        "max_duration: 3\ncidrs:\n  allow_loopback: true\n",
    );
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--start-rate",
        "20",
        "--max-rate",
        "1000",
        "--step-duration",
        "500ms",
        "--warmup",
        "0s",
        "--cooldown",
        "1100ms",
        "--max-total-duration",
        "10m",
        "--max-dispatch-lag-ms",
        "250",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    assert_eq!(cap.stop_reason, CapacityStopReason::MaxDuration, "{cap:#?}");
    assert_eq!(cap.probes.len(), 1, "{cap:#?}");
    let probe_secs: f64 = cap.probes.iter().map(|p| p.duration_secs).sum();
    assert!(probe_secs <= 3.0, "{cap:#?}");
    assert!(run.elapsed < Duration::from_secs(20), "{:?}", run.elapsed);

    // A budget that cannot fit a single probe is a usage error (exit 3), with no traffic.
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--step-duration",
        "5s",
        "--warmup",
        "0s",
        "--max-total-duration",
        "3s",
    ]);
    assert_eq!(
        run.code,
        Some(3),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn failing_start_rate_exits_1_with_failed_at_start() {
    let addr = spawn_target();
    let dir = TempDir::new("start");
    let spec = dir.write(
        "spec.yaml",
        &spec_yaml(addr, "/fail", &["http_req_failed < 0.01"]),
    );
    let out = dir.path().join("report.json");
    let run = find_limit(&[
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--start-rate",
        "20",
        "--step-duration",
        "200ms",
        "--warmup",
        "0s",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(1),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    assert_eq!(cap.stop_reason, CapacityStopReason::FailedAtStart);
    assert_eq!(cap.bottleneck, CapacityBottleneck::TargetSlo);
    assert_eq!(cap.max_sustainable_rps, 0.0);
    assert_eq!(cap.probes.len(), 1);
    assert!(!cap.probes[0].passed);

    // Without --allow-loopback the SSRF policy denies every probe request, so even a healthy
    // endpoint fails at the start rate.
    let healthy = dir.write(
        "healthy.yaml",
        &spec_yaml(addr, "/fast", &["http_req_failed < 0.01"]),
    );
    let run = find_limit(&[
        healthy.to_str().unwrap(),
        "--start-rate",
        "20",
        "--step-duration",
        "200ms",
        "--warmup",
        "0s",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        run.code,
        Some(1),
        "stdout={}\nstderr={}",
        run.stdout,
        run.stderr
    );
    let cap = load_report(&out, &run).capacity.expect("capacity");
    assert_eq!(cap.stop_reason, CapacityStopReason::FailedAtStart);
    assert_eq!(cap.probes[0].error_rate, 1.0, "{cap:#?}");
}
