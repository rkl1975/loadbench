//! M8 #173: live `PacerControl` on a real `ScenarioRunner` — CO-safe pause/resume, rate override
//! (clamped to `EffectivePolicy.max_rps`, NaN/inf/<=0 rejected), shutdown while paused, and the
//! extended `LiveMetricsSnapshot` (per-step quantiles, redacted error tail, breaker margins).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::net::TcpListener;

use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{PacerControl, RateOverrideOutcome, ScenarioRunner};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};

/// Dummy credential used to prove headers never reach the live error tail.
const DUMMY_HEADER_SECRET: &str = "dummy-pacer-header-value-not-a-secret";

#[derive(Default)]
struct Hits {
    total: AtomicUsize,
}

async fn start_mock_server(hits: Arc<Hits>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move { handle(req, hits) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn handle(req: Request<Incoming>, hits: Arc<Hits>) -> Result<Response<Full<Bytes>>, Infallible> {
    hits.total.fetch_add(1, Ordering::SeqCst);
    let status = if req.uri().path() == "/fail" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    Ok(Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(b"ok")))
        .unwrap())
}

// Minimal tokio AsyncRead/AsyncWrite -> hyper::rt::{Read, Write} adapter.
struct TokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // SAFETY: `ReadBuf::uninit` only exposes the cursor's uninitialized tail, and we advance
        // the cursor by exactly the number of bytes tokio reports as filled.
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        // SAFETY: `n` bytes were just initialized by `poll_read`.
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

async fn build_runner(yaml: &str, ring_cap: usize, max_rps: Option<u64>) -> ScenarioRunner {
    let validated = validate_str_with_env(
        yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid yaml");
    let spec = validated.spec.expect("spec");
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        max_rps,
        ..Default::default()
    });
    let effective = op.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(vec![]),
        ..Default::default()
    };
    let transport_cfg = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(2),
            graceful_stop: spec.timeouts.graceful_stop_duration().unwrap(),
        },
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        transport_cfg,
        dns,
        ring_cap,
    )
    .await
    .expect("build runner")
}

fn hits_now(hits: &Hits) -> usize {
    hits.total.load(Ordering::SeqCst)
}

/// Counts requests the mock server receives over `window`.
async fn count_over(hits: &Hits, window: Duration) -> usize {
    let start = hits_now(hits);
    tokio::time::sleep(window).await;
    hits_now(hits) - start
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_loop_pause_resume_without_burst_and_rate_override() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "arrival"
    executor: "constant-arrival-rate"
    rate: 40
    duration: "3s"
    max_in_flight: 32
scenarios:
  - name: "s"
    steps:
      - name: "ok"
        get: "/ok"
"#
    );
    let runner = Arc::new(build_runner(&yaml, 16, Some(500)).await);
    assert_eq!(runner.pacer_control(), PacerControl::default());
    let mut control_rx = runner.subscribe_pacer_control();

    let run_handle = {
        let runner = Arc::clone(&runner);
        tokio::spawn(async move { runner.run(false).await })
    };

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(hits_now(&hits) > 5, "run must be dispatching before pause");

    // ---- pause: no dispatch ----
    assert!(runner.pause(), "first pause changes state");
    assert!(!runner.pause(), "second pause is a no-op");
    assert!(runner.is_paused());
    assert!(control_rx.has_changed().unwrap());
    assert!(control_rx.borrow_and_update().paused);

    tokio::time::sleep(Duration::from_millis(60)).await; // let in-flight requests settle
    let during_pause = count_over(&hits, Duration::from_millis(600)).await;
    assert!(
        during_pause <= 1,
        "paused runner must not dispatch (saw {during_pause} requests)"
    );

    let snap = runner.live_metrics();
    assert!(snap.paused);
    assert!(
        snap.paused_total_ms >= 600,
        "paused_total_ms={}",
        snap.paused_total_ms
    );
    assert!(snap.elapsed_ms >= 1_100, "elapsed_ms={}", snap.elapsed_ms);
    assert_eq!(snap.target_rps, Some(40.0));
    assert_eq!(snap.rate_override_rps, None);

    // ---- resume: no catch-up burst (~0.7 s of skipped arrivals would be ~28 extra) ----
    assert!(runner.resume());
    assert!(!runner.resume());
    assert!(!runner.is_paused());
    let after_resume = count_over(&hits, Duration::from_millis(500)).await;
    assert!(
        (10..=28).contains(&after_resume),
        "post-resume window must run at ~40 rps (expected ~20, saw {after_resume})"
    );
    assert!(!runner.live_metrics().paused);

    // ---- rate override validation ----
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -5.0] {
        let out = runner.set_rate_override(Some(bad));
        assert!(out.rejected, "{bad} must be rejected");
        assert_eq!(out.applied_rps, None);
        assert_eq!(
            runner.pacer_control().rate_override,
            None,
            "{bad} must not apply"
        );
    }
    let clamped = runner.set_rate_override(Some(10_000.0));
    assert_eq!(
        clamped,
        RateOverrideOutcome {
            requested_rps: Some(10_000.0),
            applied_rps: Some(500.0),
            clamped: true,
            rejected: false,
        }
    );
    assert_eq!(runner.pacer_control().rate_override, Some(500.0));

    // ---- override up: 100 rps ----
    let up = runner.set_rate_override(Some(100.0));
    assert!(!up.clamped && !up.rejected);
    assert_eq!(up.applied_rps, Some(100.0));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let at_100 = count_over(&hits, Duration::from_millis(500)).await;
    assert!(
        (35..=70).contains(&at_100),
        "override 100 rps over 0.5 s expected ~50, saw {at_100}"
    );
    let snap = runner.live_metrics();
    assert_eq!(snap.rate_override_rps, Some(100.0));
    assert_eq!(snap.target_rps, Some(100.0));

    // ---- override down: 8 rps ----
    runner.set_rate_override(Some(8.0));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let at_8 = count_over(&hits, Duration::from_millis(500)).await;
    assert!(
        at_8 <= 9,
        "override 8 rps over 0.5 s expected ~4, saw {at_8}"
    );

    // ---- clear override ----
    assert_eq!(
        runner.set_rate_override(None),
        RateOverrideOutcome::default()
    );
    assert_eq!(runner.pacer_control().rate_override, None);

    let summary = tokio::time::timeout(Duration::from_secs(10), run_handle)
        .await
        .expect("run completes")
        .expect("join")
        .expect("run ok");
    assert!(summary.completed_iterations > 0);
    assert_eq!(summary.dropped_iterations, 0);

    let snap = runner.live_metrics();
    assert!(!snap.paused);
    assert!(snap.paused_total_ms >= 600);
    assert_eq!(snap.target_rps, None, "no phase running after completion");
    assert_eq!(snap.steps.len(), 1);
    assert_eq!(snap.steps[0].scenario, "s");
    assert!(snap.steps[0].count > 0);
    assert_eq!(snap.steps[0].errors, 0);
    assert!(snap.steps[0].p99_ms >= snap.steps[0].p50_ms);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_while_paused_completes_open_and_closed_loop() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    for phase in [
        "executor: \"constant-arrival-rate\"\n    rate: 20\n    duration: \"30s\"\n    max_in_flight: 4",
        "executor: \"constant-vus\"\n    vus: 2\n    duration: \"30s\"",
    ] {
        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  graceful_stop: "200ms"
phases:
  - name: "long"
    {phase}
scenarios:
  - name: "s"
    steps:
      - name: "ok"
        get: "/ok"
"#
        );
        let runner = Arc::new(build_runner(&yaml, 8, None).await);
        let run_handle = {
            let runner = Arc::clone(&runner);
            tokio::spawn(async move { runner.run(false).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(runner.pause());
        tokio::time::sleep(Duration::from_millis(200)).await;

        let t0 = Instant::now();
        runner.shutdown_signal().trigger_graceful_stop();
        let summary = tokio::time::timeout(Duration::from_secs(5), run_handle)
            .await
            .expect("shutdown while paused must complete the run")
            .expect("join")
            .expect("run ok");
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "stop while paused took {:?}",
            t0.elapsed()
        );
        assert!(runner.is_paused(), "pause state is left untouched by stop");
        assert!(summary.completed_iterations > 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_loop_pause_blocks_new_iterations() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "vus"
    executor: "constant-vus"
    vus: 2
    duration: "1500ms"
scenarios:
  - name: "s"
    steps:
      - name: "ok"
        get: "/ok"
"#
    );
    let runner = Arc::new(build_runner(&yaml, 8, None).await);
    let run_handle = {
        let runner = Arc::clone(&runner);
        tokio::spawn(async move { runner.run(false).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(runner.pause());
    tokio::time::sleep(Duration::from_millis(60)).await;
    let during_pause = count_over(&hits, Duration::from_millis(600)).await;
    assert!(
        during_pause <= 2,
        "paused VUs must not start iterations (saw {during_pause})"
    );
    runner.resume();
    let after = count_over(&hits, Duration::from_millis(200)).await;
    assert!(after > 0, "VUs resume after pause");
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(10), run_handle)
        .await
        .expect("run completes")
        .expect("join")
        .expect("run ok");
    // Phase end shifted by the ~0.66 s pause: ~1.5 s total minus ~1.16 s already elapsed.
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "phase end must be shifted by the paused duration (remaining {:?})",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_error_tail_is_capped_redacted_and_breaker_margins_populated() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
safety:
  abort_on:
    error_rate: 0.9
    window: "10s"
    min_samples: 5
thresholds:
  - "http_req_failed < 0.1"
  - "http_req_duration{{quantile:p95}} < 5s"
phases:
  - name: "vus"
    executor: "constant-vus"
    vus: 2
    duration: "800ms"
scenarios:
  - name: "mixed"
    steps:
      - name: "good"
        get: "/ok"
      - name: "bad"
        get: "/fail"
        headers:
          Authorization: "Bearer {DUMMY_HEADER_SECRET}"
"#
    );
    let runner = build_runner(&yaml, 100, None).await;
    runner.run(false).await.expect("run ok");

    let snap = runner.live_metrics();
    assert!(snap.elapsed_ms >= 800, "elapsed_ms={}", snap.elapsed_ms);
    assert!(!snap.paused);
    assert_eq!(snap.paused_total_ms, 0);
    assert_eq!(
        snap.target_rps, None,
        "closed-loop has no target arrival rate"
    );

    // Error tail: capped at 20, newest entries, no headers / bodies.
    assert!(
        snap.http_req_failed > 20,
        "need >20 failures to exercise the cap"
    );
    assert_eq!(snap.recent_errors.len(), 20);
    for e in &snap.recent_errors {
        assert_eq!(e.scenario, "mixed");
        assert_eq!(e.status, Some(500));
        assert!(e.timestamp_ms > 0);
    }
    let tail_json = serde_json::to_string(&snap.recent_errors).unwrap();
    assert!(!tail_json.contains(DUMMY_HEADER_SECRET));
    assert!(!tail_json.contains("request_headers"));
    assert!(!tail_json.contains("body"));

    // Per-step quantiles.
    assert_eq!(snap.steps.len(), 2, "steps: {:?}", snap.steps);
    let bad = snap
        .steps
        .iter()
        .find(|s| s.errors > 0)
        .expect("failing step");
    assert_eq!(bad.errors, bad.count);
    let good = snap.steps.iter().find(|s| s.errors == 0).expect("ok step");
    assert!(good.count > 0);

    // Breaker / threshold margins.
    let by_name = |n: &str| {
        snap.breaker_margins
            .iter()
            .find(|m| m.name == n)
            .unwrap_or_else(|| panic!("missing margin {n}: {:?}", snap.breaker_margins))
            .clone()
    };
    let abort = by_name("abort_on.error_rate");
    assert!((abort.limit - 0.9).abs() < 1e-9);
    assert!(
        (abort.current - 0.5).abs() < 0.1,
        "current={}",
        abort.current
    );
    assert!(abort.margin > 0.0 && !abort.tripped);

    let failed = by_name("http_req_failed < 0.1");
    assert!(failed.tripped);
    assert!(failed.margin < 0.0);

    let dur = by_name("http_req_duration{quantile:p95} < 5s");
    assert!((dur.limit - 5_000.0).abs() < 1e-6);
    assert!(!dur.tripped && dur.margin > 0.0);

    // JSON round-trip keeps the new fields (all `#[serde(default)]`).
    let json = serde_json::to_string(&snap).unwrap();
    let back: loadbench_core::engine::LiveMetricsSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(back.recent_errors, snap.recent_errors);
    assert_eq!(back.breaker_margins, snap.breaker_margins);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_loop_resume_under_rate_override_has_no_burst() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  graceful_stop: "200ms"
phases:
  - name: "vus"
    executor: "constant-vus"
    vus: 10
    duration: "4s"
scenarios:
  - name: "s"
    steps:
      - name: "ok"
        get: "/ok"
"#
    );
    let runner = Arc::new(build_runner(&yaml, 8, None).await);
    let run_handle = {
        let runner = Arc::clone(&runner);
        tokio::spawn(async move { runner.run(false).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!runner.set_rate_override(Some(1.0)).rejected);
    // Let the 10 VUs reserve start slots ~1 s apart.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(runner.pause());
    tokio::time::sleep(Duration::from_millis(400)).await;
    let before = hits_now(&hits);
    assert!(runner.resume());
    let burst = count_over(&hits, Duration::from_millis(100)).await;
    assert!(
        burst <= 2,
        "at 1 rps at most ~1 VU may start right after resume (saw {burst}, before={before})"
    );
    runner.shutdown_signal().trigger_graceful_stop();
    tokio::time::timeout(Duration::from_secs(5), run_handle)
        .await
        .expect("run completes")
        .expect("join")
        .expect("run ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiny_rate_overrides_are_rejected_and_minimum_runs_without_panic() {
    let hits = Arc::new(Hits::default());
    let addr = start_mock_server(Arc::clone(&hits)).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  graceful_stop: "200ms"
phases:
  - name: "vus"
    executor: "constant-vus"
    vus: 2
    duration: "800ms"
scenarios:
  - name: "s"
    steps:
      - name: "ok"
        get: "/ok"
"#
    );
    let runner = Arc::new(build_runner(&yaml, 8, None).await);
    for tiny in [1e-30, f64::MIN_POSITIVE, 1e-300, 0.000_5] {
        let out = runner.set_rate_override(Some(tiny));
        assert!(out.rejected, "{tiny} must be rejected");
        assert_eq!(runner.pacer_control().rate_override, None);
    }
    let min = loadbench_core::engine::pacer::MIN_RATE_OVERRIDE_RPS;
    let out = runner.set_rate_override(Some(min));
    assert!(!out.rejected);
    assert_eq!(out.applied_rps, Some(min));
    // A run at the minimum override must not panic in slot arithmetic.
    let summary = tokio::time::timeout(Duration::from_secs(10), runner.run(false))
        .await
        .expect("run completes")
        .expect("run ok");
    assert!(summary.completed_iterations <= 2);
}
