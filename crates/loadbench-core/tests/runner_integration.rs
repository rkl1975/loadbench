//! Local mock-server integration tests for ScenarioRunner, lifecycle (setup/teardown/auth/SIGINT),
//! bounded redacted error ring, --dry-run, and --smoke (Issue #35).

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::net::TcpListener;

use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, REDACTED, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};

#[derive(Default)]
struct MockState {
    setup_hits: AtomicUsize,
    auth_hits: AtomicUsize,
    teardown_hits: AtomicUsize,
    teardown_delay: Mutex<Duration>,
    scenario_a_hits: AtomicUsize,
    scenario_b_hits: AtomicUsize,
    step2_hits: AtomicUsize,
    seen_tokens: Mutex<Vec<String>>,
    cookies_by_vu: Mutex<HashMap<String, HashSet<String>>>,
    total_hits: AtomicUsize,
}

async fn start_mock_server(state: Arc<MockState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let io = hyper_util_compat_io(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    async move { handle_request(req, state).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    addr
}

// Minimal tokio AsyncRead/AsyncWrite -> hyper::rt::{Read, Write} adapter.
struct TokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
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

fn hyper_util_compat_io<T>(io: T) -> TokioIo<T> {
    TokioIo(io)
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<MockState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    state.total_hits.fetch_add(1, Ordering::SeqCst);
    let path = req.uri().path().to_string();

    if path == "/setup" {
        state.setup_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"setup_id":"setup_secret_val_123"}"#,
            )))
            .unwrap());
    }

    if path == "/auth" {
        let n = state.auth_hits.fetch_add(1, Ordering::SeqCst) + 1;
        let body = format!(r#"{{"access_token":"auth_tok_gen_{n}_secret"}}"#);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }

    if path == "/teardown" {
        let delay = *state.teardown_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        state.teardown_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap());
    }

    if path == "/work" {
        if let Some(auth) = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
        {
            state.seen_tokens.lock().unwrap().push(auth.to_string());
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap());
    }

    if path == "/a" {
        state.scenario_a_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap());
    }

    if path == "/b" {
        state.scenario_b_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap());
    }

    if let Some(vu_tag) = path.strip_prefix("/login/") {
        let cookie_val = format!("sid=cookie_for_{vu_tag}; Path=/");
        let body = format!(r#"{{"step_token":"step_tok_{vu_tag}_secret"}}"#);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Set-Cookie", cookie_val)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }

    if let Some(vu_tag) = path.strip_prefix("/profile/") {
        let cookie = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        state
            .cookies_by_vu
            .lock()
            .unwrap()
            .entry(vu_tag.to_string())
            .or_default()
            .insert(cookie);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(b"{\"profile\":true}")))
            .unwrap());
    }

    if path == "/extract-fail" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(b"{\"other\":1}")))
            .unwrap());
    }

    if path == "/step2" {
        state.step2_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap());
    }

    if path == "/bearer-extract" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Authorization", "Bearer bare_tok_from_hdr_9876")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap());
    }

    if path == "/fail" {
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("Set-Cookie", "session=resp_cookie_secret_999")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"error":"invalid token","leaked":"extracted_secret_val_888"}"#,
            )))
            .unwrap());
    }

    if path == "/opaque-secret" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"opaqueBlob":"http_opaque_secret_112233"}"#,
            )))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::new()))
        .unwrap())
}

async fn build_runner(yaml: &str, ring_cap: usize) -> ScenarioRunner {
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

#[tokio::test]
async fn weighted_scenarios_extract_chaining_and_per_vu_cookie_isolation() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "w"
    executor: "constant-vus"
    vus: 2
    duration: "250ms"
scenarios:
  - name: "heavy"
    weight: 90
    steps:
      - get: "/a"
  - name: "light"
    weight: 10
    steps:
      - get: "/b"
"#
    );

    let runner = build_runner(&yaml, 16).await;
    let summary = runner.run(false).await.expect("run");
    assert!(summary.http_reqs_total > 10);
    let a = state.scenario_a_hits.load(Ordering::SeqCst);
    let b = state.scenario_b_hits.load(Ordering::SeqCst);
    assert!(a > b, "expected weight 90 ({a}) > weight 10 ({b})");

    // Per-VU cookie isolation with 2 VUs hitting /login/user -> /profile/user
    // Using a CSV feeder with per_vu or 2 VUs with distinct cookies via /login/{{vu}}
    let state2 = Arc::new(MockState::default());
    let addr2 = start_mock_server(Arc::clone(&state2)).await;
    let csv_path = std::env::temp_dir().join("lb_s2_4_vu_cookies.csv");
    std::fs::write(&csv_path, "tag\nalpha\nbeta\n").unwrap();

    let yaml2 = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr2}"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
    on_exhausted: "wrap"
phases:
  - name: "cookies"
    executor: "constant-vus"
    vus: 2
    duration: "150ms"
scenarios:
  - name: "session"
    steps:
      - get: "/login/{{{{users.tag}}}}"
        extract:
          tok: "$.step_token"
      - get: "/profile/{{{{users.tag}}}}"
        headers:
          Authorization: "Bearer {{{{tok}}}}"
        think_time: "uniform(1ms, 5ms)"
"#,
        csv_path.display()
    );

    let runner2 = build_runner(&yaml2, 16).await;
    let summary2 = runner2.run(false).await.expect("run2");
    assert_eq!(summary2.http_req_failed, 0);

    let map = state2.cookies_by_vu.lock().unwrap();
    if let Some(alpha_cookies) = map.get("alpha") {
        assert!(alpha_cookies.iter().all(|c| !c.contains("cookie_for_beta")));
    }
    if let Some(beta_cookies) = map.get("beta") {
        assert!(beta_cookies.iter().all(|c| !c.contains("cookie_for_alpha")));
    }
    let _ = std::fs::remove_file(csv_path);
}

#[tokio::test]
async fn on_extract_failure_abort_iteration_skips_step2() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "abort_iter"
    on_extract_failure: "abort_iteration"
    steps:
      - get: "/extract-fail"
        extract:
          missing_id: "$.nonexistent"
      - get: "/step2"
"#
    );

    let runner = build_runner(&yaml, 16).await;
    let summary = runner.run(false).await.expect("run");
    assert!(summary.extract_failures_total > 0);
    assert_eq!(state.step2_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn setup_auth_refresh_and_teardown_lifecycle_and_sigint() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  graceful_stop: "500ms"
setup:
  - get: "/setup"
    extract:
      setup_id:
        path: "$.setup_id"
        secret: true
auth:
  refresh_interval: "80ms"
  step:
    get: "/auth"
    extract:
      access_token:
        path: "$.access_token"
        secret: true
teardown:
  - get: "/teardown"
phases:
  - name: "load"
    executor: "constant-vus"
    vus: 1
    duration: "260ms"
scenarios:
  - name: "work"
    steps:
      - get: "/work"
        headers:
          Authorization: "Bearer {{{{access_token}}}}"
          X-Setup: "{{{{setup_id}}}}"
        think_time: "20ms"
"#
    );

    let runner = build_runner(&yaml, 16).await;
    let summary = runner.run(false).await.expect("run");

    assert_eq!(state.setup_hits.load(Ordering::SeqCst), 1);
    assert!(
        state.auth_hits.load(Ordering::SeqCst) >= 2,
        "auth should refresh in background"
    );
    assert_eq!(state.teardown_hits.load(Ordering::SeqCst), 1);
    assert_eq!(summary.teardown.succeeded_steps, 1);

    let tokens: HashSet<String> = state.seen_tokens.lock().unwrap().iter().cloned().collect();
    assert!(
        tokens.len() >= 2,
        "expected multiple refreshed tokens, got {tokens:?}"
    );

    // Now test graceful_stop bounding a slow teardown + second SIGINT hard-stop.
    let state_slow = Arc::new(MockState::default());
    *state_slow.teardown_delay.lock().unwrap() = Duration::from_secs(5);
    let addr_slow = start_mock_server(Arc::clone(&state_slow)).await;

    let yaml_slow = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr_slow}"
timeouts:
  graceful_stop: "80ms"
teardown:
  - get: "/teardown"
phases:
  - name: "load"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "work"
    steps:
      - get: "/work"
"#
    );

    let runner_slow = build_runner(&yaml_slow, 8).await;
    let summary_slow = runner_slow.run(false).await.expect("run slow");
    assert!(summary_slow.teardown.timed_out);
    assert_eq!(state_slow.teardown_hits.load(Ordering::SeqCst), 0);

    // Test 1st SIGINT -> graceful stop, 2nd SIGINT -> immediate hard-stop.
    let state_sig = Arc::new(MockState::default());
    *state_sig.teardown_delay.lock().unwrap() = Duration::from_secs(5);
    let addr_sig = start_mock_server(Arc::clone(&state_sig)).await;
    let yaml_sig = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr_sig}"
timeouts:
  graceful_stop: "5s"
teardown:
  - get: "/teardown"
phases:
  - name: "load"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "work"
    steps:
      - get: "/work"
        think_time: "50ms"
"#
    );

    let runner_sig = Arc::new(build_runner(&yaml_sig, 8).await);
    let sig = Arc::clone(runner_sig.shutdown_signal());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(sig.handle_sigint(), 1);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(sig.handle_sigint(), 2);
    });
    let summary_sig = runner_sig.run(false).await.expect("run sigint");
    assert!(summary_sig.aborted_by_sigint);
    assert!(summary_sig.teardown.hard_aborted);
}

#[tokio::test]
async fn dry_run_sends_zero_traffic_and_smoke_prints_redacted_trace() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let csv_path = std::env::temp_dir().join("lb_s2_4_dry_run.csv");
    std::fs::write(&csv_path, "id,secret_col\n42,my_super_secret_col\n").unwrap();

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
feeders:
  items:
    path: "{}"
    mode: "shared"
    sensitive_columns: ["secret_col"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "smoke_sc"
    steps:
      - get: "/work?api_key=query_secret_12345&id={{{{items.id}}}}"
        headers:
          Authorization: "Bearer header_secret_12345"
"#,
        csv_path.display()
    );

    let runner = build_runner(&yaml, 8).await;

    let dry = runner.dry_run().await.expect("dry_run");
    assert_eq!(
        state.total_hits.load(Ordering::SeqCst),
        0,
        "dry_run must send zero traffic"
    );
    assert!(dry.rendered_preview_urls[0].contains("id=42"));
    assert!(!dry.rendered_preview_urls[0].contains("query_secret_12345"));

    let smoke = runner.run_smoke().await.expect("smoke");
    assert!(smoke.passed);
    assert_eq!(state.total_hits.load(Ordering::SeqCst), 1);
    let trace_json = serde_json::to_string(&smoke).unwrap();
    assert!(!trace_json.contains("header_secret_12345"));
    assert!(!trace_json.contains("query_secret_12345"));
    assert!(trace_json.contains(REDACTED));

    let _ = std::fs::remove_file(csv_path);
}

#[tokio::test]
async fn error_ring_is_bounded_and_redacted_and_abort_on_trips() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
safety:
  abort_on:
    error_rate: 0.5
    window: "10s"
    min_samples: 5
phases:
  - name: "fail_phase"
    executor: "constant-vus"
    vus: 1
    duration: "2s"
scenarios:
  - name: "failing"
    steps:
      - get: "/fail?token=url_token_secret_777"
        headers:
          Authorization: "Bearer auth_header_secret_777"
"#,
    );

    let runner = build_runner(&yaml, 3).await;
    let details = runner.run_with_details(false).await.expect("run");
    let summary = details.summary;

    assert!(summary.aborted_by_circuit_breaker);
    assert!(
        !summary.aborted_by_sigint,
        "abort_on circuit breaker must not set aborted_by_sigint=true"
    );
    assert!(details.service_latency.samples > 0);
    assert!(details.service_latency.min_ms > 0.0);
    assert!(details.service_latency.max_ms >= details.service_latency.min_ms);
    assert!(details.scenario_stats.contains_key("failing"));
    assert!(
        summary.errors.len() <= 3,
        "error ring must be strictly bounded to 3"
    );
    let json = serde_json::to_string(&summary.errors).unwrap();
    assert!(!json.contains("url_token_secret_777"));
    assert!(!json.contains("auth_header_secret_777"));
    assert!(!json.contains("resp_cookie_secret_999"));
    assert!(json.contains(REDACTED));
}

#[tokio::test]
async fn http_secret_extract_redacted_in_error_ring_on_same_step_check_failure_and_no_double_count()
{
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml_check_fail = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s_http_secret"
    steps:
      - name: "get_secret"
        get: "/opaque-secret"
        extract:
          opaque:
            path: "$.opaqueBlob"
            secret: true
        checks:
          - status: 201
"#
    );

    let runner1 = build_runner(&yaml_check_fail, 16).await;
    let summary1 = runner1.run(false).await.expect("run");
    assert!(summary1.http_reqs_total > 0);
    assert_eq!(summary1.http_req_failed, summary1.http_reqs_total);
    assert_eq!(summary1.check_failures_total, summary1.http_reqs_total);
    assert_eq!(summary1.extract_failures_total, 0);
    assert!(!summary1.errors.is_empty());
    let first_snippet = summary1.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !first_snippet.contains("http_opaque_secret_112233"),
        "raw secret leaked in HTTP response_body_snippet: {first_snippet}"
    );
    assert!(first_snippet.contains(REDACTED));

    let yaml_both_fail = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s_http_both"
    steps:
      - name: "get_secret_both"
        get: "/opaque-secret"
        extract:
          opaque:
            path: "$.opaqueBlob"
            secret: true
          missing_field: "$.doesNotExist"
        checks:
          - status: 201
"#
    );

    let runner2 = build_runner(&yaml_both_fail, 16).await;
    let summary2 = runner2.run(false).await.expect("run");
    assert!(summary2.http_reqs_total > 0);
    assert_eq!(summary2.check_failures_total, summary2.http_reqs_total);
    assert_eq!(summary2.extract_failures_total, summary2.http_reqs_total);
    assert_eq!(
        summary2.http_req_failed, summary2.http_reqs_total,
        "HTTP http_req_failed must not double-count when both check and extract fail"
    );
    assert!(!summary2.errors.is_empty());
    for err in &summary2.errors {
        let snip = err.response_body_snippet.as_deref().unwrap_or("");
        assert!(!snip.contains("http_opaque_secret_112233"));
        assert!(snip.contains(REDACTED));
    }
}

#[tokio::test]
async fn extracted_bearer_header_taints_bare_credential_in_error_ring() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s_bearer"
    steps:
      - name: "get_hdr"
        get: "/bearer-extract"
        extract:
          opaque_hdr:
            header: "authorization"
            secret: true
      - name: "fail_with_raw"
        get: "/fail?leak={{{{opaque_hdr}}}}"
        checks:
          - status: 200
"#
    );

    let runner = build_runner(&yaml, 16).await;
    let summary = runner.run(false).await.expect("run");
    assert!(!summary.errors.is_empty());
    let serialized = serde_json::to_string(&summary.errors).unwrap();
    assert!(
        !serialized.contains("bare_tok_from_hdr_9876"),
        "bare credential leaked in error ring: {serialized}"
    );
    assert!(serialized.contains(REDACTED), "{serialized}");
}

#[tokio::test]
async fn run_smoke_skips_weight_zero_scenario_when_positive_weight_exists() {
    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "disabled_first"
    weight: 0
    steps:
      - get: "/a"
  - name: "active_second"
    weight: 1
    steps:
      - get: "/b"
"#
    );

    let runner = build_runner(&yaml, 8).await;
    let smoke = runner.run_smoke().await.expect("run_smoke");
    assert!(smoke.passed);
    assert_eq!(state.scenario_a_hits.load(Ordering::SeqCst), 0);
    assert_eq!(state.scenario_b_hits.load(Ordering::SeqCst), 1);
    assert_eq!(smoke.steps[0].scenario, "active_second");
}

#[tokio::test]
async fn allow_hosts_is_enforced_for_spec_target_and_full_url_steps_when_ssrf_policy_is_none() {
    use loadbench_core::config::ConfigError;
    use loadbench_core::engine::RunnerError;

    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // Probe 2A: disallowed spec.target rejected by validate_str_with_env AND by ScenarioRunner::new(..., ssrf_policy: None).
    let yaml_a = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - get: "/a"
"#
    );
    let yaml_a_with_allow = yaml_a.replace(
        "phases:",
        "safety:\n  allow_hosts: [\"allowed.example.com\"]\nphases:",
    );
    assert!(matches!(
        validate_str_with_env(&yaml_a_with_allow, &ProcessEnv, EnvOptions::default()),
        Err(ConfigError::SemanticValidation { ref instance_path, .. }) if instance_path == "/target"
    ));

    let spec_a = validate_str_with_env(&yaml_a, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_allowed = OperatorPolicy {
        allow_hosts: Some(vec!["allowed.example.com".to_string()]),
        ..Default::default()
    };
    let eff_a = op_allowed.intersect(&spec_a.safety);
    let err_a = match ScenarioRunner::new(
        spec_a,
        eff_a,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::clone(&dns),
        8,
    )
    .await
    {
        Ok(_) => panic!("disallowed spec.target must fail with ssrf_policy: None"),
        Err(e) => e,
    };
    assert!(
        matches!(
            err_a,
            RunnerError::Config(ConfigError::SemanticValidation { ref instance_path, .. })
                if instance_path == "/target"
        ),
        "{err_a:?}"
    );

    // Probe 2B: disallowed full-URL step path in mixed spec rejected by validate_str_with_env AND ScenarioRunner::new(..., ssrf_policy: None).
    let yaml_b = format!(
        r#"
version: "1"
kind: "mixed"
target: "https://allowed.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - get: "http://{addr}/a"
"#
    );
    let yaml_b_with_allow = yaml_b.replace(
        "phases:",
        "safety:\n  allow_hosts: [\"allowed.example.com\"]\nphases:",
    );
    assert!(matches!(
        validate_str_with_env(&yaml_b_with_allow, &ProcessEnv, EnvOptions::default()),
        Err(ConfigError::SemanticValidation { ref instance_path, .. }) if instance_path == "/scenarios/0/steps/0/get"
    ));

    let spec_b = validate_str_with_env(&yaml_b, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let eff_b = op_allowed.intersect(&spec_b.safety);
    let err_b = match ScenarioRunner::new(
        spec_b,
        eff_b,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::clone(&dns),
        8,
    )
    .await
    {
        Ok(_) => panic!("disallowed full-URL get: must fail with ssrf_policy: None"),
        Err(e) => e,
    };
    assert!(
        matches!(
            err_b,
            RunnerError::Config(ConfigError::SemanticValidation { ref instance_path, .. })
                if instance_path == "/scenarios/0/steps/0/get"
        ),
        "{err_b:?}"
    );

    // Dynamic template full-URL resolved at runtime is still blocked by TransportPool when ssrf_policy: None.
    let spec_dyn = validate_str_with_env(
        r#"
version: "1"
kind: "http"
target: "https://allowed.example.com"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - get: "http://{{dyn_host}}/a"
"#,
        &ProcessEnv,
        EnvOptions::default(),
    )
    .unwrap()
    .spec
    .unwrap();
    let eff_dyn = OperatorPolicy::default().intersect(&spec_dyn.safety);
    let shared = loadbench_core::engine::new_shared_vars(std::collections::BTreeMap::from([(
        "dyn_host".to_string(),
        addr.to_string(),
    )]));
    let runner_dyn = ScenarioRunner::new_with_options(
        spec_dyn,
        eff_dyn,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::clone(&dns),
        8,
        loadbench_core::engine::RunnerOptions::default().with_shared_vars(shared),
    )
    .await
    .expect("templated host defers to dial-time check");
    let smoke_dyn = runner_dyn.run_smoke().await.expect("smoke");
    assert!(!smoke_dyn.passed);
    let err_msg = smoke_dyn.steps[0].error.as_deref().unwrap_or("");
    assert!(err_msg.contains("allow_hosts"), "{err_msg}");
    assert_eq!(state.total_hits.load(Ordering::SeqCst), 0);

    // Control: matching allow_hosts on loopback with ssrf_policy: None works when operator allows loopback.
    let spec_ok = validate_str_with_env(
        &format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
safety:
  allow_hosts: ["127.0.0.1"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - get: "/a"
"#
        ),
        &ProcessEnv,
        EnvOptions::default(),
    )
    .unwrap()
    .spec
    .unwrap();
    let op_ok = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff_ok = op_ok.intersect(&spec_ok.safety);
    let runner_ok = ScenarioRunner::new(
        spec_ok,
        eff_ok,
        None,
        Redactor::new(),
        TransportConfig::default(),
        dns,
        8,
    )
    .await
    .expect("matching allow_hosts on loopback with ssrf_policy: None and allow_loopback: true should succeed");
    let smoke_ok = runner_ok.run_smoke().await.expect("smoke ok");
    assert!(smoke_ok.passed);
    assert_eq!(state.scenario_a_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ssrf_none_with_allow_hosts_still_blocks_loopback_private_and_metadata_cidrs() {
    use std::net::{IpAddr, Ipv4Addr};

    use loadbench_core::engine::RunnerError;

    let state = Arc::new(MockState::default());
    let addr = start_mock_server(Arc::clone(&state)).await;
    let port = addr.port();
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::from([
            (
                "rebind-loopback.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            ),
            (
                "rebind-private.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            ),
            (
                "rebind-meta.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            ),
        ]),
    ));

    // Dial-time CIDR enforcement on TransportPool when ssrf_policy is None, OperatorPolicy is
    // default (all CIDRs denied), and allow_hosts explicitly permits the target host/IP.
    let cases = [
        (format!("http://{addr}"), "127.0.0.1", "loopback"),
        ("http://10.0.0.1".to_string(), "10.0.0.1", "private"),
        ("http://192.168.1.1".to_string(), "192.168.1.1", "private"),
        (
            "http://169.254.169.254".to_string(),
            "169.254.169.254",
            "metadata",
        ),
        (
            format!("http://rebind-loopback.test:{port}"),
            "rebind-loopback.test",
            "loopback",
        ),
        (
            "http://rebind-private.test".to_string(),
            "rebind-private.test",
            "private",
        ),
        (
            "http://rebind-meta.test".to_string(),
            "rebind-meta.test",
            "metadata",
        ),
    ];

    for (target_url, allow_host, expected_reason) in cases {
        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "{target_url}"
safety:
  allow_hosts: ["{allow_host}"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - get: "/a"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let eff = OperatorPolicy::default().intersect(&spec.safety);
        let runner = ScenarioRunner::new(
            spec,
            eff,
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            8,
        )
        .await
        .expect("spec.target passes pre-DNS allow_hosts; CIDR check runs at dial");

        let smoke = runner.run_smoke().await.expect("smoke runs");
        assert!(
            !smoke.passed,
            "target {target_url} must be blocked when OperatorPolicy denies {expected_reason}"
        );
        let err_msg = smoke.steps[0].error.as_deref().unwrap_or("");
        assert!(
            err_msg.contains("SSRF policy blocked"),
            "expected SSRF block for {target_url}, got: {err_msg}"
        );
        assert!(
            err_msg.to_ascii_lowercase().contains(expected_reason),
            "expected reason '{expected_reason}' for {target_url}, got: {err_msg}"
        );
    }

    assert_eq!(
        state.total_hits.load(Ordering::SeqCst),
        0,
        "mock server must receive zero TCP hits when loopback/private/metadata CIDRs are denied"
    );

    // Startup CIDR enforcement on mixed step.target via validate_step_targets when ssrf_policy is None.
    for (step_target, allow_host) in [
        (format!("http://{addr}"), "127.0.0.1"),
        ("http://10.0.0.1".to_string(), "10.0.0.1"),
        ("http://169.254.169.254".to_string(), "169.254.169.254"),
    ] {
        let mixed_yaml = format!(
            r#"
version: "1"
kind: "mixed"
target: "https://allowed.example.com"
safety:
  allow_hosts: ["allowed.example.com", "{allow_host}"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - target: "{step_target}"
        get: "/a"
"#
        );
        let spec = validate_str_with_env(&mixed_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let eff = OperatorPolicy::default().intersect(&spec.safety);
        let err = match ScenarioRunner::new(
            spec,
            eff,
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            8,
        )
        .await
        {
            Ok(_) => panic!("mixed step.target {step_target} must fail at startup"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                RunnerError::Config(loadbench_core::config::ConfigError::SemanticValidation {
                    ref instance_path,
                    ..
                }) if instance_path == "/scenarios/0/steps/0/target"
            ),
            "unexpected error for {step_target}: {err:?}"
        );
    }
    assert_eq!(state.total_hits.load(Ordering::SeqCst), 0);
}
