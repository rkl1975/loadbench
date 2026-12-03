//! `loadbench replay` end-to-end tests (ADR-0013, M7 #131/#132/#133).
//!
//! Fully offline: a local hyper mock server records exactly what it receives, and every
//! credential in the fixtures is a low-entropy dummy (`dummy-token-for-tests`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use serde_json::Value;
use tokio::net::TcpListener;

const TRACE_SECS: f64 = 2.5;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_replay_e2e_{label}_{}_{nanos}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create TempDir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        std::fs::write(&p, contents).expect("write file");
        p
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/replay")
        .join(name)
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    /// Request target as received: path and query.
    target: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Mock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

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

/// Start a recording hyper mock server on `127.0.0.1:0` in a background thread.
fn spawn_mock() -> Mock {
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("mock runtime");
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
            addr_tx
                .send(listener.local_addr().expect("mock addr"))
                .expect("send addr");
            while let Ok((stream, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let log = Arc::clone(&log);
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            let headers: Vec<(String, String)> = parts
                                .headers
                                .iter()
                                .map(|(n, v)| {
                                    (
                                        n.as_str().to_string(),
                                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                                    )
                                })
                                .collect();
                            let host = headers
                                .iter()
                                .find(|(n, _)| n == "host")
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default();
                            log.lock().unwrap().push(Seen {
                                method: parts.method.to_string(),
                                target: parts
                                    .uri
                                    .path_and_query()
                                    .map(ToString::to_string)
                                    .unwrap_or_default(),
                                host,
                                headers,
                                body,
                            });
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(bytes::Bytes::from_static(b"ok")))
                                    .unwrap(),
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
    let addr = addr_rx.recv().expect("mock address");
    Mock { addr, seen }
}

struct Cli {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    wall_secs: f64,
}

fn run_cli(args: &[&str]) -> Cli {
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(args)
        .output()
        .expect("spawn loadbench binary");
    Cli {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        wall_secs: started.elapsed().as_secs_f64(),
    }
}

fn read_report(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("report written")).expect("report json")
}

fn metric(report: &Value, name: &str) -> u64 {
    report["summary"]["metrics"][name]["samples"]
        .as_u64()
        .unwrap_or_else(|| panic!("metric {name} missing in {report}"))
}

fn assert_no_secrets(seen: &[Seen]) {
    for req in seen {
        let blob = format!("{} {:?}", req.target, req.headers);
        assert!(
            !blob.contains("dummy-token-for-tests") && !blob.contains("dummy-sig-for-tests"),
            "credential leaked to the mock: {blob}"
        );
        assert!(!blob.contains("dummy-session-for-tests"), "{blob}");
    }
}

/// Common flags for replaying a fixture against the loopback mock.
fn base_args<'a>(trace: &'a str, target: &'a str, out: &'a str) -> Vec<&'a str> {
    vec![
        "replay",
        trace,
        "--target",
        target,
        "--allow-loopback",
        "--output",
        out,
    ]
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn speed_2x_completes_within_band_of_recorded_duration() {
    let mock = spawn_mock();
    let tmp = TempDir::new("speed");
    let out = tmp.join("report.json");
    let trace = fixture("trace.har");
    let (trace, target, out_s) = (
        trace.to_str().unwrap(),
        mock.base(),
        out.to_str().unwrap().to_string(),
    );
    let mut args = base_args(trace, &target, &out_s);
    args.extend(["--speed", "2.0"]);

    let cli = run_cli(&args);
    assert_eq!(
        cli.code,
        Some(0),
        "stderr={}\nstdout={}",
        cli.stderr,
        cli.stdout
    );

    let report = read_report(&out);
    let duration = report["duration_secs"].as_f64().unwrap();
    let recorded = report["summary"]["metrics"]["replay_trace_duration"]["mean"]
        .as_f64()
        .unwrap();
    assert!((recorded - TRACE_SECS).abs() < 1e-6, "recorded={recorded}");
    assert!(
        (0.4 * TRACE_SECS..=0.75 * TRACE_SECS).contains(&duration),
        "speed 2.0 run took {duration:.3}s; expected within [{:.2}, {:.2}]s of the {TRACE_SECS}s trace",
        0.4 * TRACE_SECS,
        0.75 * TRACE_SECS
    );
    assert!(
        cli.wall_secs < 0.75 * TRACE_SECS + 4.0,
        "wall={}",
        cli.wall_secs
    );
    // 4 GETs sent, POST and DELETE skipped by default.
    assert_eq!(mock.requests().len(), 4);
    assert_eq!(report["summary"]["http_reqs_total"], 4);
    assert_eq!(metric(&report, "replay_skipped_mutations"), 2);
}

#[test]
fn target_rebasing_keeps_path_and_query_and_hides_recorded_host() {
    let mock = spawn_mock();
    let tmp = TempDir::new("rebase");
    let out = tmp.join("report.json");
    let trace = fixture("trace.har");
    let target = mock.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10"]);

    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);

    let seen = mock.requests();
    assert_eq!(seen.len(), 4);
    for req in &seen {
        assert_eq!(
            req.host,
            mock.addr.to_string(),
            "mock must only see the target host"
        );
        assert!(!req.target.contains("prod.example.com"));
    }
    let mut targets: Vec<&str> = seen.iter().map(|r| r.target.as_str()).collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        [
            "/api/health",
            "/api/items/2?view=full",
            "/api/items?page=1",
            "/api/items?page=3"
        ]
    );
}

#[test]
fn mutations_are_blocked_by_default_and_sent_with_allow_mutations() {
    // Default: POST and DELETE are skipped and counted.
    let blocked = spawn_mock();
    let tmp = TempDir::new("mut");
    let out = tmp.join("blocked.json");
    let trace = fixture("trace.har");
    let target = blocked.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    assert!(
        blocked.requests().iter().all(|r| r.method == "GET"),
        "{:?}",
        blocked.requests()
    );
    assert_eq!(metric(&read_report(&out), "replay_skipped_mutations"), 2);
    assert!(cli.stderr.contains("skipped_mutations=2"), "{}", cli.stderr);

    // Opt in: the mutating entries arrive with their bodies.
    let allowed = spawn_mock();
    let out2 = tmp.join("allowed.json");
    let target2 = allowed.base();
    let mut args = base_args(trace.to_str().unwrap(), &target2, out2.to_str().unwrap());
    args.extend(["--speed", "10", "--allow-mutations"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    let seen = allowed.requests();
    assert_eq!(seen.len(), 6);
    let post = seen.iter().find(|r| r.method == "POST").expect("POST sent");
    assert_eq!(post.target, "/api/orders");
    assert_eq!(post.body, br#"{"sku":"abc"}"#);
    assert_eq!(post.header("content-type"), Some("application/json"));
    assert!(
        seen.iter()
            .any(|r| r.method == "DELETE" && r.target == "/api/items/3")
    );
    assert_eq!(metric(&read_report(&out2), "replay_skipped_mutations"), 0);
}

#[test]
fn sensitive_headers_and_query_params_are_stripped_by_default() {
    let mock = spawn_mock();
    let tmp = TempDir::new("strip");
    let out = tmp.join("report.json");
    let trace = fixture("trace.har");
    let target = mock.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10", "--allow-mutations"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);

    let seen = mock.requests();
    assert_eq!(seen.len(), 6);
    assert_no_secrets(&seen);
    for req in &seen {
        for name in [
            "authorization",
            "cookie",
            "x-api-key",
            "x-auth-token",
            "x-amz-security-token",
            "x-goog-api-key",
            "anthropic-api-key",
            "x-ms-client-principal",
        ] {
            assert!(req.header(name).is_none(), "{name} was forwarded: {req:?}");
        }
        assert!(
            req.header("x-request-id").is_some(),
            "benign headers survive"
        );
    }
    let first = seen
        .iter()
        .find(|r| r.target.starts_with("/api/items?page=1"))
        .unwrap();
    assert_eq!(first.target, "/api/items?page=1");
    assert_eq!(first.header("accept"), Some("application/json"));
    let third = seen
        .iter()
        .find(|r| r.target.starts_with("/api/items/2"))
        .unwrap();
    assert_eq!(third.target, "/api/items/2?view=full");

    let report = read_report(&out);
    // GET#1: authorization, cookie, x-amz-security-token, x-goog-api-key, anthropic-api-key,
    // x-ms-client-principal; GET#3: x-api-key, x-auth-token.
    assert_eq!(metric(&report, "replay_stripped_headers"), 8);
    // GET#1: api_key; GET#3: token and sig.
    assert_eq!(metric(&report, "replay_stripped_query_params"), 3);
}

#[test]
fn preserve_auth_keeps_recorded_credentials() {
    let mock = spawn_mock();
    let tmp = TempDir::new("preserve");
    let out = tmp.join("report.json");
    let trace = fixture("trace.har");
    let target = mock.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10", "--preserve-auth"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);

    let seen = mock.requests();
    let first = seen
        .iter()
        .find(|r| r.target.starts_with("/api/items?page=1"))
        .unwrap();
    assert_eq!(
        first.target,
        "/api/items?page=1&api_key=dummy-token-for-tests"
    );
    assert_eq!(
        first.header("authorization"),
        Some("Bearer dummy-token-for-tests")
    );
    assert_eq!(
        first.header("cookie"),
        Some("session=dummy-session-for-tests")
    );
    assert_eq!(
        first.header("x-amz-security-token"),
        Some("dummy-token-for-tests")
    );
    assert_eq!(
        first.header("x-goog-api-key"),
        Some("dummy-token-for-tests")
    );
    assert_eq!(
        first.header("anthropic-api-key"),
        Some("dummy-token-for-tests")
    );
    assert_eq!(
        first.header("x-ms-client-principal"),
        Some("dummy-token-for-tests")
    );
    let third = seen
        .iter()
        .find(|r| r.target.starts_with("/api/items/2"))
        .unwrap();
    assert_eq!(
        third.target,
        "/api/items/2?token=dummy-token-for-tests&sig=dummy-sig-for-tests&view=full"
    );
    assert_eq!(third.header("x-api-key"), Some("dummy-token-for-tests"));
    let report = read_report(&out);
    assert_eq!(metric(&report, "replay_stripped_headers"), 0);
    assert_eq!(metric(&report, "replay_stripped_query_params"), 0);
}

#[test]
fn ssrf_blocked_hosts_are_counted_and_never_contacted() {
    let allowed = spawn_mock();
    let forbidden = spawn_mock();
    let tmp = TempDir::new("ssrf");
    let har = serde_json::json!({"log": {"version": "1.2", "entries": [
        {"startedDateTime": "2024-03-01T12:00:00.000Z",
         "request": {"method": "GET", "url": format!("http://127.0.0.1:{}/ok", allowed.addr.port()), "headers": []}},
        {"startedDateTime": "2024-03-01T12:00:00.100Z",
         "request": {"method": "GET", "url": format!("http://localhost:{}/secret", forbidden.addr.port()), "headers": []}},
        {"startedDateTime": "2024-03-01T12:00:00.200Z",
         "request": {"method": "GET", "url": "http://169.254.169.254/latest/meta-data/", "headers": []}}
    ]}});
    let trace = tmp.write("mixed-hosts.har", har.to_string());
    let out = tmp.join("report.json");

    let cli = run_cli(&[
        "replay",
        trace.to_str().unwrap(),
        "--replay-recorded-hosts",
        "--allow-hosts",
        "127.0.0.1",
        "--allow-loopback",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    assert_eq!(allowed.requests().len(), 1);
    assert_eq!(allowed.requests()[0].target, "/ok");
    assert!(
        forbidden.requests().is_empty(),
        "host outside allow_hosts was contacted: {:?}",
        forbidden.requests()
    );
    let report = read_report(&out);
    assert_eq!(metric(&report, "replay_ssrf_blocked"), 2);
    assert_eq!(report["summary"]["http_reqs_total"], 1);
    assert!(cli.stderr.contains("ssrf_blocked=2"), "{}", cli.stderr);
}

#[test]
fn loopback_target_without_allow_loopback_is_blocked_by_ssrf_policy() {
    let mock = spawn_mock();
    let tmp = TempDir::new("ssrf-default");
    let out = tmp.join("report.json");
    let trace = fixture("trace.har");
    let target = mock.base();
    let cli = run_cli(&[
        "replay",
        trace.to_str().unwrap(),
        "--target",
        &target,
        "--speed",
        "10",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    assert!(mock.requests().is_empty(), "{:?}", mock.requests());
    assert_eq!(metric(&read_report(&out), "replay_ssrf_blocked"), 4);
}

#[test]
fn recorded_hosts_without_allow_hosts_is_a_usage_error() {
    let tmp = TempDir::new("nohosts");
    let trace = fixture("trace.har");
    let out = tmp.join("report.json");
    let cli = run_cli(&[
        "replay",
        trace.to_str().unwrap(),
        "--replay-recorded-hosts",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    assert!(cli.stderr.contains("allow"), "{}", cli.stderr);
}

#[test]
fn ndjson_and_otlp_traces_replay_through_the_same_pipeline() {
    // NDJSON (Nginx fields), auto-detected, mutations skipped.
    let mock = spawn_mock();
    let tmp = TempDir::new("formats");
    let out = tmp.join("nd.json");
    let trace = fixture("access.ndjson");
    let target = mock.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    let seen = mock.requests();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().any(|r| r.target == "/api/items?page=1"));
    assert!(seen.iter().any(|r| r.target == "/api/health"));
    assert_no_secrets(&seen);
    assert_eq!(metric(&read_report(&out), "replay_skipped_mutations"), 1);

    // OTLP (semantic-convention attributes), explicit --format.
    let mock = spawn_mock();
    let out = tmp.join("otlp.json");
    let trace = fixture("trace.otlp.json");
    let target = mock.base();
    let mut args = base_args(trace.to_str().unwrap(), &target, out.to_str().unwrap());
    args.extend(["--speed", "10", "--format", "otlp", "--allow-mutations"]);
    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    let seen = mock.requests();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .any(|r| r.method == "PUT" && r.target == "/api/items/1")
    );
    assert!(seen.iter().any(|r| r.target == "/api/items?page=1"));
    assert_no_secrets(&seen);
}

#[test]
fn spec_file_mode_and_run_history_persistence() {
    let mock = spawn_mock();
    let tmp = TempDir::new("spec");
    let trace = fixture("trace.har");
    let spec = tmp.write(
        "replay.yaml",
        format!(
            "version: \"1\"\nkind: replay\ntarget: \"{}\"\nreplay:\n  source: \"{}\"\n  format: har\n  speed: 10\n  allow_mutations: true\n",
            mock.base(),
            trace.display()
        ),
    );
    let runs = tmp.join("runs");
    let out = tmp.join("report.json");
    let cli = run_cli(&[
        "replay",
        "--spec",
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--output",
        out.to_str().unwrap(),
        "--runs-dir",
        runs.to_str().unwrap(),
        "--tag",
        "m7-replay",
    ]);
    assert_eq!(
        cli.code,
        Some(0),
        "stderr={}\nstdout={}",
        cli.stderr,
        cli.stdout
    );
    let seen = mock.requests();
    assert_eq!(seen.len(), 6, "allow_mutations from the spec block");
    assert_no_secrets(&seen);

    let report = read_report(&out);
    let run_id = report["run_id"].as_str().unwrap();
    assert!(runs.join(format!("{run_id}.json")).is_file());
    let index = std::fs::read_to_string(runs.join("history-index.json")).expect("history index");
    assert!(
        index.contains("m7-replay") && index.contains(run_id),
        "{index}"
    );

    // The same spec is rejected by `run`, `find-limit`, and `schedule` (exit 3) as local-only.
    for subcmd in [
        vec!["run", spec.to_str().unwrap()],
        vec!["find-limit", spec.to_str().unwrap()],
        vec!["schedule", "--once", spec.to_str().unwrap()],
    ] {
        let cli = run_cli(&subcmd);
        assert_eq!(cli.code, Some(3), "subcmd={subcmd:?} stderr={}", cli.stderr);
        assert!(
            cli.stderr.contains("local-only"),
            "expected 'local-only' in stderr for {subcmd:?}, got: {}",
            cli.stderr
        );
    }

    // `validate` accepts a well-formed replay spec and rejects a malformed one.
    let cli = run_cli(&["validate", spec.to_str().unwrap()]);
    assert_eq!(
        cli.code,
        Some(0),
        "stderr={}\nstdout={}",
        cli.stderr,
        cli.stdout
    );
    let bad = tmp.write(
        "bad.yaml",
        "version: \"1\"\nkind: replay\ntarget: \"http://127.0.0.1:1\"\n",
    );
    let cli = run_cli(&["validate", bad.to_str().unwrap()]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
}

#[test]
fn replay_without_a_trace_or_target_is_a_usage_error() {
    let cli = run_cli(&["replay"]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    let trace = fixture("trace.har");
    let cli = run_cli(&["replay", trace.to_str().unwrap()]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    assert!(cli.stderr.contains("--target"), "{}", cli.stderr);
    let cli = run_cli(&[
        "replay",
        trace.to_str().unwrap(),
        "--target",
        "http://127.0.0.1:1",
        "--speed",
        "0",
    ]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    let cli = run_cli(&[
        "replay",
        "/nonexistent/trace.har",
        "--target",
        "http://127.0.0.1:1",
    ]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
}

#[cfg(feature = "cluster")]
#[test]
fn coordinator_spec_with_kind_replay_exits_3() {
    let tmp = TempDir::new("coord");
    let trace = fixture("trace.har");
    let spec = tmp.write(
        "replay.yaml",
        format!(
            "version: \"1\"\nkind: replay\ntarget: \"http://127.0.0.1:9\"\nreplay:\n  source: \"{}\"\n",
            trace.display()
        ),
    );
    let cli = run_cli(&[
        "coordinator",
        "--spec",
        spec.to_str().unwrap(),
        "--allow-insecure-http",
        "--listen",
        "127.0.0.1:0",
    ]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    assert!(
        cli.stderr.contains("replay") && cli.stderr.contains("local-only"),
        "{}",
        cli.stderr
    );
}

#[test]
fn operator_max_duration_stops_a_long_replay() {
    let mock = spawn_mock();
    let tmp = TempDir::new("max-duration");
    let out = tmp.join("report.json");
    // Two events 30 s apart; the operator caps the replay at 2 s.
    let trace = tmp.write(
        "long.ndjson",
        concat!(
            "{\"time_iso8601\": \"2024-03-01T12:00:00+00:00\", \"request\": \"GET /first HTTP/1.1\", \"host\": \"prod.example.com\"}\n",
            "{\"time_iso8601\": \"2024-03-01T12:00:30+00:00\", \"request\": \"GET /second HTTP/1.1\", \"host\": \"prod.example.com\"}\n",
        ),
    );
    let policy = tmp.write(
        "policy.yaml",
        "max_duration: 2\ncidrs:\n  allow_loopback: true\n",
    );
    let (trace, target, out_s, policy) = (
        trace.to_str().unwrap().to_string(),
        mock.base(),
        out.to_str().unwrap().to_string(),
        policy.to_str().unwrap().to_string(),
    );
    let mut args = base_args(&trace, &target, &out_s);
    args.extend(["--policy", &policy]);

    let cli = run_cli(&args);
    assert_eq!(cli.code, Some(0), "stderr={}", cli.stderr);
    assert!(
        cli.wall_secs < 15.0,
        "replay ran {:.1}s past a 2 s operator cap",
        cli.wall_secs
    );
    assert!(cli.stderr.contains("max_duration"), "stderr={}", cli.stderr);
    let seen = mock.requests();
    assert_eq!(seen.len(), 1, "only the first event is due before the cap");
    assert_eq!(seen[0].target, "/first");
}

#[test]
fn example_replay_yaml_resolves_from_repo_root() {
    use std::ops::ControlFlow;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root");
    let spec_path = repo_root.join("examples/replay.yaml");
    let validated = loadbench_core::config::validate_file_with_env(
        &spec_path,
        &loadbench_core::config::ProcessEnv,
        loadbench_core::config::EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("examples/replay.yaml should validate");
    let cfg = loadbench_core::config::replay_config_from_value(&validated.document.value)
        .expect("replay config parses")
        .expect("replay config present");
    assert_eq!(cfg.source, "./examples/traces/sample.har");

    let resolved_source = repo_root.join(&cfg.source);
    assert!(
        resolved_source.is_file(),
        "expected {} to exist",
        resolved_source.display()
    );
    let file = std::fs::File::open(&resolved_source).expect("open sample.har");
    let mut event_count = 0usize;
    let stats = loadbench_core::importers::replay::read_events_from_file(
        file,
        cfg.format,
        &loadbench_core::importers::replay::ReplayLimits::default(),
        &mut |_| {
            event_count += 1;
            ControlFlow::Continue(())
        },
    )
    .expect("sample.har must parse cleanly");
    assert!(event_count > 0, "expected HAR events in sample.har");
    assert_eq!(stats.skipped_invalid, 0);

    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .current_dir(repo_root)
        .args(["validate", "examples/replay.yaml"])
        .output()
        .expect("spawn loadbench validate");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn replay_max_in_flight_zero_exits_3_e2e() {
    let trace = fixture("trace.har");
    let cli = run_cli(&[
        "replay",
        trace.to_str().unwrap(),
        "--target",
        "http://127.0.0.1:1",
        "--max-in-flight",
        "0",
    ]);
    assert_eq!(cli.code, Some(3), "stderr={}", cli.stderr);
    assert!(
        cli.stderr.contains("max_in_flight"),
        "expected max_in_flight error, got: {}",
        cli.stderr
    );
}
