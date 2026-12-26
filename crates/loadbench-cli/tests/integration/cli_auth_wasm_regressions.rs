#[cfg(feature = "cluster")]
use std::io::{Read, Write};
#[cfg(feature = "cluster")]
use std::net::TcpListener;
#[cfg(any(
    feature = "wasm-hooks",
    feature = "cluster",
    not(feature = "object-store")
))]
use std::path::PathBuf;
#[cfg(any(
    feature = "wasm-hooks",
    feature = "cluster",
    not(feature = "object-store")
))]
use std::process::Command;
#[cfg(feature = "cluster")]
use std::process::Stdio;
#[cfg(feature = "cluster")]
use std::sync::Arc;
#[cfg(feature = "cluster")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "cluster")]
use std::time::{Duration, Instant};

#[cfg(any(
    feature = "wasm-hooks",
    feature = "cluster",
    not(feature = "object-store")
))]
struct TempDir(PathBuf);

#[cfg(any(
    feature = "wasm-hooks",
    feature = "cluster",
    not(feature = "object-store")
))]
impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(any(
    feature = "wasm-hooks",
    feature = "cluster",
    not(feature = "object-store")
))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Valid WASM binary with a forbidden `env.bad` import (`WasmHookError::ForbiddenImport`).
#[cfg(feature = "wasm-hooks")]
const WASM_FORBIDDEN_IMPORT: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x09, 0x02, 0x60, 0x01, 0x7f, 0x00, 0x60, 0x00, 0x01, 0x7f, // types
    0x02, 0x0b, 0x01, 0x03, b'e', b'n', b'v', 0x03, b'b', b'a', b'd', 0x00,
    0x00, // import env.bad
    0x03, 0x02, 0x01, 0x01, // func 1: type 1
    0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'r', b'e', b'q', b'u', b'e',
    b's', b't', 0x00, 0x01, // export "before_request" -> func 1
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b, // code: i32.const 0, end
];

#[cfg(feature = "cluster")]
struct MockHttpServer {
    addr: std::net::SocketAddr,
    reqs: Arc<std::sync::Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<()>,
}

#[cfg(feature = "cluster")]
fn spawn_ok_http_server() -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind http server");
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stop_c = Arc::clone(&stop);
    let reqs_c = Arc::clone(&reqs);

    let handle = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let reqs_inner = Arc::clone(&reqs_c);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf)
                            && n > 0
                        {
                            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                            reqs_inner.lock().unwrap().push(raw);
                        }
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    MockHttpServer {
        addr,
        reqs,
        stop,
        handle,
    }
}

/// `[M1]` Invalid WASM hook in `loadbench run` and `loadbench find-limit` (which dispatches
/// `RunnerError::WasmHook` through `exit_code_for_runner_error`) must exit with code 3.
#[cfg(feature = "wasm-hooks")]
#[test]
fn m1_cli_run_invalid_wasm_hook_error_exits_3() {
    let tmp = TempDir::new("m9_m1_run");

    let wasm_path = tmp.path().join("forbidden.wasm");
    std::fs::write(&wasm_path, WASM_FORBIDDEN_IMPORT).unwrap();

    let spec_path = tmp.path().join("forbidden.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
            wasm_path.display()
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_loadbench");
    let out_run = Command::new(bin)
        .args(["run", "--allow-loopback", spec_path.to_str().unwrap()])
        .output()
        .expect("run loadbench");
    assert_eq!(
        out_run.status.code(),
        Some(3),
        "expected exit code 3 for WasmHook error in `run`, got {:?}, stderr={}",
        out_run.status.code(),
        String::from_utf8_lossy(&out_run.stderr)
    );

    let out_fl = Command::new(bin)
        .args([
            "find-limit",
            "--allow-loopback",
            "--start-rate",
            "1",
            "--max-rate",
            "2",
            "--step-duration",
            "100ms",
            spec_path.to_str().unwrap(),
        ])
        .output()
        .expect("run loadbench find-limit");
    assert_eq!(
        out_fl.status.code(),
        Some(3),
        "expected exit code 3 for WasmHook error in `find-limit` (via exit_code_for_runner_error), got {:?}, stderr={}",
        out_fl.status.code(),
        String::from_utf8_lossy(&out_fl.stderr)
    );
}

/// `[H8]` `loadbench coordinator --spec` with invalid/forbidden-import/missing WASM hook
/// must exit 3 immediately BEFORE binding coordinator sockets.
#[cfg(all(feature = "cluster", feature = "wasm-hooks"))]
#[test]
fn h8_cli_coordinator_invalid_wasm_spec_exits_3_before_binding() {
    let tmp = TempDir::new("m9_h8_coord");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let forbidden_wasm = tmp.path().join("forbidden.wasm");
    std::fs::write(&forbidden_wasm, WASM_FORBIDDEN_IMPORT).unwrap();

    let spec_path = tmp.path().join("forbidden_wasm.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
            forbidden_wasm.display()
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_loadbench");
    let out = Command::new(bin)
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            &occupied_addr.to_string(),
            "--spec",
            spec_path.to_str().unwrap(),
        ])
        .output()
        .expect("run loadbench coordinator");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit 3, got {:?}, stdout={stdout}, stderr={stderr}",
        out.status.code()
    );
    assert!(
        !stdout.contains("coordinator listening on"),
        "coordinator must not bind socket before WASM validation fails: stdout={stdout}"
    );
    drop(occupied);
}

/// `[H7]` Multi-process arrival-rate cluster spec with `per_vu` feeder distributes across
/// workers using `max_in_flight`, and `max_in_flight: 0` fails fast with exit code 3.
#[cfg(feature = "cluster")]
#[test]
fn h7_cli_arrival_rate_per_vu_cluster_execution_and_zero_budget_exit_3() {
    let tmp = TempDir::new("m9_h7_cluster");
    let bin = env!("CARGO_BIN_EXE_loadbench");

    let csv_path = tmp.path().join("users.csv");
    std::fs::write(&csv_path, "id\nu0\nu1\nu2\nu3\nu4\nu5\nu6\nu7\n").unwrap();

    // Part 1: zero max_in_flight with per_vu feeder must exit 3 before binding.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let zero_spec = tmp.path().join("zero_mif.yaml");
    std::fs::write(
        &zero_spec,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    max_in_flight: 0
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/u/{{{{users.id}}}}"
"#,
            csv_path.display()
        ),
    )
    .unwrap();

    let zero_out = Command::new(bin)
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            &occupied_addr.to_string(),
            "--spec",
            zero_spec.to_str().unwrap(),
        ])
        .output()
        .expect("run zero max_in_flight coordinator");
    assert_eq!(
        zero_out.status.code(),
        Some(3),
        "expected exit 3 for arrival-rate max_in_flight=0 with per_vu feeder, stderr={}",
        String::from_utf8_lossy(&zero_out.stderr)
    );
    drop(occupied);

    // Part 2: valid constant-arrival-rate + per_vu across 2 workers succeeds with exit 0.
    let MockHttpServer {
        addr: target_addr,
        reqs,
        stop,
        handle: srv,
    } = spawn_ok_http_server();
    let coord_dir = tmp.path().join("coord");
    let w1_dir = tmp.path().join("w1");
    let w2_dir = tmp.path().join("w2");
    std::fs::create_dir_all(&coord_dir).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    let ok_spec = coord_dir.join("arr_per_vu.yaml");
    std::fs::write(
        &ok_spec,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
    on_exhausted: "wrap"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 16
    max_in_flight: 4
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/item/{{{{users.id}}}}"
        checks:
          - status: 200
"#,
            csv_path.display()
        ),
    )
    .unwrap();

    let mut coord = Command::new(bin)
        .current_dir(&coord_dir)
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            "127.0.0.1:0",
            "--min-workers",
            "2",
            "--heartbeat-interval",
            "200ms",
            "--spec",
            ok_spec.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator");

    let coord_stdout = coord.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(coord_stdout);
    let mut listen_addr = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(rest) = line.trim().strip_prefix("coordinator listening on ") {
            listen_addr = Some(rest.trim().to_string());
            break;
        }
    }
    let coord_addr = listen_addr.expect("coordinator listening addr");
    let connect_url = format!("http://{coord_addr}");

    let mut w1 = Command::new(bin)
        .current_dir(&w1_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "h7-w1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut w2 = Command::new(bin)
        .current_dir(&w2_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "h7-w2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(20);
    let mut cs = None;
    let mut w1s = None;
    let mut w2s = None;
    while Instant::now() < wait_deadline {
        if cs.is_none() {
            cs = coord.try_wait().unwrap();
        }
        if w1s.is_none() {
            w1s = w1.try_wait().unwrap();
        }
        if w2s.is_none() {
            w2s = w2.try_wait().unwrap();
        }
        if cs.is_some() && w1s.is_some() && w2s.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if cs.is_none() {
        let _ = coord.kill();
    }
    if w1s.is_none() {
        let _ = w1.kill();
    }
    if w2s.is_none() {
        let _ = w2.kill();
    }
    let c_out = coord.wait_with_output().unwrap();
    let w1_out = w1.wait_with_output().unwrap();
    let w2_out = w2.wait_with_output().unwrap();

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();

    assert_eq!(
        cs.and_then(|s| s.code()),
        Some(0),
        "coordinator stderr={}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    assert_eq!(
        w1s.and_then(|s| s.code()),
        Some(0),
        "w1 stderr={}",
        String::from_utf8_lossy(&w1_out.stderr)
    );
    assert_eq!(
        w2s.and_then(|s| s.code()),
        Some(0),
        "w2 stderr={}",
        String::from_utf8_lossy(&w2_out.stderr)
    );
    let captured = reqs.lock().unwrap();
    assert!(
        captured.len() >= 2,
        "expected >= 2 requests from arrival-rate per_vu cluster, got {}",
        captured.len()
    );
    assert!(captured.iter().any(|r| r.contains("/item/u")));
}

/// `[H4]` Multi-process coordinator + worker with `auth.aws_sigv4` static credentials:
/// coordinator strips static credentials from `worker_spec`, streams them via `SecretSet`
/// before `StartRunCommand`, and worker signs target requests without seeing host env vars.
#[cfg(feature = "cluster")]
#[test]
fn h4_cli_coordinator_streams_aws_sigv4_static_secrets_via_secret_set() {
    let tmp = TempDir::new("m9_h4_sigv4");
    let bin = env!("CARGO_BIN_EXE_loadbench");
    let MockHttpServer {
        addr: target_addr,
        reqs,
        stop,
        handle: srv,
    } = spawn_ok_http_server();

    let coord_dir = tmp.path().join("coord");
    let worker_dir = tmp.path().join("worker");
    std::fs::create_dir_all(&coord_dir).unwrap();
    std::fs::create_dir_all(&worker_dir).unwrap();

    let spec_path = coord_dir.join("sigv4.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
auth:
  aws_sigv4:
    service: "execute-api"
    region: "us-east-1"
    credentials: "static"
    access_key_id: "${{COORD_AWS_KEY}}"
    secret_access_key: "${{COORD_AWS_SECRET}}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/signed"
        checks:
          - status: 200
"#
        ),
    )
    .unwrap();

    let mut coord = Command::new(bin)
        .current_dir(&coord_dir)
        .env("COORD_AWS_KEY", "AKIATESTNOTREAL00000")
        .env("COORD_AWS_SECRET", "coordinator-only-secret-key-999")
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            "127.0.0.1:0",
            "--min-workers",
            "1",
            "--heartbeat-interval",
            "200ms",
            "--spec",
            spec_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let coord_stdout = coord.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(coord_stdout);
    let mut listen_addr = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(rest) = line.trim().strip_prefix("coordinator listening on ") {
            listen_addr = Some(rest.trim().to_string());
            break;
        }
    }
    let coord_addr = listen_addr.expect("coordinator listening addr");
    let connect_url = format!("http://{coord_addr}");

    // Worker does NOT have COORD_AWS_KEY / COORD_AWS_SECRET in its environment.
    let mut worker = Command::new(bin)
        .current_dir(&worker_dir)
        .env_remove("COORD_AWS_KEY")
        .env_remove("COORD_AWS_SECRET")
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "h4-w1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(20);
    let mut cs = None;
    let mut ws = None;
    while Instant::now() < wait_deadline {
        if cs.is_none() {
            cs = coord.try_wait().unwrap();
        }
        if ws.is_none() {
            ws = worker.try_wait().unwrap();
        }
        if cs.is_some() && ws.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if cs.is_none() {
        let _ = coord.kill();
    }
    if ws.is_none() {
        let _ = worker.kill();
    }
    let c_out = coord.wait_with_output().unwrap();
    let w_out = worker.wait_with_output().unwrap();

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();

    assert_eq!(
        cs.and_then(|s| s.code()),
        Some(0),
        "coordinator stderr={}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    assert_eq!(
        ws.and_then(|s| s.code()),
        Some(0),
        "worker stderr={}",
        String::from_utf8_lossy(&w_out.stderr)
    );
    let captured = reqs.lock().unwrap();
    assert!(!captured.is_empty(), "expected signed HTTP requests");
    assert!(
        captured.iter().all(|r| {
            let lower = r.to_ascii_lowercase();
            lower.contains("authorization: aws4-hmac-sha256")
                && lower.contains("akiatestnotreal00000")
        }),
        "expected SigV4 Authorization header from SecretSet-rehydrated worker: {captured:?}"
    );
}

/// `[M4]` Slim binary built without `object-store` must fail fast with exit code 3 and
/// mention `object-store` on remote `s3://` feeder URIs instead of local ENOENT.
#[cfg(not(feature = "object-store"))]
#[test]
fn m4_slim_cli_rejects_remote_object_store_feeder_with_exit_3() {
    let tmp = TempDir::new("m9_m4_slim");
    let spec_path = tmp.path().join("remote_feeder.yaml");
    std::fs::write(
        &spec_path,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
feeders:
  users:
    path: "s3://bucket/users.csv"
    mode: "shared"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/u/{{users.id}}"
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_loadbench");
    for args in [
        vec!["validate", spec_path.to_str().unwrap()],
        vec!["run", "--dry-run", spec_path.to_str().unwrap()],
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "args={args:?}, stderr={stderr}");
        assert!(
            stderr.contains("object-store") || stderr.contains("object_store"),
            "expected object-store feature error, got stderr={stderr}"
        );
    }
}

/// `[M4]` Coordinator with `object-store` enabled must reject a worker advertising
/// `CompiledFeatures { object_store: false, .. }` when spec uses a remote feeder.
#[cfg(all(feature = "cluster", feature = "object-store"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_cluster_coordinator_rejects_worker_missing_object_store_feature() {
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };

    let tmp = TempDir::new("m9_m4_cluster");
    let spec_path = tmp.path().join("remote_feeder.yaml");
    std::fs::write(
        &spec_path,
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "s3://bucket/users.csv"
    mode: "shared"
    object_store:
      region: "us-east-1"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/u/{{users.id}}"
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_loadbench");
    let mut coord = Command::new(bin)
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            "127.0.0.1:0",
            "--min-workers",
            "1",
            "--spec",
            spec_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let coord_stdout = coord.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(coord_stdout);
    let mut listen_addr = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(rest) = line.trim().strip_prefix("coordinator listening on ") {
            listen_addr = Some(rest.trim().to_string());
            break;
        }
    }
    let addr = listen_addr.expect("coordinator listening addr");
    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "slim-no-objstore".into(),
            join_token: String::new(),
            max_rps_cap: 100,
            max_in_flight_cap: 100,
            client_time_unix_ms: 0,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                llm: true,
                m5_spec: true,
                wasm_hooks: true,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
                strict_feeder_bundles: true,
            }),
        })
        .await;

    let mut rejected = false;
    match reg {
        Err(st) => {
            assert!(
                st.message().contains("object-store") || st.message().contains("object_store"),
                "{}",
                st.message()
            );
            rejected = true;
        }
        Ok(resp) => {
            let inner = resp.into_inner();
            if !inner.accepted {
                assert!(
                    inner.reason.contains("object-store") || inner.reason.contains("object_store"),
                    "{}",
                    inner.reason
                );
                rejected = true;
            } else if let Ok(stream_resp) = client
                .control_stream(ControlSubscribeRequest {
                    worker_id: "slim-no-objstore".into(),
                    join_token: String::new(),
                })
                .await
            {
                let mut ctrl = stream_resp.into_inner();
                let _ = tokio::time::timeout(Duration::from_secs(3), ctrl.message()).await;
            }
        }
    }

    if !rejected {
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let mut cs = None;
        while Instant::now() < wait_deadline {
            cs = coord.try_wait().unwrap();
            if cs.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if cs.is_none() {
            let _ = coord.kill();
        }
        let out = coord.wait_with_output().unwrap();
        assert_eq!(
            cs.and_then(|s| s.code()),
            Some(3),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("object-store") || stderr.contains("object_store"),
            "stderr={stderr}"
        );
    } else {
        let _ = coord.kill();
        let _ = coord.wait();
    }
}

/// `[M9]` `.gitleaks.toml` must allowlist every repository occurrence of the public
/// `RING_TEST_RSA_PKCS8_B64` test key (with `condition = "AND"` path scoping) so CI gitleaks
/// does not fail on `object_store_auth_integration.rs` while keeping broad keys un-allowlisted.
#[test]
fn m9_gitleaks_toml_covers_all_ring_test_rsa_occurrences() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let gitleaks = std::fs::read_to_string(repo_root.join(".gitleaks.toml"))
        .expect("read repo-root .gitleaks.toml");

    assert!(
        gitleaks.contains("useDefault = true"),
        ".gitleaks.toml must extend default rules"
    );
    assert!(
        gitleaks.contains("condition = \"AND\""),
        "RING_TEST_RSA_PKCS8_B64 allowlist must keep condition = \"AND\" scoping"
    );

    // Every repo file containing `RING_TEST_RSA_PKCS8_B64`'s base64 lines must appear in the
    // path-scoped allowlist.
    for required_path in [
        "crates/loadbench-core/src/safety/jwt_tests\\.rs",
        "crates/loadbench-cli/tests/integration/ui_oidc_rbac\\.rs",
        "crates/loadbench-core/tests/integration/object_store_auth_integration\\.rs",
    ] {
        assert!(
            gitleaks.contains(required_path),
            ".gitleaks.toml missing path-scoped allowlist entry for '{required_path}'"
        );
    }

    // Broad wildcards or synthetic real AWS keys must never be allowlisted.
    assert!(
        !gitleaks.contains("AKIA1234567890ABCDEF"),
        "synthetic real AWS key must not be allowlisted"
    );
    assert!(
        !gitleaks.contains("BEGIN RSA PRIVATE KEY"),
        "private RSA key headers must not be allowlisted"
    );
}
