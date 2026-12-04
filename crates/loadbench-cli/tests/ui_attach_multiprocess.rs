//! M8 #136 / #137: `coordinator --ui-bind` + `ui --attach` over mTLS, end to end across
//! real processes (coordinator, worker, attach UI).
#![cfg(all(feature = "cluster", feature = "dashboard"))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const POLICY_MAX_RPS: u64 = 50;

struct Cleanup {
    children: Vec<Child>,
    dir: PathBuf,
    stop_srv: Arc<AtomicBool>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.stop_srv.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn spawn_target(stop: Arc<AtomicBool>, hits: Arc<AtomicUsize>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind http target");
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let hits = Arc::clone(&hits);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    addr
}

/// Read lines from `reader` until every prefix has been seen; returns the line remainders.
fn read_prefixed_lines(
    reader: &mut impl BufRead,
    prefixes: &[&str],
    timeout: Duration,
) -> Vec<Option<String>> {
    let mut found: Vec<Option<String>> = vec![None; prefixes.len()];
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline && found.iter().any(Option::is_none) {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                for (i, p) in prefixes.iter().enumerate() {
                    if found[i].is_none()
                        && let Some(rest) = line.trim().strip_prefix(p)
                    {
                        found[i] = Some(rest.trim().to_string());
                    }
                }
            }
        }
    }
    found
}

fn drain(reader: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        let mut r = reader;
        let mut sink = Vec::new();
        let _ = r.read_to_end(&mut sink);
    });
}

fn http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect dashboard");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let json = serde_json::from_str(body.trim()).unwrap_or(serde_json::Value::Null);
    (status, json)
}

struct Sse {
    reader: BufReader<TcpStream>,
    partial: String,
}

impl Sse {
    fn open(addr: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("connect sse");
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let req = format!(
            "GET /api/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        Self {
            reader: BufReader::new(stream),
            partial: String::new(),
        }
    }

    /// Wait for a `metrics` frame satisfying `pred`.
    fn wait_for(
        &mut self,
        timeout: Duration,
        what: &str,
        pred: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = Instant::now() + timeout;
        let mut last = serde_json::Value::Null;
        let mut raw: Vec<String> = Vec::new();
        while Instant::now() < deadline {
            // A read timeout keeps already-consumed bytes in `self.partial`; only a
            // complete line is parsed.
            let res = self.reader.read_line(&mut self.partial);
            if let Ok(0) = res {
                panic!("SSE stream closed while waiting for {what}");
            }
            let line = if self.partial.ends_with('\n') {
                std::mem::take(&mut self.partial)
            } else {
                String::new()
            };
            if !line.is_empty() {
                if raw.len() >= 6 {
                    raw.remove(0);
                }
                raw.push(line.chars().take(200).collect::<String>());
            }
            match res.map(|_| ()) {
                Ok(()) => {
                    if let Some(data) = line.trim_end().strip_prefix("data:")
                        && let Ok(v) = serde_json::from_str::<serde_json::Value>(data.trim())
                    {
                        if pred(&v) {
                            return v;
                        }
                        last = v;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("SSE read error while waiting for {what}: {e}"),
            }
        }
        panic!("timed out waiting for {what}; last frame: {last}; recent raw lines: {raw:?}");
    }
}

fn spawn_attach(
    bin: &str,
    certs: &Path,
    cert_name: &str,
    endpoint: &str,
    pin: &str,
    runs: &Path,
) -> Child {
    Command::new(bin)
        .args(["ui", "--bind", "127.0.0.1:0", "--attach", endpoint, "--ca"])
        .arg(certs.join("ca.crt"))
        .arg("--cert")
        .arg(certs.join(format!("{cert_name}.crt")))
        .arg("--key")
        .arg(certs.join(format!("{cert_name}.key")))
        .args(["--ca-pin", pin, "--runs-dir"])
        .arg(runs)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench ui --attach")
}

#[test]
fn coordinator_ui_bind_and_ui_attach_mtls_bridge_control_a_live_run() {
    let bin = env!("CARGO_BIN_EXE_loadbench");
    let stop_srv = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let target = spawn_target(Arc::clone(&stop_srv), Arc::clone(&hits));

    let base = std::env::temp_dir().join(format!(
        "lb_ui_attach_mp_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let certs = base.join("certs");
    let runs = base.join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    let mut guard = Cleanup {
        children: Vec::new(),
        dir: base.clone(),
        stop_srv: Arc::clone(&stop_srv),
    };

    // 1. PKI: coordinator, worker (OU=loadbench-worker), operator (OU=loadbench-operator).
    let out = Command::new(bin)
        .args(["certs", "--out-dir"])
        .arg(&certs)
        .args(["--workers", "mp-w1", "--operators", "ops1"])
        .output()
        .expect("run loadbench certs");
    assert!(
        out.status.success(),
        "certs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let pin = stdout
        .lines()
        .find_map(|l| l.strip_prefix("ca_pin_sha256: "))
        .expect("ca pin in certs output")
        .trim()
        .to_string();

    // 2. Operator policy caps the cluster at POLICY_MAX_RPS and allows the loopback target.
    let policy = base.join("policy.yaml");
    std::fs::write(
        &policy,
        format!("max_rps: {POLICY_MAX_RPS}\ncidrs:\n  allow_loopback: true\n"),
    )
    .unwrap();
    let spec = base.join("spec.yaml");
    std::fs::write(
        &spec,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target}"
phases:
  - name: "steady"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "40s"
scenarios:
  - name: "s1"
    steps:
      - name: "ping"
        get: "/ping"
"#
        ),
    )
    .unwrap();

    // 3. Coordinator with mTLS + embedded dashboard.
    let mut coord = Command::new(bin)
        .args(["coordinator", "--listen", "127.0.0.1:0", "--ca"])
        .arg(certs.join("ca.crt"))
        .arg("--cert")
        .arg(certs.join("coordinator.crt"))
        .arg("--key")
        .arg(certs.join("coordinator.key"))
        .arg("--policy")
        .arg(&policy)
        .args([
            "--min-workers",
            "1",
            "--heartbeat-interval",
            "200ms",
            "--run-id",
            "mp-ui-run",
            "--ui-bind",
            "127.0.0.1:0",
            "--ui-runs-dir",
        ])
        .arg(&runs)
        .arg("--spec")
        .arg(&spec)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator");
    let coord_stdout = coord.stdout.take().unwrap();
    let coord_stderr = coord.stderr.take().unwrap();
    guard.children.push(coord);
    let mut reader = BufReader::new(coord_stdout);
    let found = read_prefixed_lines(
        &mut reader,
        &[
            "coordinator listening on ",
            "coordinator dashboard listening on http://",
        ],
        Duration::from_secs(15),
    );
    drain(reader);
    drain(coord_stderr);
    let coord_addr = found[0].clone().expect("coordinator gRPC address");
    let coord_ui = found[1].clone().expect("coordinator dashboard address");
    let endpoint = format!("https://{coord_addr}");

    // 4. Worker over mTLS.
    let worker = Command::new(bin)
        .args(["worker", "--connect", &endpoint, "--ca"])
        .arg(certs.join("ca.crt"))
        .arg("--cert")
        .arg(certs.join("mp-w1.crt"))
        .arg("--key")
        .arg(certs.join("mp-w1.key"))
        .args(["--ca-pin", &pin, "--worker-id", "mp-w1", "--allow-loopback"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn worker");
    guard.children.push(worker);

    // 5. A worker-OU certificate must not be able to attach (control RPCs need OU=operator).
    let mut rejected = spawn_attach(bin, &certs, "mp-w1", &endpoint, &pin, &runs);
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = rejected.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut rejected_err = String::new();
    if status.is_none() {
        let _ = rejected.kill();
    }
    let _ = rejected
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut rejected_err);
    let _ = rejected.wait();
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(3),
        "worker-OU attach must be rejected with exit 3; stderr={rejected_err}"
    );
    assert!(
        rejected_err.contains("rejected"),
        "unexpected rejection message: {rejected_err}"
    );

    // 6. Operator attach over mTLS.
    let mut ui = spawn_attach(bin, &certs, "ops1", &endpoint, &pin, &runs);
    let ui_stderr = ui.stderr.take().unwrap();
    guard.children.push(ui);
    let mut ui_reader = BufReader::new(ui_stderr);
    let found = read_prefixed_lines(
        &mut ui_reader,
        &["loadbench dashboard listening on http://"],
        Duration::from_secs(20),
    );
    drain(ui_reader);
    let attach_ui = found[0]
        .clone()
        .expect("attach dashboard address")
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    // SSE on the attach bridge carries ObserveCluster metrics from the live run.
    let mut sse = Sse::open(&attach_ui);
    let frame = sse.wait_for(
        Duration::from_secs(30),
        "running frame with requests",
        |v| v["status"] == "running" && v["http_reqs_total"].as_u64().unwrap_or(0) > 0,
    );
    assert_eq!(frame["run_id"], "mp-ui-run");
    assert_eq!(frame["policy_max_rps"], POLICY_MAX_RPS);
    assert!(frame["workers"].as_array().is_some_and(|w| !w.is_empty()));

    let (code, session) = http(&attach_ui, "GET", "/api/session", &[], "");
    assert_eq!(code, 200);
    assert_eq!(session["mode"], "attach");
    assert_eq!(session["policy_max_rps"], POLICY_MAX_RPS);
    let csrf = session["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF -> 403 on every control route.
    for path in ["/api/scale", "/api/pause", "/api/resume", "/api/stop"] {
        let (code, _) = http(&attach_ui, "POST", path, &[], r#"{"rate_per_sec":10}"#);
        assert_eq!(code, 403, "{path} without CSRF must be 403");
    }

    // Scale above the policy is clamped server-side by the coordinator.
    let (code, scale) = http(
        &attach_ui,
        "POST",
        "/api/scale",
        &[("X-CSRF-Token", &csrf)],
        r#"{"rate_per_sec":5000}"#,
    );
    assert_eq!(code, 200, "scale failed: {scale}");
    assert_eq!(scale["applied_rps"], POLICY_MAX_RPS);
    assert_eq!(scale["clamped"], true);
    assert_eq!(scale["requested_rps"], 5000);
    sse.wait_for(Duration::from_secs(10), "target clamped to policy", |v| {
        v["target_rps"] == POLICY_MAX_RPS
    });

    // Pause / resume flip the observed run status.
    let (code, pause) = http(
        &attach_ui,
        "POST",
        "/api/pause",
        &[("X-CSRF-Token", &csrf)],
        r#"{"reason":"mp test"}"#,
    );
    assert_eq!(code, 200, "pause failed: {pause}");
    assert_eq!(pause["action"], "PAUSE");
    assert!(pause["delivered_workers"].as_u64().unwrap_or(0) >= 1);
    sse.wait_for(Duration::from_secs(10), "paused status", |v| {
        v["status"] == "paused" && v["paused"] == true
    });
    let (code, resume) = http(
        &attach_ui,
        "POST",
        "/api/resume",
        &[("X-CSRF-Token", &csrf)],
        "{}",
    );
    assert_eq!(code, 200, "resume failed: {resume}");
    assert_eq!(resume["action"], "RESUME");
    sse.wait_for(
        Duration::from_secs(10),
        "running status after resume",
        |v| v["status"] == "running" && v["paused"] == false,
    );

    // The coordinator's own dashboard sees the same run and clamps to the same policy.
    let mut coord_sse = Sse::open(&coord_ui);
    coord_sse.wait_for(Duration::from_secs(10), "coordinator metrics", |v| {
        v["run_id"] == "mp-ui-run" && v["http_reqs_total"].as_u64().unwrap_or(0) > 0
    });
    let (code, csession) = http(&coord_ui, "GET", "/api/session", &[], "");
    assert_eq!(code, 200);
    assert_eq!(csession["mode"], "coordinator");
    assert_eq!(csession["policy_max_rps"], POLICY_MAX_RPS);
    let ccsrf = csession["csrf_token"].as_str().unwrap().to_string();
    let (code, _) = http(
        &coord_ui,
        "POST",
        "/api/scale",
        &[],
        r#"{"rate_per_sec":900}"#,
    );
    assert_eq!(code, 403);
    let (code, cscale) = http(
        &coord_ui,
        "POST",
        "/api/scale",
        &[("X-CSRF-Token", &ccsrf)],
        r#"{"rate_per_sec":900}"#,
    );
    assert_eq!(code, 200, "coordinator scale failed: {cscale}");
    assert_eq!(cscale["applied_rps"], POLICY_MAX_RPS);
    assert_eq!(cscale["clamped"], true);

    // Stop through the attach bridge ends the cluster run.
    let (code, stop) = http(
        &attach_ui,
        "POST",
        "/api/stop",
        &[("X-CSRF-Token", &csrf)],
        "{}",
    );
    assert_eq!(code, 200, "stop failed: {stop}");
    let deadline = Instant::now() + Duration::from_secs(30);
    let coord_status = loop {
        if let Some(s) = guard.children[0].try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // An operator Stop is not a safety abort: exit 2 is reserved for the circuit breaker, the
    // LLM cost cap and `--on-worker-drop abort`; the coordinator evaluates no thresholds, so an
    // operator-stopped run exits 0 (v1 exit-code contract, `docs/compatibility-v1.md` §3).
    assert_eq!(
        coord_status.and_then(|s| s.code()),
        Some(0),
        "coordinator should exit after an operator stop"
    );
    assert!(
        hits.load(Ordering::SeqCst) > 0,
        "worker never hit the target"
    );
}
