//! Milestone M10 (v1.0.0) GA contract tests (#158, #159):
//!
//! - frozen spec schema identity (`$id`, `version` enum) and its embedded copy;
//! - `loadbench validate --strict` (stderr warning lines with JSON pointers, exit `3`) while
//!   plain `validate` is unchanged, and every `examples/*.yaml` spec passes `--strict`;
//! - frozen exit codes for interrupts and aborts: `SIGINT` exits `130` on `run` (also between
//!   `--repeat` runs), `schedule` (`--once` and while waiting for a `--cron` trigger),
//!   `find-limit` and `replay`; a circuit-breaker (`abort_on`) abort still exits `2`, and a
//!   `SIGINT` during a breaker-aborted run exits `130` with a stderr note.
//!
//! Every subprocess runs with a cleared environment plus a short allowlist ([`ENV_KEEP`]), so
//! inherited cloud / LLM / `LOADBENCH_*` / proxy variables never reach it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
        let path = std::env::temp_dir().join(format!(
            "loadbench_m10_contract_{label}_{}_{nanos}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create TempDir");
        Self { path }
    }

    fn write_file(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        std::fs::write(&p, contents).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("locate repo root")
}

/// The only inherited variables a subprocess keeps: the executable search path, home and
/// temp directories, backtraces, and (under coverage tooling) the profile output path.
/// Everything else (cloud / LLM / `LOADBENCH_*` credentials, proxies, ...) is cleared.
const ENV_KEEP: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "SYSTEMROOT",
    "RUST_BACKTRACE",
    "LLVM_PROFILE_FILE",
];

/// `program` with a cleared environment plus [`ENV_KEEP`] and a null stdin.
fn isolated(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for key in ENV_KEEP {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.stdin(Stdio::null());
    cmd
}

/// A `loadbench` command with a cleared environment plus [`ENV_KEEP`].
fn loadbench() -> Command {
    isolated(env!("CARGO_BIN_EXE_loadbench"))
}

/// The helper really clears the environment: `cargo test` exports `CARGO_*` variables (and a
/// developer shell may export credentials), yet a child sees only allowlisted keys.
#[cfg(unix)]
#[test]
fn subprocess_environment_is_cleared_except_the_allowlist() {
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "cargo test exports CARGO_MANIFEST_DIR to the test process"
    );
    let out = isolated("env").output().expect("spawn env");
    assert!(out.status.success(), "{}", describe(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let keys: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k))
        .collect();
    for key in &keys {
        assert!(ENV_KEEP.contains(key), "{key} leaked into the subprocess");
    }
    if std::env::var_os("PATH").is_some() {
        assert!(keys.contains(&"PATH"), "PATH is kept: {keys:?}");
    }
}

fn run(args: &[&str], cwd: &Path) -> Output {
    loadbench()
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn loadbench")
}

fn describe(out: &Output) -> String {
    format!(
        "code={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

// ---------------------------------------------------------------------------------------------
// Frozen spec schema identity
// ---------------------------------------------------------------------------------------------

#[test]
fn spec_schema_v1_identity_is_frozen_and_embedded_verbatim() {
    let raw = std::fs::read_to_string(repo_root().join("schemas/loadbench-spec.v1.json"))
        .expect("read schemas/loadbench-spec.v1.json");
    let schema: serde_json::Value = serde_json::from_str(&raw).expect("schema is JSON");
    assert_eq!(
        schema["$id"],
        serde_json::json!("https://loadbench.dev/schemas/v1.json")
    );
    assert_eq!(
        schema["properties"]["version"]["enum"],
        serde_json::json!(["1"])
    );
    assert_eq!(
        loadbench_core::config::SPEC_V1_SCHEMA_JSON,
        raw,
        "the binary must embed schemas/loadbench-spec.v1.json byte-for-byte"
    );
}

// ---------------------------------------------------------------------------------------------
// validate --strict
// ---------------------------------------------------------------------------------------------

/// A spec with plaintext URLs, loopback exemptions and TLS URLs. Telemetry and remote feeders
/// are included only when the build has the `telemetry` / `object-store` features (plain
/// `validate` rejects them otherwise), and the expected warnings follow.
fn strict_spec() -> (String, Vec<&'static str>) {
    let mut yaml =
        String::from("version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\n");
    let mut expected = vec![
        "warning[strict/plaintext-url]: /scenarios/0/steps/1/get uses plaintext http:// to non-loopback host plain.example.com",
    ];
    if cfg!(feature = "telemetry") {
        yaml.push_str(
            "telemetry:\n  otlp:\n    endpoint: \"http://otel.example.com:4318/v1/metrics\"\n",
        );
        expected.push("warning[strict/plaintext-url]: /telemetry/otlp/endpoint uses plaintext http:// to non-loopback host otel.example.com");
    }
    if cfg!(feature = "object-store") {
        yaml.push_str("feeders:\n  users:\n    path: \"http://data.example.com/users.csv\"\n");
        expected.push("warning[strict/plaintext-feeder]: /feeders/users/path uses plaintext http:// to non-loopback host data.example.com");
    }
    yaml.push_str(
        r#"phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/ok"
      - get: "http://plain.example.com/x"
      - get: "http://127.0.0.5:8080/loopback"
      - get: "http://[::1]:8080/loopback"
      - get: "http://LOCALHOST:8080/loopback"
      - get: "https://tls.example.com/y"
"#,
    );
    expected.sort_unstable();
    (yaml, expected)
}

#[test]
fn validate_strict_prints_pointer_warnings_and_exits_3_while_plain_validate_exits_0() {
    let tmp = TempDir::new("strict");
    let (yaml, expected) = strict_spec();
    let spec = tmp.write_file("strict.yaml", yaml);
    let spec_s = spec.to_str().unwrap();

    let plain = run(&["validate", spec_s], &tmp.path);
    assert_eq!(plain.status.code(), Some(0), "{}", describe(&plain));
    assert!(plain.stderr.is_empty(), "{}", describe(&plain));

    let strict = run(&["validate", "--strict", spec_s], &tmp.path);
    assert_eq!(strict.status.code(), Some(3), "{}", describe(&strict));
    assert!(strict.stdout.is_empty(), "{}", describe(&strict));
    let stderr = String::from_utf8_lossy(&strict.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, expected, "{}", describe(&strict));

    // --strict composes with --allow-unresolved-env.
    let strict_env = run(
        &["validate", "--strict", "--allow-unresolved-env", spec_s],
        &tmp.path,
    );
    assert_eq!(
        strict_env.status.code(),
        Some(3),
        "{}",
        describe(&strict_env)
    );

    // An invalid spec still exits 3 with --strict and prints no strict warnings.
    let invalid = tmp.write_file("invalid.yaml", "version: \"1\"\nkind: \"http\"\n");
    let bad = run(
        &["validate", "--strict", invalid.to_str().unwrap()],
        &tmp.path,
    );
    assert_eq!(bad.status.code(), Some(3), "{}", describe(&bad));
    assert!(
        !String::from_utf8_lossy(&bad.stderr).contains("warning[strict/"),
        "{}",
        describe(&bad)
    );
}

#[test]
fn validate_strict_treats_unresolved_env_hosts_as_unknown() {
    let tmp = TempDir::new("strict_env");
    let spec = tmp.write_file(
        "env.yaml",
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://${LB_M10_UNSET_HOST_9999}:8080\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
    );
    let out = run(
        &[
            "validate",
            "--strict",
            "--allow-unresolved-env",
            spec.to_str().unwrap(),
        ],
        &tmp.path,
    );
    assert_eq!(out.status.code(), Some(0), "{}", describe(&out));
}

/// Release blocker regression (M10 review 2): a non-ASCII (IDN) plaintext host must warn, not
/// panic, both with and without a placeholder elsewhere in the URL.
#[test]
fn validate_strict_warns_on_idn_plaintext_hosts_without_panicking() {
    let tmp = TempDir::new("strict_idn");
    let spec = tmp.write_file(
        "idn.yaml",
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://müller.example\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"http://例え.example:8080/${LB_M10_UNSET_PATH_9999}\"\n      - get: \"/ok\"\n",
    );
    let spec_s = spec.to_str().unwrap();

    let plain = run(&["validate", "--allow-unresolved-env", spec_s], &tmp.path);
    assert_eq!(plain.status.code(), Some(0), "{}", describe(&plain));

    let strict = run(
        &["validate", "--strict", "--allow-unresolved-env", spec_s],
        &tmp.path,
    );
    assert_eq!(strict.status.code(), Some(3), "{}", describe(&strict));
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert!(!stderr.contains("panicked"), "{}", describe(&strict));
    let mut lines: Vec<&str> = stderr.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![
            "warning[strict/plaintext-url]: /scenarios/0/steps/0/get uses plaintext http:// to non-loopback host xn--r8jz45g.example",
            "warning[strict/plaintext-url]: /target uses plaintext http:// to non-loopback host xn--mller-kva.example",
        ],
        "{}",
        describe(&strict)
    );
}

#[test]
fn every_example_spec_passes_validate_strict() {
    let root = repo_root();
    let mut specs = Vec::new();
    let mut skipped = Vec::new();
    for entry in std::fs::read_dir(root.join("examples")).expect("read examples/") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).expect("read example");
        if text.lines().any(|l| l.starts_with("version:")) {
            specs.push(name);
        } else {
            skipped.push(name);
        }
    }
    specs.sort();
    assert!(
        specs.len() >= 20,
        "expected the example specs, got {specs:?}"
    );
    // Only Kubernetes custom resources / operator policies are not loadbench specs.
    for name in &skipped {
        assert!(
            name.starts_with("operator-"),
            "{name} is not a loadbench spec"
        );
    }

    let all_features = cfg!(all(
        feature = "protocols",
        feature = "http3",
        feature = "telemetry",
        feature = "scripting",
        feature = "llm",
        feature = "wasm-hooks",
        feature = "object-store"
    ));
    for name in &specs {
        let rel = format!("examples/{name}");
        let plain = run(&["validate", "--allow-unresolved-env", &rel], &root);
        let strict = run(
            &["validate", "--strict", "--allow-unresolved-env", &rel],
            &root,
        );
        assert!(
            !String::from_utf8_lossy(&strict.stderr).contains("warning[strict/"),
            "{rel}: --strict warnings\n{}",
            describe(&strict)
        );
        assert_eq!(
            strict.status.code(),
            plain.status.code(),
            "{rel}: --strict must not change the verdict of a clean spec\n{}",
            describe(&strict)
        );
        if all_features {
            assert_eq!(
                strict.status.code(),
                Some(0),
                "{rel}\n{}",
                describe(&strict)
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Exit codes: SIGINT -> 130, circuit breaker -> 2
// ---------------------------------------------------------------------------------------------

/// Minimal loopback HTTP/1.1 server answering every request with `status` and closing.
/// `hits` counts every request; `slow_hits` counts requests to the optional slow path, which
/// is answered only after [`SLOW_PATH_HOLD`] (to keep e.g. a teardown step in flight).
struct MockServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    slow_hits: Arc<AtomicUsize>,
}

const SLOW_PATH_HOLD: Duration = Duration::from_secs(30);

fn spawn_mock(status: &'static str) -> MockServer {
    spawn_mock_with_slow_path(status, None)
}

fn spawn_mock_with_slow_path(status: &'static str, slow_path: Option<&'static str>) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let slow_counter = Arc::clone(&slow_hits);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let counter = Arc::clone(&counter);
            let slow_counter = Arc::clone(&slow_counter);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let request_line = String::from_utf8_lossy(&buf);
                if let Some(path) = slow_path
                    && request_line
                        .lines()
                        .next()
                        .is_some_and(|line| line.split(' ').nth(1) == Some(path))
                {
                    slow_counter.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(SLOW_PATH_HOLD);
                }
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                    .as_bytes(),
                );
            });
        }
    });
    MockServer {
        addr,
        hits,
        slow_hits,
    }
}

fn wait_for_hits(mock: &MockServer, child: &mut Child, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while mock.hits.load(Ordering::SeqCst) == 0 {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("{what}: exited early with {status:?} before reaching the mock");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{what}: mock received no request");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Reads a child's piped stdout / stderr to the end on background threads from the moment it is
/// attached, so a chatty child can never block on a full pipe while a test polls `try_wait`.
struct PipeDrain {
    stdout: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl PipeDrain {
    /// Take and drain whichever of the child's stdout / stderr are still piped.
    fn attach(child: &mut Child) -> Self {
        Self {
            stdout: child.stdout.take().map(drain_pipe),
            stderr: child.stderr.take().map(drain_pipe),
        }
    }

    /// Reap the child and collect the drained output.
    fn collect(self, child: &mut Child) -> Output {
        let status = child.wait().expect("wait for child");
        let join = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
            h.map(|h| h.join().expect("pipe drain thread"))
                .unwrap_or_default()
        };
        Output {
            status,
            stdout: join(self.stdout),
            stderr: join(self.stderr),
        }
    }
}

fn drain_pipe(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    })
}

fn wait_with_timeout(mut child: Child, timeout: Duration, what: &str) -> Output {
    let drain = PipeDrain::attach(&mut child);
    wait_drained(child, drain, timeout, what)
}

/// [`wait_with_timeout`] for a child whose pipes are already being drained.
fn wait_drained(mut child: Child, drain: PipeDrain, timeout: Duration, what: &str) -> Output {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return drain.collect(&mut child),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let out = drain.collect(&mut child);
                panic!("{what}: did not exit in time\n{}", describe(&out));
            }
        }
    }
}

/// Streams a child's stderr on a background thread so a test can wait for a specific line
/// (observable readiness) and still report the full stderr afterwards.
struct StderrWatcher {
    lines: mpsc::Receiver<String>,
    all: Arc<Mutex<String>>,
    reader: std::thread::JoinHandle<()>,
    /// Drains stdout meanwhile (stderr is taken by the watcher itself).
    stdout: PipeDrain,
}

impl StderrWatcher {
    fn attach(child: &mut Child) -> Self {
        let stderr = child.stderr.take().expect("stderr piped");
        let stdout = PipeDrain::attach(child);
        let (tx, lines) = mpsc::channel();
        let all = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&all);
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                sink.lock().unwrap().push_str(&format!("{line}\n"));
                let _ = tx.send(line);
            }
        });
        Self {
            lines,
            all,
            reader,
            stdout,
        }
    }

    /// Block until a stderr line contains `needle` (panics after `timeout` or on early exit).
    fn wait_for(&self, child: &mut Child, needle: &str, timeout: Duration, what: &str) {
        let deadline = Instant::now() + timeout;
        loop {
            match self.lines.recv_timeout(Duration::from_millis(50)) {
                Ok(line) if line.contains(needle) => return,
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    panic!(
                        "{what}: stderr closed before {needle:?}\nstderr={}",
                        self.all.lock().unwrap()
                    );
                }
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!(
                    "{what}: no stderr line containing {needle:?}\nstderr={}",
                    self.all.lock().unwrap()
                );
            }
        }
    }

    /// Wait for the child to exit (bounded) and return its output with the full stderr.
    fn finish(self, child: Child, timeout: Duration, what: &str) -> Output {
        let mut out = wait_drained(child, self.stdout, timeout, what);
        self.reader.join().expect("stderr reader");
        out.stderr = self.all.lock().unwrap().clone().into_bytes();
        out
    }
}

#[cfg(unix)]
fn send_sigint(child: &Child) {
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(status.success(), "kill -INT failed");
}

/// Spawn `args`, wait until the mock sees traffic, send SIGINT, and return the output.
#[cfg(unix)]
fn interrupt(args: &[&str], cwd: &Path, mock: &MockServer, what: &str) -> Output {
    let mut child = loadbench()
        .args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench");
    // Drain from spawn on: the child must never block on a full pipe while we wait for traffic.
    let drain = PipeDrain::attach(&mut child);
    wait_for_hits(mock, &mut child, what);
    // Let the run settle past start-up so the SIGINT lands in the load phase.
    std::thread::sleep(Duration::from_millis(200));
    send_sigint(&child);
    wait_drained(child, drain, Duration::from_secs(20), what)
}

fn long_http_spec(addr: SocketAddr) -> String {
    format!(
        r#"version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  graceful_stop: "1s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "60s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed < 0.5"
"#
    )
}

#[cfg(unix)]
#[test]
fn run_sigint_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("run_sigint");
    let spec = tmp.write_file("run.yaml", long_http_spec(mock.addr));
    let out = interrupt(
        &[
            "run",
            "--allow-loopback",
            "--no-tui",
            spec.to_str().unwrap(),
        ],
        &tmp.path,
        &mock,
        "run",
    );
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
}

#[cfg(unix)]
#[test]
fn run_repeat_sigint_during_cooldown_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("run_repeat_sigint");
    let spec = tmp.write_file(
        "repeat.yaml",
        format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://{}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"300ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
            mock.addr
        ),
    );
    let mut child = loadbench()
        .args([
            "run",
            "--allow-loopback",
            "--no-tui",
            "--repeat",
            "3",
            "--cooldown",
            "60s",
            spec.to_str().unwrap(),
        ])
        .current_dir(&tmp.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench");
    let stderr = StderrWatcher::attach(&mut child);
    // Observable readiness: the first 300ms run finished and the 60s cooldown started.
    stderr.wait_for(
        &mut child,
        "run: cooldown 60.0s before repeat 2/3",
        Duration::from_secs(30),
        "run --repeat",
    );
    let hits_after_first_run = mock.hits.load(Ordering::SeqCst);
    assert!(hits_after_first_run > 0, "the first run reached the mock");
    send_sigint(&child);
    let out = stderr.finish(child, Duration::from_secs(20), "run --repeat");
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
    // Exactly one run happened: the interrupted cooldown never led to run 2.
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("warning: completed 1 of 3 requested repeat runs"),
        "{}",
        describe(&out)
    );
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        hits_after_first_run,
        "no request after the SIGINT"
    );
}

#[cfg(unix)]
#[test]
fn schedule_once_sigint_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("schedule_sigint");
    let spec = tmp.write_file("schedule.yaml", long_http_spec(mock.addr));
    let out = interrupt(
        &[
            "schedule",
            "--once",
            "--allow-loopback",
            spec.to_str().unwrap(),
        ],
        &tmp.path,
        &mock,
        "schedule --once",
    );
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
}

#[cfg(unix)]
#[test]
fn schedule_cron_sigint_while_waiting_for_trigger_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("schedule_cron_sigint");
    let spec = tmp.write_file("schedule.yaml", long_http_spec(mock.addr));
    let mut child = loadbench()
        .args([
            "schedule",
            "--cron",
            "0 0 29 2 *",
            "--allow-loopback",
            spec.to_str().unwrap(),
        ])
        .current_dir(&tmp.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench");
    let stderr = StderrWatcher::attach(&mut child);
    // Observable readiness: pre-flight passed and the loop is sleeping until the next leap day
    // (2028-02-29 at the earliest), so the trigger can never fire during the test.
    stderr.wait_for(
        &mut child,
        "schedule: next run for '0 0 29 2 *'",
        Duration::from_secs(30),
        "schedule --cron",
    );
    send_sigint(&child);
    let out = stderr.finish(child, Duration::from_secs(20), "schedule --cron");
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("schedule: received SIGINT; stopping"),
        "{}",
        describe(&out)
    );
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "no iteration ran before the cron trigger"
    );
}

/// D2: a SIGINT during a run whose circuit breaker already tripped exits `130` (SIGINT wins)
/// and says on stderr that exit `2` was superseded. Deterministic ordering: the breaker trips
/// on 500s, the load phase ends, and the SIGINT is sent only once the (held) teardown request
/// reached the mock — i.e. strictly after the trip.
#[cfg(unix)]
#[test]
fn run_sigint_after_breaker_trip_exits_130_with_note() {
    let mock = spawn_mock_with_slow_path("500 Internal Server Error", Some("/slow-teardown"));
    let tmp = TempDir::new("breaker_sigint");
    let spec = tmp.write_file(
        "breaker_sigint.yaml",
        format!(
            r#"version: "1"
kind: "http"
target: "http://{addr}"
timeouts:
  request: "60s"
  graceful_stop: "60s"
safety:
  abort_on:
    error_rate: 0.2
    window: "10s"
    min_samples: 3
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "20s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
teardown:
  - delete: "http://{addr}/slow-teardown"
"#,
            addr = mock.addr
        ),
    );
    let mut child = loadbench()
        .args([
            "run",
            "--allow-loopback",
            "--no-tui",
            spec.to_str().unwrap(),
        ])
        .current_dir(&tmp.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench");
    let drain = PipeDrain::attach(&mut child);
    let deadline = Instant::now() + Duration::from_secs(30);
    while mock.slow_hits.load(Ordering::SeqCst) == 0 {
        if let Ok(Some(status)) = child.try_wait() {
            let out = drain.collect(&mut child);
            panic!(
                "exited with {status:?} before teardown reached the mock\n{}",
                describe(&out)
            );
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let out = drain.collect(&mut child);
            panic!("teardown never reached the mock\n{}", describe(&out));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        mock.hits.load(Ordering::SeqCst) >= 4,
        "breaker needs min_samples requests before teardown"
    );
    send_sigint(&child);
    // D11: a SIGINT that arrives after the run is already stopping (here: the breaker trip)
    // forces a hard stop that skips the remaining teardown, so the exit comes well under
    // SLOW_PATH_HOLD. The exit code is 130 either way.
    let out = wait_drained(
        child,
        drain,
        Duration::from_secs(20),
        "breaker + sigint run",
    );
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)"),
        "{}",
        describe(&out)
    );
}

#[cfg(unix)]
#[test]
fn find_limit_sigint_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("find_limit_sigint");
    let spec = tmp.write_file("find_limit.yaml", long_http_spec(mock.addr));
    let out = interrupt(
        &[
            "find-limit",
            "--allow-loopback",
            "--start-rate",
            "5",
            "--max-rate",
            "10",
            "--warmup",
            "0s",
            "--step-duration",
            "30s",
            spec.to_str().unwrap(),
        ],
        &tmp.path,
        &mock,
        "find-limit",
    );
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
}

#[cfg(unix)]
#[test]
fn replay_sigint_exits_130() {
    let mock = spawn_mock("200 OK");
    let tmp = TempDir::new("replay_sigint");
    // Two GETs recorded 60 seconds apart: the replay waits on the second one.
    let trace = tmp.write_file(
        "slow.ndjson",
        "{\"time_iso8601\": \"2024-03-01T12:00:00+00:00\", \"request\": \"GET /first HTTP/1.1\", \"host\": \"prod.example.com\"}\n{\"time_iso8601\": \"2024-03-01T12:01:00+00:00\", \"request\": \"GET /second HTTP/1.1\", \"host\": \"prod.example.com\"}\n",
    );
    let target = format!("http://{}", mock.addr);
    let out = interrupt(
        &[
            "replay",
            trace.to_str().unwrap(),
            "--target",
            &target,
            "--allow-loopback",
        ],
        &tmp.path,
        &mock,
        "replay",
    );
    assert_eq!(out.status.code(), Some(130), "{}", describe(&out));
}

#[test]
fn run_circuit_breaker_abort_still_exits_2() {
    let mock = spawn_mock("500 Internal Server Error");
    let tmp = TempDir::new("breaker");
    let spec = tmp.write_file(
        "breaker.yaml",
        format!(
            r#"version: "1"
kind: "http"
target: "http://{}"
timeouts:
  graceful_stop: "1s"
safety:
  abort_on:
    error_rate: 0.2
    window: "10s"
    min_samples: 3
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "20s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
            mock.addr
        ),
    );
    let child = loadbench()
        .args([
            "run",
            "--allow-loopback",
            "--no-tui",
            spec.to_str().unwrap(),
        ])
        .current_dir(&tmp.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench");
    let out = wait_with_timeout(child, Duration::from_secs(30), "breaker run");
    assert_eq!(out.status.code(), Some(2), "{}", describe(&out));
    assert!(
        mock.hits.load(Ordering::SeqCst) >= 3,
        "breaker needs min_samples requests"
    );
}
