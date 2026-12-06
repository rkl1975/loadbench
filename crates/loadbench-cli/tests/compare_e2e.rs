//! E2E tests for `loadbench run --repeat/--cooldown` and `loadbench compare` (M7, #128/#129).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use loadbench_core::safety::Redactor;
use loadbench_report::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RepeatRunSample, RunHistoryStore,
    RunReport, RunSummary, SCHEMA_VERSION,
};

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
            "loadbench_compare_e2e_{label}_{}_{nanos}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str]) -> (Option<i32>, String, String) {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(args)
        .output()
        .expect("spawn loadbench");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Minimal keep-alive HTTP/1.1 mock server answering every request with `200 ok`.
fn spawn_mock_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..pos + 4);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok";
                        if stream.write_all(resp.as_bytes()).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn write_spec(dir: &Path, addr: SocketAddr) -> PathBuf {
    let path = dir.join("loadbench.yaml");
    std::fs::write(
        &path,
        format!(
            r#"version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "s"
    steps:
      - name: "root"
        get: "/"
        checks:
          - status: 200
"#
        ),
    )
    .unwrap();
    path
}

fn lat(p95: f64) -> LatencyStats {
    LatencyStats {
        samples: 100,
        p50: p95 / 2.0,
        p95,
        p99: p95 * 1.2,
        ..Default::default()
    }
}

fn synthetic_report(id: &str, ts: &str, p95s: &[f64]) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: id.to_string(),
        timestamp: ts.to_string(),
        target: "http://127.0.0.1:1".to_string(),
        duration_secs: 5.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 100,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 20.0,
            iterations_total: 100,
            retries_total: 0,
            http_req_duration_ms: lat(p95s[0]),
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: if p95s.len() > 1 {
            p95s.iter()
                .enumerate()
                .map(|(i, v)| RepeatRunSample {
                    run_index: i,
                    http_req_duration_ms: lat(*v),
                    metrics: BTreeMap::new(),
                    error_rate: None,
                    http_reqs_total: None,
                })
                .collect()
        } else {
            vec![]
        },
        capacity: None,
    }
}

fn seed(store: &mut RunHistoryStore, id: &str, ts: &str, tag: &str, p95s: &[f64]) {
    let redactor = Redactor::new();
    store
        .upsert_run(&synthetic_report(id, ts, p95s), &redactor)
        .unwrap();
    store.tag_run(id, vec![tag.to_string()]).unwrap();
}

#[test]
fn run_repeat_fills_repeat_runs_waits_cooldowns_and_persists_one_report() {
    let addr = spawn_mock_server();
    let dir = TempDir::new("repeat");
    let spec = write_spec(dir.path(), addr);
    let runs_dir = dir.path().join("runs");
    let out_json = dir.path().join("out.json");

    let started = Instant::now();
    let (code, stdout, stderr) = run_cli(&[
        "run",
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--no-tui",
        "--repeat",
        "3",
        "--cooldown",
        "300ms",
        "--runs-dir",
        runs_dir.to_str().unwrap(),
        "--tag",
        "e2e",
        "--output-json",
        out_json.to_str().unwrap(),
    ]);
    let elapsed = started.elapsed();
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    // Two cooldown pauses of 300ms lower-bound the wall clock (no upper bound: loaded CI).
    assert!(elapsed.as_millis() >= 600, "elapsed={elapsed:?}");

    let report = RunReport::from_json_file(&out_json).unwrap();
    assert_eq!(report.repeat_runs.len(), 3, "stdout={stdout}");
    let idx: Vec<usize> = report.repeat_runs.iter().map(|r| r.run_index).collect();
    assert_eq!(idx, vec![0, 1, 2]);
    assert!(
        report
            .repeat_runs
            .iter()
            .all(|r| r.http_req_duration_ms.samples > 0)
    );

    let store = RunHistoryStore::open(&runs_dir, &Redactor::new()).unwrap();
    assert_eq!(store.list_runs().len(), 1, "exactly one persisted report");
    let entry = &store.list_runs()[0];
    assert_eq!(entry.run_id, report.run_id);
    assert_eq!(entry.tags, vec!["e2e"]);
    let persisted = store.load_report(&entry.run_id, &Redactor::new()).unwrap();
    assert_eq!(persisted.repeat_runs.len(), 3);
    assert_eq!(store.baseline_window("e2e", 5, &[]).len(), 1);
}

#[test]
fn run_repeat_one_leaves_repeat_runs_empty() {
    let addr = spawn_mock_server();
    let dir = TempDir::new("single");
    let spec = write_spec(dir.path(), addr);
    let out_json = dir.path().join("out.json");
    let (code, stdout, stderr) = run_cli(&[
        "run",
        spec.to_str().unwrap(),
        "--allow-loopback",
        "--no-tui",
        "--output-json",
        out_json.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    let report = RunReport::from_json_file(&out_json).unwrap();
    assert!(report.repeat_runs.is_empty());
}

#[test]
fn run_repeat_stops_at_operator_max_duration_and_warns() {
    let addr = spawn_mock_server();
    let dir = TempDir::new("ceiling");
    let spec = write_spec(dir.path(), addr);
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "max_duration: 1\ncidrs:\n  allow_loopback: true\n").unwrap();
    let out_json = dir.path().join("out.json");
    let (code, stdout, stderr) = run_cli(&[
        "run",
        spec.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--no-tui",
        "--repeat",
        "50",
        "--cooldown",
        "400ms",
        "--output-json",
        out_json.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("of 50 requested repeat runs"),
        "stderr={stderr}"
    );
    let report = RunReport::from_json_file(&out_json).unwrap();
    assert!(
        !report.repeat_runs.is_empty() && report.repeat_runs.len() < 50,
        "len={}",
        report.repeat_runs.len()
    );
}

fn seed_main_history(store: &mut RunHistoryStore) {
    seed(
        store,
        "base-1",
        "2026-11-27T10:00:00Z",
        "main",
        &[100.0, 102.0, 98.0, 101.0, 99.0],
    );
    seed(
        store,
        "base-2",
        "2026-11-27T11:00:00Z",
        "main",
        &[103.0, 97.0, 100.5, 99.5, 101.5],
    );
}

#[test]
fn compare_exits_1_on_clear_regression_from_history_and_renders_all_formats() {
    let dir = TempDir::new("regress");
    let runs_dir = dir.path().join("runs");
    let mut store = RunHistoryStore::open(&runs_dir, &Redactor::new()).unwrap();
    seed_main_history(&mut store);
    seed(
        &mut store,
        "pr-1",
        "2026-11-27T12:00:00Z",
        "pr",
        &[130.0, 128.0, 133.0, 131.0, 129.0],
    );

    let common = [
        "compare",
        "--runs-dir",
        runs_dir.to_str().unwrap(),
        "--baseline-tag",
        "main",
        "--last-n",
        "5",
        "--current-tag",
        "pr",
    ];
    let (code, stdout, stderr) = run_cli(&common);
    assert_eq!(code, Some(1), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("REGRESSION"), "stdout={stdout}");

    let mut json_args = common.to_vec();
    json_args.extend(["--format", "json"]);
    let (code, stdout, _) = run_cli(&json_args);
    assert_eq!(code, Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["verdict"], "regression");

    let out_xml = dir.path().join("compare.xml");
    let mut xml_args = common.to_vec();
    xml_args.extend(["--format", "junit", "--output", out_xml.to_str().unwrap()]);
    let (code, _, _) = run_cli(&xml_args);
    assert_eq!(code, Some(1));
    let xml = std::fs::read_to_string(&out_xml).unwrap();
    assert!(xml.contains("<failure"), "xml={xml}");
}

#[test]
fn compare_exits_0_when_no_regression_and_excludes_current_from_baseline() {
    let dir = TempDir::new("pass");
    let runs_dir = dir.path().join("runs");
    let mut store = RunHistoryStore::open(&runs_dir, &Redactor::new()).unwrap();
    seed_main_history(&mut store);
    // The current run is tagged "main" too: it must not count towards its own baseline.
    seed(
        &mut store,
        "now",
        "2026-11-27T12:00:00Z",
        "main",
        &[100.5, 99.0, 101.0, 100.0, 102.0],
    );
    let (code, stdout, stderr) = run_cli(&[
        "compare",
        "--runs-dir",
        runs_dir.to_str().unwrap(),
        "--baseline-tag",
        "main",
        "--current-tag",
        "main",
    ]);
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("PASS"), "stdout={stdout}");
}

#[test]
fn compare_with_too_few_samples_exits_0_and_warns_inconclusive() {
    let dir = TempDir::new("inconclusive");
    let base = dir.path().join("base.json");
    let cur = dir.path().join("cur.json");
    let redactor = Redactor::new();
    std::fs::write(
        &base,
        synthetic_report("b", "2026-11-27T10:00:00Z", &[100.0])
            .to_json_string(&redactor)
            .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &cur,
        synthetic_report("c", "2026-11-27T11:00:00Z", &[300.0])
            .to_json_string(&redactor)
            .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = run_cli(&[
        "compare",
        "--baseline",
        base.to_str().unwrap(),
        "--current",
        cur.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    assert!(stderr.contains("inconclusive"), "stderr={stderr}");
    assert!(stdout.contains("INCONCLUSIVE"), "stdout={stdout}");
}

#[test]
fn compare_usage_and_io_errors_use_exit_codes_3_and_4() {
    let (code, _, stderr) = run_cli(&["compare"]);
    assert_eq!(code, Some(3), "stderr={stderr}");
    let (code, _, stderr) = run_cli(&[
        "compare",
        "--baseline",
        "/nonexistent/loadbench-base.json",
        "--current",
        "/nonexistent/loadbench-cur.json",
    ]);
    assert_eq!(code, Some(4), "stderr={stderr}");
}

#[test]
fn run_repeat_skips_cooldown_when_exceeding_max_duration() {
    let addr = spawn_mock_server();
    let dir = TempDir::new("cooldown_cap");
    let spec = write_spec(dir.path(), addr);
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "max_duration: 1\ncidrs:\n  allow_loopback: true\n").unwrap();
    let out_json = dir.path().join("out.json");

    let started = Instant::now();
    let (code, stdout, stderr) = run_cli(&[
        "run",
        spec.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--no-tui",
        "--repeat",
        "5",
        "--cooldown",
        "10s",
        "--output",
        out_json.to_str().unwrap(),
    ]);
    let elapsed = started.elapsed();
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    assert!(
        elapsed.as_secs_f64() < 3.0,
        "expected prompt exit without sleeping 10s cooldown, took {elapsed:?}"
    );
    assert!(
        stderr.contains("(operator max_duration of 1s reached)"),
        "expected max_duration warning suffix in stderr: {stderr}"
    );
    let report = RunReport::from_json_file(&out_json).unwrap();
    assert_eq!(report.repeat_runs.len(), 1);
}

#[test]
fn open_loop_run_repeat_preserves_co_duration_and_compare_accepts_it() {
    let addr = spawn_mock_server();
    let dir = TempDir::new("open_loop_co");
    let spec = dir.path().join("open_loop.yaml");
    std::fs::write(
        &spec,
        format!(
            r#"version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "200ms"
scenarios:
  - name: "s"
    steps:
      - name: "root"
        get: "/"
        checks:
          - status: 200
"#
        ),
    )
    .unwrap();
    let base_json = dir.path().join("base.json");
    let cur_json = dir.path().join("cur.json");
    for out in [&base_json, &cur_json] {
        let (code, stdout, stderr) = run_cli(&[
            "run",
            spec.to_str().unwrap(),
            "--allow-loopback",
            "--no-tui",
            "--repeat",
            "3",
            "--output-json",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
        let report = RunReport::from_json_file(out).unwrap();
        assert_eq!(report.repeat_runs.len(), 3);
        for sample in &report.repeat_runs {
            let co = sample
                .metrics
                .get("iteration_co_duration")
                .expect("iteration_co_duration in repeat_runs[].metrics");
            assert_eq!(co.unit, "ms");
            assert!(co.stats.samples > 0);
        }
    }

    let (code, stdout, stderr) = run_cli(&[
        "compare",
        "--baseline",
        base_json.to_str().unwrap(),
        "--current",
        cur_json.to_str().unwrap(),
        "--metric",
        "iteration_co_duration",
        "--quantile",
        "p95",
        "--format",
        "json",
    ]);
    assert!(
        code == Some(0) || code == Some(1),
        "code={code:?}\nstdout={stdout}\nstderr={stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["results"][0]["metric"], "iteration_co_duration", "{v}");
    assert_eq!(
        v["results"][0]["baseline_samples"].as_u64().unwrap()
            + v["results"][0]["baseline_outliers_removed"]
                .as_u64()
                .unwrap(),
        3,
        "{v}"
    );
    assert_eq!(
        v["results"][0]["current_samples"].as_u64().unwrap()
            + v["results"][0]["current_outliers_removed"]
                .as_u64()
                .unwrap(),
        3,
        "{v}"
    );

    // Verify `--metric error_rate --quantile value` is accepted by compare CLI validation.
    let (code, stdout, stderr) = run_cli(&[
        "compare",
        "--baseline",
        base_json.to_str().unwrap(),
        "--current",
        cur_json.to_str().unwrap(),
        "--metric",
        "error_rate",
        "--quantile",
        "value",
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0), "stdout={stdout}\nstderr={stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["results"][0]["metric"], "error_rate", "{v}");
    assert_eq!(v["results"][0]["quantile"], "value", "{v}");
}
