//! `loadbench validate` behaviour for `kind: llm` across feature builds (M6-F1-S1).

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn validate_llm_example_exits_3_without_the_llm_feature() {
    for example in [
        "examples/llm-chat.yaml",
        "examples/llm-openai-chat.yaml",
        "examples/llm-prompt-dataset.yaml",
        "examples/llm-agentic-loop.yaml",
    ] {
        validate_example(example);
    }
}

fn validate_example(example: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["validate", "--allow-unresolved-env", example])
        .current_dir(repo_root())
        .output()
        .expect("run loadbench validate");
    let code = out.status.code();
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if cfg!(feature = "llm") {
        assert_eq!(code, Some(0), "{example}: {text}");
    } else {
        assert_eq!(code, Some(3), "{example}: {text}");
        assert!(text.contains("llm"), "{text}");
    }
}

/// D7: `agentic_loop` tool round-tripping is only implemented for `openai_chat` and
/// `anthropic_messages`; other profiles exit 3 at validation (and slim builds exit 3 for the
/// missing `llm` feature).
#[test]
fn validate_agentic_loop_with_unsupported_profile_exits_3() {
    let dir = std::env::temp_dir().join(format!("lb_m6_117_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("agentic-gemini.yaml");
    std::fs::write(
        &path,
        r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "agent"
    steps:
      - sse:
          path: "/v1beta/models/m:streamGenerateContent?alt=sse"
          profile: "gemini_sse"
          llm: { prompt: "p", max_tokens: 8 }
          agentic_loop: { max_turns: 2, max_context_tokens: 100 }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["validate"])
        .arg(&path)
        .current_dir(repo_root())
        .output()
        .expect("run loadbench validate");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(3), "{text}");
    if cfg!(feature = "llm") {
        assert!(text.contains("agentic_loop"), "{text}");
        assert!(text.contains("gemini_sse"), "{text}");
    } else {
        assert!(text.contains("llm"), "{text}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Every request gets one OpenAI-style completion with usage (prompt 11 incl. 4 cached,
/// completion 3 incl. 1 reasoning).
#[cfg(feature = "llm")]
fn spawn_blocking_llm_server() -> std::net::SocketAddr {
    spawn_blocking_sse_server(|_body| {
        vec![
            r#"{"choices":[{"index":0,"delta":{"content":"Hello world"},"finish_reason":"stop"}]}"#.to_string(),
            r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#.to_string(),
            "[DONE]".to_string(),
        ]
    })
}

/// Agentic mock: a request without tool results gets one `get_weather` tool call, a request
/// carrying tool results gets a final `stop` answer. Every turn reports prompt 10 / completion 5.
#[cfg(feature = "llm")]
fn spawn_blocking_agentic_llm_server() -> std::net::SocketAddr {
    spawn_blocking_sse_server(|body| {
        let usage =
            r#"{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#.to_string();
        let first = if String::from_utf8_lossy(body).contains(r#""role":"tool""#) {
            r#"{"choices":[{"index":0,"delta":{"content":"sunny"},"finish_reason":"stop"}]}"#
                .to_string()
        } else {
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_0","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}"}}]},"finish_reason":"tool_calls"}]}"#
                .to_string()
        };
        vec![first, usage, "[DONE]".to_string()]
    })
}

/// Minimal blocking SSE server: every request gets the `data:` frames `frames(request_body)`
/// returns, then the connection closes.
#[cfg(feature = "llm")]
fn spawn_blocking_sse_server(frames: fn(&[u8]) -> Vec<String>) -> std::net::SocketAddr {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let frames = frames(&body);
                let mut out = String::from(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
                );
                for f in &frames {
                    out.push_str(&format!("data: {f}\n\n"));
                }
                let mut stream = stream;
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    addr
}

#[cfg(feature = "llm")]
#[test]
fn run_max_cost_usd_stops_with_exit_2_and_records_estimated_cost() {
    let addr = spawn_blocking_llm_server();
    let dir = std::env::temp_dir().join(format!("loadbench_m6_cost_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let spec = dir.join("llm-cost.yaml");
    let report = dir.join("report.json");
    std::fs::write(
        &spec,
        format!(
            r#"version: "1"
kind: "llm"
target: "http://{addr}"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "30s"
scenarios:
  - name: "chat"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", max_tokens: 10, stream: true }}
"#
        ),
    )
    .expect("write spec");
    let started = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "run",
            "--no-tui",
            "--allow-loopback",
            "--max-cost-usd",
            "0.00005",
        ])
        .arg(&spec)
        .arg("--output-json")
        .arg(&report)
        .output()
        .expect("run loadbench");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(25),
        "the cost breaker must stop the 30s phase early: {text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).expect("report")).expect("json");
    let cost = &json["summary"]["llm_cost"];
    assert_eq!(cost["budget_exhausted"], true, "{json}");
    assert_eq!(cost["max_estimated_cost_nano_usd"], 50_000, "{json}");
    let spent = cost["estimated_cost_nano_usd"].as_u64().expect("spent");
    // 7*1000 + 4*1000 + 2*2000 + 1*2000 = 17_000 nano-USD per completed call.
    assert!(
        spent > 0 && spent <= 50_000 && spent.is_multiple_of(17_000),
        "{json}"
    );
    assert!(
        cost["reservations_denied"].as_u64().unwrap_or(0) >= 1,
        "{json}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_rejects_unpriced_non_loopback_llm_model_with_exit_3() {
    let dir = std::env::temp_dir().join(format!("loadbench_m6_unpriced_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let spec = dir.join("llm-unpriced.yaml");
    std::fs::write(
        &spec,
        r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: { model: "unpriced-model", max_tokens: 8 }
"#,
    )
    .expect("write spec");
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["run", "--no-tui", "--dry-run"])
        .arg(&spec)
        .output()
        .expect("run loadbench");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    if cfg!(feature = "llm") {
        assert!(stderr.contains("pricing"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// M6 integration: every `agentic_loop` turn reserves against the `--max-cost-usd` ledger, so
/// an agentic run trips the cost breaker (exit 2) and reports `summary.llm_cost` alongside the
/// `llm_*` and `agent_*` metrics.
#[cfg(feature = "llm")]
#[test]
fn agentic_run_max_cost_usd_trips_exit_2_with_llm_and_agent_metrics() {
    let addr = spawn_blocking_agentic_llm_server();
    let dir =
        std::env::temp_dir().join(format!("loadbench_m6_agentic_cost_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let spec = dir.join("agentic-cost.yaml");
    let report = dir.join("report.json");
    std::fs::write(
        &spec,
        format!(
            r#"version: "1"
kind: "llm"
target: "http://{addr}"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "30s"
scenarios:
  - name: "agent"
    steps:
      - name: "task"
        sse:
          path: "/v1/chat/completions"
          llm:
            model: "test-model"
            prompt: "What is the weather in Paris?"
            max_tokens: 16
            tools:
              - name: "get_weather"
                parameters: {{ type: "object", properties: {{ city: {{ type: "string" }} }} }}
          agentic_loop:
            max_turns: 3
            max_context_tokens: 10000
            tool_handlers:
              get_weather: {{ mock: {{ latency: "1ms", result: {{ temp_c: 21 }} }} }}
"#
        ),
    )
    .expect("write spec");
    let started = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "run",
            "--no-tui",
            "--allow-loopback",
            "--max-cost-usd",
            "0.0005",
        ])
        .arg(&spec)
        .arg("--output-json")
        .arg(&report)
        .output()
        .expect("run loadbench");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(25),
        "the cost breaker must stop the 30s phase early: {text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).expect("report")).expect("json");
    let cost = &json["summary"]["llm_cost"];
    assert_eq!(cost["budget_exhausted"], true, "{json}");
    assert_eq!(cost["max_estimated_cost_nano_usd"], 500_000, "{json}");
    // 10 * 1000 + 5 * 2000 = 20_000 nano-USD per settled turn.
    let spent = cost["estimated_cost_nano_usd"].as_u64().expect("spent");
    assert!(
        (20_000..=500_000).contains(&spent) && spent.is_multiple_of(20_000),
        "{json}"
    );
    let settled = cost["calls_settled"].as_u64().expect("settled");
    assert_eq!(spent, settled * 20_000, "{json}");
    let metrics = &json["summary"]["metrics"];
    // Every settled turn is an LLM request in the telemetry.
    assert_eq!(
        metrics["llm_requests"]["mean"].as_f64(),
        Some(settled as f64),
        "{json}"
    );
    assert_eq!(
        metrics["llm_tool_call_valid_rate"]["mean"].as_f64(),
        Some(1.0),
        "{json}"
    );
    assert!(metrics.get("agent_turns").is_some(), "{json}");
    assert!(metrics.get("agent_task_success_rate").is_some(), "{json}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review round 1, finding 11: an invalid `--max-cost-usd` (`NaN`, `Inf`, `<= 0`, garbage) is an
/// invalid CLI argument and exits `3`, never clap's default `2`, which loadbench reserves for
/// "threshold breached / LLM cost cap reached". `--help` / `--version` still exit `0`.
#[test]
fn invalid_max_cost_usd_exits_3_not_the_cost_cap_exit_2() {
    let example = "examples/llm-chat.yaml";
    for bad in ["nan", "inf", "-1", "0", "five"] {
        let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
            .args(["run", "--no-tui", example])
            .arg(format!("--max-cost-usd={bad}"))
            .current_dir(repo_root())
            .output()
            .expect("run loadbench");
        let text = format!(
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(3), "--max-cost-usd {bad}: {text}");
        assert!(text.contains("--max-cost-usd"), "{bad}: {text}");
    }
    // Unknown flags are invalid CLI arguments too.
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["run", "--definitely-not-a-flag", example])
        .current_dir(repo_root())
        .output()
        .expect("run loadbench");
    assert_eq!(out.status.code(), Some(3));
    for ok in [["--help"], ["--version"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
            .args(ok)
            .output()
            .expect("run loadbench");
        assert_eq!(out.status.code(), Some(0), "{ok:?}");
        assert!(!out.stdout.is_empty(), "{ok:?}");
    }
}

#[cfg(feature = "llm")]
struct TempTestDir(PathBuf);

#[cfg(feature = "llm")]
impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(feature = "llm")]
impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "llm")]
fn write_loopback_llm_spec(path: &std::path::Path, addr: std::net::SocketAddr, phase_yaml: &str) {
    std::fs::write(
        path,
        format!(
            r#"version: "1"
kind: "llm"
target: "http://{addr}"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - {phase_yaml}
scenarios:
  - name: "chat"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", max_tokens: 10, stream: true }}
"#
        ),
    )
    .expect("write loopback llm spec");
}

#[cfg(all(feature = "llm", feature = "cluster"))]
#[test]
fn coordinator_max_cost_usd_subprocess_e2e() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let llm_addr = spawn_blocking_llm_server();
    let dir = TempTestDir::new("lb_m6_coord_cost_e2e");
    let coord_dir = dir.path().join("coord");
    let w1_dir = dir.path().join("w1");
    let w2_dir = dir.path().join("w2");
    std::fs::create_dir_all(&coord_dir).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    let spec = coord_dir.join("llm-coord.yaml");
    write_loopback_llm_spec(
        &spec,
        llm_addr,
        r#"{ name: "steady", executor: "constant-vus", vus: 2, duration: "20s" }"#,
    );

    let bin = env!("CARGO_BIN_EXE_loadbench");
    let mut coord_child = Command::new(bin)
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
            "--max-cost-usd",
            "0.0001",
            "--spec",
        ])
        .arg(&spec)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator");

    let coord_stdout = coord_child.stdout.take().expect("coord stdout");
    let mut reader = BufReader::new(coord_stdout);
    let mut listen_addr = None;
    let listen_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < listen_deadline {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if let Some(rest) = line.trim().strip_prefix("coordinator listening on ") {
                    listen_addr = Some(rest.trim().to_string());
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let Some(coord_addr) = listen_addr else {
        let _ = coord_child.kill();
        let out = coord_child.wait_with_output().unwrap();
        panic!(
            "coordinator did not print listening addr; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let connect_url = format!("http://{coord_addr}");
    let mut w1_child = Command::new(bin)
        .current_dir(&w1_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "w1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker w1");
    let mut w2_child = Command::new(bin)
        .current_dir(&w2_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "w2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker w2");

    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let mut coord_status = None;
    let mut w1_status = None;
    let mut w2_status = None;
    while Instant::now() < deadline {
        if coord_status.is_none() {
            coord_status = coord_child.try_wait().unwrap();
        }
        if w1_status.is_none() {
            w1_status = w1_child.try_wait().unwrap();
        }
        if w2_status.is_none() {
            w2_status = w2_child.try_wait().unwrap();
        }
        if coord_status.is_some() && w1_status.is_some() && w2_status.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    if coord_status.is_none() {
        let _ = coord_child.kill();
    }
    if w1_status.is_none() {
        let _ = w1_child.kill();
    }
    if w2_status.is_none() {
        let _ = w2_child.kill();
    }
    let coord_out = coord_child.wait_with_output().unwrap();
    let w1_out = w1_child.wait_with_output().unwrap();
    let w2_out = w2_child.wait_with_output().unwrap();

    let coord_stderr = String::from_utf8_lossy(&coord_out.stderr);
    assert_eq!(
        coord_status.map(|s| s.code()),
        Some(Some(2)),
        "coordinator must exit 2 on cost breach; stderr={coord_stderr}"
    );
    assert!(
        coord_stderr.contains("LLM cost circuit breaker tripped"),
        "expected cost breaker message on stderr: {coord_stderr}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "cost breaker should stop 20s phase early"
    );
    assert_eq!(
        w1_status.map(|s| s.code()),
        Some(Some(0)),
        "w1 stderr={}",
        String::from_utf8_lossy(&w1_out.stderr)
    );
    assert_eq!(
        w2_status.map(|s| s.code()),
        Some(Some(0)),
        "w2 stderr={}",
        String::from_utf8_lossy(&w2_out.stderr)
    );
}

#[cfg(feature = "llm")]
#[test]
fn find_limit_max_cost_usd_stops_with_exit_2() {
    let addr = spawn_blocking_llm_server();
    let dir = TempTestDir::new("lb_m6_find_limit_cost_e2e");
    let spec = dir.path().join("find-limit-cost.yaml");
    let report = dir.path().join("find-limit-report.json");
    write_loopback_llm_spec(
        &spec,
        addr,
        r#"{ name: "p", executor: "constant-vus", vus: 1, duration: "2s" }"#,
    );

    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "find-limit",
            "--allow-loopback",
            "--start-rate",
            "20",
            "--max-rate",
            "100",
            "--step-duration",
            "2s",
            "--warmup",
            "0s",
            "--cooldown",
            "0s",
            "--max-probes",
            "5",
            "--max-cost-usd",
            "0.00005",
            "--output",
        ])
        .arg(&report)
        .arg(&spec)
        .output()
        .expect("run find-limit");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");

    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).expect("report")).expect("json");
    assert_eq!(json["capacity"]["stop_reason"], "aborted", "{json}");
    let cost = &json["summary"]["llm_cost"];
    assert_eq!(cost["budget_exhausted"], true, "{json}");
    assert_eq!(cost["max_estimated_cost_nano_usd"], 50_000, "{json}");
    let spent = cost["estimated_cost_nano_usd"].as_u64().expect("spent");
    assert!(
        spent > 0 && spent <= 50_000 && spent.is_multiple_of(17_000),
        "{json}"
    );
}

#[cfg(feature = "llm")]
#[test]
fn schedule_once_max_cost_usd_stops_with_exit_2_and_alerts() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::{Arc, Mutex};

    let llm_addr = spawn_blocking_llm_server();
    let dir = TempTestDir::new("lb_m6_schedule_cost_e2e");
    let spec = dir.path().join("schedule-cost.yaml");
    write_loopback_llm_spec(
        &spec,
        llm_addr,
        r#"{ name: "steady", executor: "constant-vus", vus: 1, duration: "20s" }"#,
    );

    let wh_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind webhook");
    let wh_addr = wh_listener.local_addr().unwrap();
    let payloads = Arc::new(Mutex::new(Vec::<String>::new()));
    let payloads_srv = Arc::clone(&payloads);
    std::thread::spawn(move || {
        for stream in wh_listener.incoming() {
            let Ok(stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            payloads_srv
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).to_string());
            let mut stream = stream;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = stream.flush();
        }
    });

    let started = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "schedule",
            "--once",
            "--allow-loopback",
            "--max-cost-usd",
            "0.00005",
            "--webhook",
            &format!("http://{wh_addr}/alert"),
        ])
        .arg(&spec)
        .output()
        .expect("run schedule");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(15),
        "cost breaker should stop 20s phase early: {text}"
    );
    let received = payloads.lock().unwrap();
    assert!(
        !received.is_empty(),
        "expected webhook alert payload on circuit breaker trip"
    );
    assert!(
        received[0].contains("circuit breaker tripped"),
        "unexpected webhook payload: {}",
        received[0]
    );
}

#[cfg(all(feature = "llm", feature = "mcp"))]
struct McpStdioHarness {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    lines_rx: std::sync::mpsc::Receiver<String>,
    next_id: u64,
}

#[cfg(all(feature = "llm", feature = "mcp"))]
impl McpStdioHarness {
    fn spawn(args: &[&str]) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let mut child = Command::new(env!("CARGO_BIN_EXE_loadbench"))
            .arg("mcp")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn loadbench mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = child.stdout.take().expect("mcp stdout");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if !line.trim().is_empty() && tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut harness = Self {
            child,
            stdin,
            lines_rx: rx,
            next_id: 1,
        };
        harness.initialize();
        harness
    }

    fn send_json(&mut self, msg: &serde_json::Value) {
        use std::io::Write;
        writeln!(self.stdin, "{msg}").expect("write mcp stdin");
        self.stdin.flush().expect("flush mcp stdin");
    }

    fn recv_json(&mut self) -> serde_json::Value {
        let line = self
            .lines_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("mcp response timeout");
        serde_json::from_str(&line).expect("parse mcp json-rpc response")
    }

    fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "m6-llm-e2e", "version": "0.6.0" }
            }
        }));
        let resp = self.recv_json();
        assert_eq!(resp["id"], id, "unexpected init response: {resp}");
        self.send_json(&serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    fn validate_spec(&mut self, spec_yaml: &str) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "validate_spec",
                "arguments": { "spec_yaml": spec_yaml }
            }
        }));
        let resp = self.recv_json();
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error: {resp}"
        );
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("validate_spec tool text");
        serde_json::from_str(text).expect("validate_spec JSON payload")
    }
}

#[cfg(all(feature = "llm", feature = "mcp"))]
impl Drop for McpStdioHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(feature = "llm", feature = "mcp"))]
#[test]
fn mcp_allow_external_llm_subprocess_e2e() {
    let dir = TempTestDir::new("lb_m6_mcp_external_llm_e2e");
    let workspace_str = dir.path().to_string_lossy().to_string();

    // (a) `--allow-external-llm` without `--max-cost-usd` or `--policy` cap exits 3.
    let no_cap = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "mcp",
            "--workspace-root",
            &workspace_str,
            "--allow-external-llm",
        ])
        .output()
        .expect("run mcp without cap");
    let no_cap_err = String::from_utf8_lossy(&no_cap.stderr);
    assert_eq!(no_cap.status.code(), Some(3), "{no_cap_err}");
    assert!(
        no_cap_err.contains("--allow-external-llm") && no_cap_err.contains("--max-cost-usd"),
        "{no_cap_err}"
    );

    let external_spec = |max_tokens: &str| {
        format!(
            r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - {{ name: "p", executor: "constant-vus", vus: 1, duration: "1s" }}
scenarios:
  - name: "chat"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", stream: true{max_tokens} }}
"#
        )
    };

    // (b) Without `--allow-external-llm`, `validate_spec` rejects external LLM targets.
    {
        let mut mcp_default =
            McpStdioHarness::spawn(&["--workspace-root", &workspace_str, "--allow-loopback"]);
        let res = mcp_default.validate_spec(&external_spec(", max_tokens: 16"));
        assert_eq!(res["valid"], false, "{res}");
        assert!(
            res.to_string().contains("allow_external_llm")
                || res.to_string().contains("--allow-external-llm"),
            "{res}"
        );
    }

    // (c) With `--allow-external-llm --max-cost-usd 1.0 --policy`, strict `max_tokens` and
    // operator pricing floors are enforced.
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "pricing:\n  test-model:\n    input_per_1m: 1\n    output_per_1m: 2\n",
    )
    .expect("write policy");
    let policy_str = policy_path.to_string_lossy().to_string();
    let mut mcp_ext = McpStdioHarness::spawn(&[
        "--workspace-root",
        &workspace_str,
        "--allow-loopback",
        "--allow-external-llm",
        "--max-cost-usd",
        "1.0",
        "--policy",
        &policy_str,
    ]);
    let missing_max = mcp_ext.validate_spec(&external_spec(""));
    assert_eq!(missing_max["valid"], false, "{missing_max}");
    assert!(
        missing_max.to_string().contains("max_tokens"),
        "{missing_max}"
    );
    let valid = mcp_ext.validate_spec(&external_spec(", max_tokens: 16"));
    assert_eq!(valid["valid"], true, "{valid}");
}

#[cfg(feature = "llm")]
#[test]
fn run_repeat_shares_cumulative_cost_ledger_and_stops_early_with_exit_2() {
    let addr = spawn_blocking_llm_server();
    let dir = TempTestDir::new("lb_m6_repeat_cost_e2e");
    let spec = dir.path().join("repeat-cost.yaml");
    let report = dir.path().join("repeat-report.json");
    write_loopback_llm_spec(
        &spec,
        addr,
        r#"{ name: "steady", executor: "constant-arrival-rate", rate: 4, duration: "300ms" }"#,
    );

    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "run",
            "--no-tui",
            "--allow-loopback",
            "--repeat",
            "5",
            "--cooldown",
            "0s",
            "--max-cost-usd",
            "0.00005",
            "--output-json",
        ])
        .arg(&report)
        .arg(&spec)
        .output()
        .expect("run loadbench --repeat");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");

    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).expect("report")).expect("json");
    let cost = &json["summary"]["llm_cost"];
    assert_eq!(cost["budget_exhausted"], true, "{json}");
    assert_eq!(cost["max_estimated_cost_nano_usd"], 50_000, "{json}");
    let spent = cost["estimated_cost_nano_usd"].as_u64().expect("spent");
    assert!(
        spent > 0 && spent <= 50_000 && spent.is_multiple_of(17_000),
        "{json}"
    );
    let repeat_runs = json["repeat_runs"].as_array().expect("repeat_runs array");
    assert!(
        !repeat_runs.is_empty() && repeat_runs.len() < 5,
        "expected early stop before 5 repeat runs: {json}"
    );
}
