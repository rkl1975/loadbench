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
