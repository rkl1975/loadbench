//! `loadbench validate` behaviour for `kind: llm` across feature builds (M6-F1-S1).

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn validate_llm_example_exits_3_without_the_llm_feature() {
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "validate",
            "--allow-unresolved-env",
            "examples/llm-chat.yaml",
        ])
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
        assert_eq!(code, Some(0), "{text}");
    } else {
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("llm"), "{text}");
    }
}

/// Minimal blocking SSE server: every request gets one OpenAI-style completion with usage
/// (prompt 11 incl. 4 cached, completion 3 incl. 1 reasoning), then the connection closes.
#[cfg(feature = "llm")]
fn spawn_blocking_llm_server() -> std::net::SocketAddr {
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
                let frames = [
                    r#"{"choices":[{"index":0,"delta":{"content":"Hello world"},"finish_reason":"stop"}]}"#,
                    r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#,
                    "[DONE]",
                ];
                let mut out = String::from(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
                );
                for f in frames {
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
