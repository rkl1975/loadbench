//! Offline tests for the M7 MCP tools `find_limit` and `replay` (ADR-0013) and for
//! `kind: replay` specs under the MCP sandbox. Local mock servers only; dummy secrets only.

use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use loadbench_core::safety::{CidrPermissions, OperatorPolicy};
use loadbench_mcp::{
    McpSandbox, McpSandboxConfig, RunRegistry, all_tools, dispatch_tool, get_tool_by_name,
};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_mcp_m7_{label}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>;

/// Mock target recording `(method, path+query, headers)` of every request it receives.
async fn spawn_recording_server() -> (SocketAddr, Seen) {
    let seen: Seen = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_srv = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_string(),
                                    v.to_str().unwrap_or_default().to_string(),
                                )
                            })
                            .collect();
                        seen.lock().unwrap().push((
                            req.method().to_string(),
                            req.uri()
                                .path_and_query()
                                .map(ToString::to_string)
                                .unwrap_or_default(),
                            headers,
                        ));
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(http_body_util::Full::new(bytes::Bytes::from("ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(TokioIo::new(stream), svc)
                .await;
            });
        }
    });
    (addr, seen)
}

fn loopback_policy(
    addr: SocketAddr,
    max_rps: Option<u64>,
    max_duration: Option<u64>,
) -> OperatorPolicy {
    OperatorPolicy {
        allow_hosts: Some(vec!["127.0.0.1".to_string()]),
        max_rps,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..Default::default()
        },
        max_duration,
        ..Default::default()
    }
}

fn sandbox(workspace: &Path, policy: OperatorPolicy) -> McpSandbox {
    McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.to_path_buf(),
        operator_policy: policy,
        ..Default::default()
    })
    .unwrap()
}

fn args(value: Value) -> Option<Map<String, Value>> {
    value.as_object().cloned()
}

fn parse_tool_json(res: rmcp::model::CallToolResult) -> Value {
    let text = res.content[0].as_text().expect("text block").text.as_str();
    serde_json::from_str(text).expect("valid JSON tool response")
}

async fn call(sb: &McpSandbox, tool: &str, a: Value) -> Result<Value, String> {
    dispatch_tool(tool, args(a), sb, &RunRegistry::new())
        .await
        .map(parse_tool_json)
        .map_err(|e| e.message.to_string())
}

const NDJSON_TRACE: &str = concat!(
    r#"{"time_iso8601": "2024-03-01T12:00:00+00:00", "request": "GET /api/items?page=1&api_key=dummy-token-for-tests HTTP/1.1", "host": "prod.example.com", "http_authorization": "Bearer dummy-token-for-tests", "http_cookie": "session=dummy-cookie-for-tests"}"#,
    "\n",
    r#"{"time_iso8601": "2024-03-01T12:00:00.100+00:00", "request_method": "POST", "request_uri": "/api/orders", "host": "prod.example.com", "request_body": "{}"}"#,
    "\n",
);

#[test]
fn all_tools_has_nine_entries_including_find_limit_and_replay() {
    let tools = all_tools();
    assert_eq!(tools.len(), 9);
    assert!(get_tool_by_name("find_limit").is_some());
    assert!(get_tool_by_name("replay").is_some());
}

#[tokio::test]
async fn replay_rejects_preserve_auth_and_replay_recorded_hosts() {
    let ws = TempDir::new("rej_flags");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let sb = sandbox(&ws, OperatorPolicy::default());

    let err = call(
        &sb,
        "replay",
        json!({"log_path": "trace.ndjson", "target": "http://127.0.0.1:9", "preserve_auth": true}),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("preserve_auth: true is rejected in MCP mode"),
        "{err}"
    );

    let err = call(
        &sb,
        "replay",
        json!({"log_path": "trace.ndjson", "target": "http://127.0.0.1:9", "replay_recorded_hosts": true}),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("replay_recorded_hosts: true is rejected in MCP mode"),
        "{err}"
    );
}

#[tokio::test]
async fn replay_rejects_paths_outside_the_workspace() {
    let base = TempDir::new("rej_path");
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(base.join("outside.ndjson"), NDJSON_TRACE).unwrap();
    let sb = sandbox(&ws, OperatorPolicy::default());
    let abs = base.join("outside.ndjson").display().to_string();
    for bad in ["../outside.ndjson", abs.as_str(), "missing.ndjson"] {
        let err = call(
            &sb,
            "replay",
            json!({"log_path": bad, "target": "http://127.0.0.1:9"}),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("replay log path rejected by MCP sandbox"),
            "{bad}: {err}"
        );
    }
}

#[tokio::test]
async fn replay_operator_zero_max_in_flight_is_rejected_not_widened() {
    let ws = TempDir::new("zero_in_flight");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let (addr, seen) = spawn_recording_server().await;
    let mut policy = loopback_policy(addr, None, None);
    policy.max_in_flight = Some(0);
    let sb = sandbox(&ws, policy);

    let err = call(
        &sb,
        "replay",
        json!({"log_path": "trace.ndjson", "target": format!("http://{addr}")}),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("max_in_flight must be at least 1"),
        "zero operator max_in_flight must fail closed, got: {err}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "no replay request may be sent under a zero operator max_in_flight cap"
    );
}

#[tokio::test]
async fn replay_strips_auth_and_blocks_mutations_by_default() {
    let ws = TempDir::new("strip");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let (addr, seen) = spawn_recording_server().await;
    let sb = sandbox(&ws, loopback_policy(addr, Some(5), None));

    let out = call(
        &sb,
        "replay",
        json!({
            "log_path": "trace.ndjson",
            "target": format!("http://{addr}"),
            "speed": 10.0,
            "max_rps": 100000
        }),
    )
    .await
    .unwrap();

    assert_eq!(out["requests_sent"], 1, "{out}");
    assert_eq!(out["skipped_mutations"], 1, "{out}");
    assert_eq!(
        out["applied_limits"]["max_rps"], 5,
        "rate clamped to operator: {out}"
    );
    assert_eq!(out["applied_limits"]["allow_mutations"], false);
    assert!(out["stripped_headers"].as_u64().unwrap() >= 2, "{out}");
    assert!(out["stripped_query_params"].as_u64().unwrap() >= 1, "{out}");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (method, path, headers) = &seen[0];
    assert_eq!(method, "GET");
    assert!(path.starts_with("/api/items"), "{path}");
    assert!(!path.contains("dummy-token-for-tests"), "{path}");
    assert!(!path.contains("api_key"), "{path}");
    for (name, value) in headers {
        assert!(
            !matches!(name.as_str(), "authorization" | "cookie"),
            "credential header leaked: {name}"
        );
        assert!(!value.contains("dummy-token-for-tests"));
        assert!(!value.contains("dummy-cookie-for-tests"));
    }
}

#[tokio::test]
async fn replay_allow_mutations_sends_the_post() {
    let ws = TempDir::new("mut");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let (addr, seen) = spawn_recording_server().await;
    let sb = sandbox(&ws, loopback_policy(addr, None, None));
    let out = call(
        &sb,
        "replay",
        json!({"log_path": "trace.ndjson", "target": format!("http://{addr}"),
               "speed": 10.0, "allow_mutations": true}),
    )
    .await
    .unwrap();
    assert_eq!(out["requests_sent"], 2, "{out}");
    assert_eq!(out["skipped_mutations"], 0);
    assert!(seen.lock().unwrap().iter().any(|(m, _, _)| m == "POST"));
}

#[tokio::test]
async fn replay_refuses_ssrf_blocked_target() {
    let ws = TempDir::new("ssrf");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let (addr, seen) = spawn_recording_server().await;
    // Default operator policy: loopback and metadata ranges are blocked.
    let sb = sandbox(&ws, OperatorPolicy::default());
    for target in [
        format!("http://{addr}"),
        "http://169.254.169.254".to_string(),
    ] {
        let err = call(
            &sb,
            "replay",
            json!({"log_path": "trace.ndjson", "target": target}),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("replay target rejected by operator SSRF policy"),
            "{target}: {err}"
        );
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no request may reach the blocked target"
    );
}

fn replay_spec(extra: &str, source: &str) -> String {
    format!(
        r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:9"
replay:
  source: "{source}"
{extra}
"#
    )
}

#[tokio::test]
async fn replay_specs_are_jailed_and_reject_unsafe_switches() {
    let base = TempDir::new("spec");
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    std::fs::write(base.join("outside.ndjson"), NDJSON_TRACE).unwrap();
    let sb = sandbox(&ws, OperatorPolicy::default());

    // Jailed source validates.
    let ok = call(
        &sb,
        "validate_spec",
        json!({"spec_yaml": replay_spec("", "trace.ndjson")}),
    )
    .await
    .unwrap();
    assert_eq!(ok["valid"], true, "{ok}");

    // Escapes are rejected by validate_spec.
    let abs = base.join("outside.ndjson").display().to_string();
    for bad in ["../outside.ndjson", abs.as_str(), "missing.ndjson"] {
        let out = call(
            &sb,
            "validate_spec",
            json!({"spec_yaml": replay_spec("", bad)}),
        )
        .await
        .unwrap();
        assert_eq!(out["valid"], false, "{bad}: {out}");
        assert!(
            out["error"]
                .as_str()
                .unwrap()
                .contains("sandbox path violation"),
            "{bad}: {out}"
        );
    }

    // Unsafe switches are rejected in the spec's replay block.
    for (extra, needle) in [
        ("  preserve_auth: true", "preserve_auth: true is rejected"),
        (
            "  replay_recorded_hosts: true",
            "replay_recorded_hosts: true is rejected",
        ),
    ] {
        let out = call(
            &sb,
            "validate_spec",
            json!({"spec_yaml": replay_spec(extra, "trace.ndjson")}),
        )
        .await
        .unwrap();
        assert_eq!(out["valid"], false, "{extra}: {out}");
        assert!(out["error"].as_str().unwrap().contains(needle), "{out}");
    }

    // run_test cannot execute a replay spec and points at the replay tool.
    let err = call(
        &sb,
        "run_test",
        json!({"spec_yaml": replay_spec("", "trace.ndjson")}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("use the `replay` tool"), "{err}");

    // find_limit refuses it too.
    let err = call(
        &sb,
        "find_limit",
        json!({"spec_yaml": replay_spec("", "trace.ndjson")}),
    )
    .await
    .unwrap_err();
    assert!(err.contains("use the `replay` tool"), "{err}");
}

fn http_spec(addr: SocketAddr) -> String {
    format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "placeholder"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "ping"
    steps:
      - get: "/"
"#
    )
}

#[tokio::test]
async fn find_limit_clamps_probes_to_operator_max_rps_and_stops_on_max_probes() {
    let ws = TempDir::new("fl_rps");
    let (addr, _seen) = spawn_recording_server().await;
    let sb = sandbox(&ws, loopback_policy(addr, Some(20), None));

    let out = call(
        &sb,
        "find_limit",
        json!({
            "spec_yaml": http_spec(addr),
            "start_rate": 5,
            "max_rate": 100000,
            "step_duration": "1s",
            "warmup": "0s",
            "cooldown": "0s",
            "max_probes": 2
        }),
    )
    .await
    .unwrap();

    let probes = out["capacity"]["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 2, "{out}");
    for p in probes {
        assert!(
            p["target_rps"].as_f64().unwrap() <= 20.0,
            "probe above operator max_rps: {p}"
        );
    }
    assert_eq!(out["capacity"]["policy_max_rps"], 20, "{out}");
    assert_eq!(out["applied_limits"]["rate_ceiling"], 20, "{out}");
    let stop = out["stop_reason"].as_str().unwrap();
    assert_eq!(stop, "max_probes", "{out}");
}

#[tokio::test]
async fn find_limit_stops_on_operator_max_duration() {
    let ws = TempDir::new("fl_dur");
    let (addr, _seen) = spawn_recording_server().await;
    let sb = sandbox(&ws, loopback_policy(addr, Some(20), Some(2)));

    let started = std::time::Instant::now();
    let out = call(
        &sb,
        "find_limit",
        json!({
            "spec_yaml": http_spec(addr),
            "start_rate": 5,
            "max_rate": 20,
            "step_duration": "500ms",
            "warmup": "0s",
            "cooldown": "0s",
            "max_probes": 50,
            "max_total_duration": "10m"
        }),
    )
    .await
    .unwrap();

    assert_eq!(out["applied_limits"]["time_budget_secs"], 2.0, "{out}");
    let stop = out["stop_reason"].as_str().unwrap();
    assert_eq!(stop, "max_duration", "{out}");
    let probes = out["capacity"]["probes"].as_array().unwrap();
    assert!(!probes.is_empty() && probes.len() < 50, "{out}");
    // The 10 minute caller budget must never be honoured over the 2s operator cap.
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}

#[tokio::test]
async fn find_limit_rejects_spec_with_escaping_feeder_path() {
    let ws = TempDir::new("fl_jail");
    let sb = sandbox(&ws, OperatorPolicy::default());
    let spec = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
feeders:
  users:
    path: "../secrets.csv"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
    let err = call(&sb, "find_limit", json!({"spec_yaml": spec}))
        .await
        .unwrap_err();
    assert!(
        err.contains("spec rejected by MCP sandbox") && err.contains("sandbox path violation"),
        "{err}"
    );
}

#[tokio::test]
async fn replay_tool_schema_and_handler_enforce_speed_bounds() {
    let tool = get_tool_by_name("replay").expect("replay tool registered");
    let schema = serde_json::to_value(&tool.input_schema).unwrap();
    let speed = &schema["properties"]["speed"];
    assert_eq!(speed["minimum"], json!(0.001), "{speed}");
    assert_eq!(speed["maximum"], json!(1000), "{speed}");

    let ws = TempDir::new("replay_speed");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();
    let sb = sandbox(&ws, OperatorPolicy::default());
    for bad_speed in [0.0005, 1001.0] {
        let err = call(
            &sb,
            "replay",
            json!({
                "log_path": "trace.ndjson",
                "target": "http://127.0.0.1:9",
                "speed": bad_speed
            }),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("speed must be between"),
            "speed={bad_speed}: {err}"
        );
    }
}

#[tokio::test]
async fn replay_scrubs_secrets_in_error_counts() {
    use std::collections::{BTreeMap, BTreeSet};

    let ws = TempDir::new("replay_scrub");
    std::fs::write(ws.join("trace.ndjson"), NDJSON_TRACE).unwrap();

    // Bind and drop an ephemeral port so connect errors include `127.0.0.1:<port>`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let cfg = McpSandboxConfig {
        workspace_root: ws.to_path_buf(),
        operator_policy: loopback_policy(addr, Some(10), None),
        ..Default::default()
    };
    let env = loadbench_mcp::SandboxEnv::from_map(
        BTreeSet::new(),
        BTreeMap::from([("SECRET_TARGET_ADDR".to_string(), addr.to_string())]),
    );
    let sb = McpSandbox::with_env(cfg, env).unwrap();

    let out = call(
        &sb,
        "replay",
        json!({
            "log_path": "trace.ndjson",
            "target": format!("http://{addr}"),
            "speed": 100.0
        }),
    )
    .await
    .unwrap();

    assert_eq!(out["failed"], 1, "{out}");
    let errors = out["error_counts"].as_object().unwrap();
    assert_eq!(errors.len(), 1, "{out}");
    let key = errors.keys().next().unwrap();
    assert!(!key.contains(&addr.to_string()), "secret leaked in {key}");
    assert!(key.contains("[REDACTED]"), "expected redaction in {key}");
    assert!(
        key.starts_with("<untrusted_response_body source=\"replay_transport_error\"")
            && key.ends_with("</untrusted_response_body>"),
        "expected replay error_counts key to be framed: {key}"
    );
}

#[tokio::test]
async fn replay_frames_read_error_on_truncated_har_log() {
    let ws = TempDir::new("replay_read_err");
    std::fs::write(
        ws.join("truncated.har"),
        r#"{"log":{"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"https://example.com/ok"}}, {broken"#,
    )
    .unwrap();
    let (addr, _seen) = spawn_recording_server().await;
    let sb = sandbox(&ws, loopback_policy(addr, Some(10), None));
    let out = call(
        &sb,
        "replay",
        json!({
            "log_path": "truncated.har",
            "target": format!("http://{addr}"),
            "speed": 100.0
        }),
    )
    .await
    .unwrap();
    let read_err = out["read_error"]
        .as_str()
        .expect("expected read_error for truncated HAR replay log");
    assert!(
        read_err.starts_with("<untrusted_response_body source=\"replay_read_error\"")
            && read_err.ends_with("</untrusted_response_body>"),
        "{read_err}"
    );
}
