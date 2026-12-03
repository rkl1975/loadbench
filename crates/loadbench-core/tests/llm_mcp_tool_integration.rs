//! Offline integration tests for MCP `tool_handlers` (M6 #179): a loopback mock MCP server
//! speaking Streamable HTTP (JSON-RPC 2.0 over POST, answering with `application/json` or with a
//! `text/event-stream` that is left open), driven by a mock OpenAI-chat LLM through the runner's
//! `agentic_loop`. Covers the `initialize` handshake and session headers, `tools/call` argument
//! templates, `isError` / JSON-RPC errors as tool errors, the 64 KiB result cap before results
//! reach the `ConversationState`, session re-initialization on `404`, and SSRF / non-HTTP(S)
//! endpoint rejection.
#![cfg(feature = "llm")]

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{ConfigError, EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunnerError, ScenarioRunner};
use loadbench_core::protocols::ProtocolConnector;
use loadbench_core::protocols::mcp_client::{McpClient, McpClientError};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TlsOptions, TransportConfig, TransportTimeouts,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::StreamExt as _;

type Body = BoxBody<Bytes, Infallible>;

struct Io<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for Io<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for Io<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed()
}

/// SSE body that delivers `bytes` and then stays open forever (like a server that keeps the
/// stream for later notifications): the client must stop reading once it has its response.
fn open_sse(bytes: String) -> Body {
    let stream = tokio_stream::once(Ok::<_, Infallible>(Frame::data(Bytes::from(bytes))))
        .chain(tokio_stream::pending());
    StreamBody::new(stream).boxed()
}

/// One HTTP request seen by a mock server.
#[derive(Debug, Clone)]
struct Seen {
    headers: HeaderMap,
    body: Bytes,
}

type Handler = Arc<dyn Fn(&Seen) -> Response<Body> + Send + Sync>;
type Captured = Arc<Mutex<Vec<Seen>>>;

async fn spawn_server(handler: Handler) -> (SocketAddr, Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Captured = Arc::default();
    let sink = captured.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let sink = sink.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let sink = sink.clone();
                    let handler = handler.clone();
                    async move {
                        let headers = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let seen = Seen { headers, body };
                        let resp = handler(&seen);
                        sink.lock().unwrap().push(seen);
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(Io(tcp), svc).await;
            });
        }
    });
    (addr, captured)
}

/// Mock OpenAI-chat LLM: the first turn asks for `calls`, any later turn answers `stop`.
fn llm_handler(calls: Vec<(&'static str, Value)>) -> Handler {
    Arc::new(move |seen: &Seen| {
        let body: Value = serde_json::from_slice(&seen.body).expect("JSON body");
        let has_results = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "tool");
        let mut sse = String::new();
        if has_results {
            let chunk = json!({ "choices": [{ "index": 0, "delta": { "content": "done" }, "finish_reason": "stop" }] });
            sse.push_str(&format!("data: {chunk}\n\n"));
        } else {
            for (i, (name, args)) in calls.iter().enumerate() {
                let chunk = json!({ "choices": [{ "index": 0, "delta": { "tool_calls": [{
                    "index": i, "id": format!("call_{i}"), "type": "function",
                    "function": { "name": name, "arguments": args.to_string() } }] } }] });
                sse.push_str(&format!("data: {chunk}\n\n"));
            }
            sse.push_str(
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            );
        }
        sse.push_str("data: [DONE]\n\n");
        Response::builder()
            .header("content-type", "text/event-stream")
            .body(full(sse))
            .unwrap()
    })
}

/// Mock MCP Streamable-HTTP server.
#[derive(Default)]
struct McpMock {
    /// Answer requests with an SSE stream (left open) instead of `application/json`.
    sse: bool,
    /// Answer the first `tools/call` with `404` (expired session).
    expire_first_call: bool,
    inits: AtomicUsize,
    expired: AtomicBool,
    /// Sessions issued by `initialize` and not expired.
    sessions: Mutex<HashSet<String>>,
}

impl McpMock {
    fn reply(&self, seen: &Seen) -> Response<Body> {
        let msg: Value = serde_json::from_slice(&seen.body).expect("JSON-RPC body");
        let method = msg["method"].as_str().unwrap_or_default();
        let id = msg.get("id").cloned();
        let result = match method {
            "initialize" => {
                let n = self.inits.fetch_add(1, Ordering::SeqCst) + 1;
                let session = format!("sess-{n}");
                self.sessions.lock().unwrap().insert(session.clone());
                let body = json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-mcp", "version": "1" } } });
                return Response::builder()
                    .header("content-type", "application/json")
                    .header("mcp-session-id", session)
                    .body(full(body.to_string()))
                    .unwrap();
            }
            "notifications/initialized" => {
                return Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(full(Bytes::new()))
                    .unwrap();
            }
            "tools/call" => {
                let sid = seen
                    .headers
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok());
                let sid = sid.unwrap_or_default().to_string();
                if !self.sessions.lock().unwrap().contains(&sid) {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(full("unknown session"))
                        .unwrap();
                }
                if self.expire_first_call && !self.expired.swap(true, Ordering::SeqCst) {
                    self.sessions.lock().unwrap().remove(&sid);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(full(Bytes::new()))
                        .unwrap();
                }
                let params = &msg["params"];
                let args = &params["arguments"];
                match params["name"].as_str().unwrap_or_default() {
                    "search_docs" => json!({ "result": { "content": [
                        { "type": "text", "text": format!("results for {}", args["q"].as_str().unwrap_or("?")) },
                        { "type": "text", "text": format!("limit={}", args["limit"]) }
                    ] } }),
                    "fail_tool" => json!({ "result": {
                        "content": [{ "type": "text", "text": "tool failed" }], "isError": true } }),
                    "rpc_error" => {
                        json!({ "error": { "code": -32602, "message": "Unknown tool: rpc_error" } })
                    }
                    "big" => json!({ "result": { "content": [
                        { "type": "text", "text": "x".repeat(100 * 1024) } ] } }),
                    other => json!({ "result": { "content": [
                        { "type": "text", "text": format!("{other}:{args}") } ] } }),
                }
            }
            _ => json!({ "error": { "code": -32601, "message": "method not found" } }),
        };
        let mut response = json!({ "jsonrpc": "2.0", "id": id });
        for (k, v) in result.as_object().unwrap() {
            response[k] = v.clone();
        }
        if self.sse {
            let progress = json!({ "jsonrpc": "2.0", "method": "notifications/progress",
                "params": { "progressToken": 1, "progress": 0.5 } });
            let server_request = json!({ "jsonrpc": "2.0", "id": "srv-1", "method": "ping" });
            let sse = format!(
                ": keep-alive\n\nevent: message\ndata: {progress}\n\ndata: {server_request}\n\nid: e1\nevent: message\ndata: {response}\n\n"
            );
            Response::builder()
                .header("content-type", "text/event-stream; charset=utf-8")
                .body(open_sse(sse))
                .unwrap()
        } else {
            Response::builder()
                .header("content-type", "application/json")
                .body(full(response.to_string()))
                .unwrap()
        }
    }
}

fn mcp_handler(mock: Arc<McpMock>) -> Handler {
    Arc::new(move |seen: &Seen| mock.reply(seen))
}

fn rpc_bodies(captured: &Captured) -> Vec<(HeaderMap, Value)> {
    captured
        .lock()
        .unwrap()
        .iter()
        .map(|s| (s.headers.clone(), serde_json::from_slice(&s.body).unwrap()))
        .collect()
}

fn llm_bodies(captured: &Captured) -> Vec<Value> {
    captured
        .lock()
        .unwrap()
        .iter()
        .map(|s| serde_json::from_slice(&s.body).unwrap())
        .collect()
}

fn tool_messages(body: &Value) -> Vec<Value> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .cloned()
        .collect()
}

async fn try_build_runner(
    yaml: &str,
    runtime_loopback_ports: Option<Vec<u16>>,
) -> Result<ScenarioRunner, RunnerError> {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&Default::default());
    let ssrf = SsrfPolicy {
        allow_loopback: Some(
            runtime_loopback_ports.unwrap_or_else(|| eff.cidrs.allow_loopback_ports.clone()),
        ),
        ..Default::default()
    };
    let transport = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(5),
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(spec, eff, Some(ssrf), Redactor::new(), transport, dns, 16).await
}

fn dataset(name: &str, rows: usize) -> PathBuf {
    let path = std::env::temp_dir().join(format!("lb_m6_179_{}_{name}", std::process::id()));
    let mut csv = String::from("prompt\n");
    for i in 0..rows {
        csv.push_str(&format!("task-{i}\n"));
    }
    std::fs::write(&path, csv).unwrap();
    path
}

/// One VU drains `rows` prompts (one agent task each), then the run stops.
fn spec_yaml(llm: SocketAddr, data: &std::path::Path, agentic: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{llm}"
feeders:
  tasks:
    path: "{data}"
    mode: "unique"
    on_exhausted: "stop"
phases:
  - name: "agents"
    executor: "constant-vus"
    vus: 1
    duration: "20s"
scenarios:
  - name: "agent"
    steps:
      - name: "task"
        sse:
          path: "/v1/chat/completions"
          llm: {{ model: "test-model", prompt_dataset: "tasks", max_tokens: 64 }}
          agentic_loop:
{agentic}
"#,
        data = data.display()
    )
}

async fn run_mcp_round_trip(sse: bool) {
    let mock = Arc::new(McpMock {
        sse,
        ..Default::default()
    });
    let (mcp, mcp_seen) = spawn_server(mcp_handler(mock.clone())).await;
    let (llm, llm_seen) = spawn_server(llm_handler(vec![
        ("search", json!({ "query": "rust </tool>", "n": 3 })),
        ("fail_tool", json!({})),
        ("rpc_error", json!({})),
        ("big", json!({})),
        ("anything_else", json!({ "k": "v" })),
    ]))
    .await;
    const TASKS: usize = 2;
    let data = dataset(if sse { "sse.csv" } else { "json.csv" }, TASKS);
    let agentic = format!(
        r#"            max_turns: 3
            max_context_tokens: 1000000
            tool_handlers:
              search: {{ mcp: {{ url: "http://{mcp}/mcp", tool: "search_docs", json: {{ q: "{{query}}", limit: "{{n}}" }}, headers: {{ authorization: "Bearer test-key-not-real" }}, timeout: "3s" }} }}
              "*": {{ mcp: {{ url: "http://{mcp}/mcp" }} }}"#
    );
    let runner = try_build_runner(&spec_yaml(llm, &data, &agentic), None)
        .await
        .unwrap();
    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    // Open SSE streams are dropped once the response arrives (no waiting for a timeout).
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "took {:?}",
        started.elapsed()
    );

    // Two handlers (two clients), each initializes once and shares its session across tasks.
    let rpcs = rpc_bodies(&mcp_seen);
    let methods: Vec<&str> = rpcs
        .iter()
        .map(|(_, b)| b["method"].as_str().unwrap())
        .collect();
    assert_eq!(methods.iter().filter(|m| **m == "initialize").count(), 2);
    assert_eq!(
        methods
            .iter()
            .filter(|m| **m == "notifications/initialized")
            .count(),
        2
    );
    assert_eq!(
        methods.iter().filter(|m| **m == "tools/call").count(),
        5 * TASKS
    );
    for (headers, body) in &rpcs {
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(
            headers.get("accept").unwrap(),
            "application/json, text/event-stream"
        );
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        match body["method"].as_str().unwrap() {
            "initialize" => {
                assert!(headers.get("mcp-session-id").is_none());
                assert_eq!(body["params"]["protocolVersion"], "2025-06-18");
                assert_eq!(body["params"]["clientInfo"]["name"], "loadbench");
                assert!(body["id"].is_u64());
            }
            "notifications/initialized" => {
                assert!(body.get("id").is_none(), "notifications carry no id");
                assert!(headers.get("mcp-session-id").is_some());
            }
            _ => {
                assert!(headers.get("mcp-session-id").is_some());
                assert_eq!(headers.get("mcp-protocol-version").unwrap(), "2025-06-18");
            }
        }
    }
    // Templated arguments keep their JSON types; `tool` overrides the called name.
    let searches: Vec<&(HeaderMap, Value)> = rpcs
        .iter()
        .filter(|(_, b)| b["params"]["name"] == "search_docs")
        .collect();
    assert_eq!(searches.len(), TASKS);
    for (headers, body) in searches {
        assert_eq!(
            body["params"]["arguments"],
            json!({ "q": "rust </tool>", "limit": 3 })
        );
        assert_eq!(
            headers.get("authorization").unwrap(),
            "Bearer test-key-not-real"
        );
    }
    // The `"*"` handler calls the tool the model named with the raw arguments object.
    assert!(rpcs.iter().any(|(_, b)| {
        b["params"]["name"] == "anything_else" && b["params"]["arguments"] == json!({ "k": "v" })
    }));

    // Results appended to the conversation (and errors returned as tool errors).
    let bodies = llm_bodies(&llm_seen);
    assert_eq!(bodies.len(), 2 * TASKS);
    let second_turns: Vec<&Value> = bodies
        .iter()
        .filter(|b| !tool_messages(b).is_empty())
        .collect();
    assert_eq!(second_turns.len(), TASKS);
    for body in second_turns {
        let results = tool_messages(body);
        assert_eq!(results.len(), 5);
        assert_eq!(results[0]["tool_call_id"], "call_0");
        assert_eq!(results[0]["content"], "results for rust </tool>\nlimit=3");
        assert_eq!(results[1]["content"], "tool failed");
        let rpc_err = results[2]["content"].as_str().unwrap();
        assert!(
            rpc_err.contains("JSON-RPC error -32602") && rpc_err.contains("Unknown tool"),
            "{rpc_err}"
        );
        // 100 KiB tool output is capped at 64 KiB before it enters the ConversationState.
        assert_eq!(results[3]["content"].as_str().unwrap().len(), 64 * 1024);
        assert_eq!(results[4]["content"], r#"anything_else:{"k":"v"}"#);
    }
    let agentic = summary.agentic.clone().expect("RunSummary.agentic");
    assert_eq!(agentic.tasks_succeeded, TASKS as u64);
    assert_eq!(agentic.tool_calls_executed, 5 * TASKS as u64);
    assert_eq!(
        agentic.tool_calls_failed,
        2 * TASKS as u64,
        "isError + JSON-RPC error"
    );
    assert_eq!(summary.http_req_failed, 0, "{summary:?}");
    assert_eq!(mock.inits.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn mcp_tools_call_round_trip_with_json_responses() {
    run_mcp_round_trip(false).await;
}

#[tokio::test]
async fn mcp_tools_call_round_trip_with_open_sse_responses() {
    run_mcp_round_trip(true).await;
}

fn test_connector(loopback_ports: Vec<u16>) -> ProtocolConnector {
    ProtocolConnector::with_ssrf_policy(
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        SsrfPolicy {
            allow_loopback: Some(loopback_ports),
            ..Default::default()
        },
        TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(5),
            graceful_stop: Duration::from_millis(500),
        },
        &TlsOptions::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn expired_session_is_reinitialized_once() {
    let mock = Arc::new(McpMock {
        expire_first_call: true,
        ..Default::default()
    });
    let (mcp, seen) = spawn_server(mcp_handler(mock.clone())).await;
    let client = McpClient::new(&format!("http://{mcp}/mcp"), HeaderMap::new(), None).unwrap();
    let connector = test_connector(Vec::new());
    let out = client
        .call_tool(&connector, 0, "echo", json!({ "a": 1 }), 1024)
        .await
        .unwrap();
    assert_eq!(out.content, r#"echo:{"a":1}"#);
    assert!(!out.is_error && !out.truncated);
    assert_eq!(
        mock.inits.load(Ordering::SeqCst),
        2,
        "re-initialized after 404"
    );
    let session = client.session().await.unwrap();
    assert_eq!(session.session_id.as_ref().unwrap(), "sess-2");
    assert_eq!(session.protocol_version, "2025-06-18");
    // initialize, initialized, 404 call, initialize, initialized, call.
    assert_eq!(seen.lock().unwrap().len(), 6);
    // Results are capped by the caller's limit (on a char boundary).
    let capped = client
        .call_tool(&connector, 0, "echo", json!({ "s": "é".repeat(100) }), 33)
        .await
        .unwrap();
    assert!(capped.truncated && capped.content.len() <= 33);
}

#[tokio::test]
async fn oversized_raw_responses_and_timeouts_are_errors() {
    let mock = Arc::new(McpMock::default());
    let (mcp, _) = spawn_server(mcp_handler(mock)).await;
    let connector = test_connector(Vec::new());
    let client = McpClient::new(&format!("http://{mcp}/mcp"), HeaderMap::new(), None)
        .unwrap()
        .with_max_response_bytes(16 * 1024);
    let err = client
        .call_tool(&connector, 0, "big", json!({}), 64 * 1024)
        .await
        .unwrap_err();
    assert!(
        matches!(err, McpClientError::ResponseTooLarge { limit, .. } if limit == 16 * 1024),
        "{err}"
    );

    // A server that never answers trips the per-call timeout.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            held.push(tcp);
        }
    });
    let slow = McpClient::new(
        &format!("http://{silent}/mcp"),
        HeaderMap::new(),
        Some(Duration::from_millis(200)),
    )
    .unwrap();
    let err = slow
        .call_tool(&connector, 0, "x", json!({}), 1024)
        .await
        .unwrap_err();
    assert!(matches!(err, McpClientError::Timeout { ms: 200 }), "{err}");
}

#[tokio::test]
async fn ssrf_blocked_mcp_targets_are_rejected() {
    // Static IP-literal endpoint outside the policy: rejected before any load.
    let (llm, llm_seen) = spawn_server(llm_handler(vec![("t", json!({}))])).await;
    let data = dataset("ssrf.csv", 1);
    let agentic = r#"            max_turns: 2
            max_context_tokens: 100000
            tool_handlers:
              t: { mcp: { url: "http://169.254.169.254/mcp" } }"#;
    let err = try_build_runner(&spec_yaml(llm, &data, agentic), None)
        .await
        .err()
        .expect("metadata endpoint must be rejected");
    let text = err.to_string();
    assert!(text.contains("tool_handlers/t/mcp/url"), "{text}");
    assert!(llm_seen.lock().unwrap().is_empty());

    // Resolved at dial time: a loopback port the runtime policy does not allow is never dialed
    // and becomes a tool error result.
    let mock = Arc::new(McpMock::default());
    let (mcp, mcp_seen) = spawn_server(mcp_handler(mock)).await;
    let agentic = format!(
        r#"            max_turns: 2
            max_context_tokens: 100000
            tool_handlers:
              t: {{ mcp: {{ url: "http://localhost:{port}/mcp" }} }}"#,
        port = mcp.port()
    );
    let runner = try_build_runner(&spec_yaml(llm, &data, &agentic), Some(vec![llm.port()]))
        .await
        .unwrap();
    let summary = runner.run(false).await.unwrap();
    assert!(
        mcp_seen.lock().unwrap().is_empty(),
        "blocked MCP port dialed"
    );
    let bodies = llm_bodies(&llm_seen);
    let results = tool_messages(&bodies[1]);
    assert_eq!(results.len(), 1);
    let content = results[0]["content"].as_str().unwrap();
    assert!(content.contains("mcp tool call failed"), "{content}");
    assert_eq!(summary.agentic.unwrap().tool_calls_failed, 1);

    // The direct client refuses blocked targets too.
    let client = McpClient::new(&format!("http://{mcp}/mcp"), HeaderMap::new(), None).unwrap();
    let err = client
        .call_tool(&test_connector(vec![llm.port()]), 0, "t", json!({}), 1024)
        .await
        .unwrap_err();
    assert!(matches!(err, McpClientError::Protocol(_)), "{err}");
    let _ = std::fs::remove_file(data);
}

fn validation_error(yaml: &str) -> ConfigError {
    match validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default()) {
        Ok(_) => panic!("expected a validation error"),
        Err(e) => e,
    }
}

#[test]
fn non_http_and_templated_mcp_endpoints_are_rejected() {
    let llm: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let data = std::path::Path::new("tasks.csv");
    for (handler, needle) in [
        (r#"{ mcp: { url: "ws://127.0.0.1:1/mcp" } }"#, "url"),
        (r#"{ mcp: { url: "stdio:///bin/mcp-server" } }"#, "url"),
        (
            r#"{ mcp: { url: "http://mcp.example.test/{tenant}/mcp" } }"#,
            "static",
        ),
        (
            r#"{ mcp: { url: "http://mcp.example.test/mcp", headers: { Mcp-Session-Id: "forged" } } }"#,
            "Mcp-Session-Id",
        ),
        (
            r#"{ mcp: { url: "http://mcp.example.test/mcp", tool: "bad name" } }"#,
            "tool",
        ),
        (
            r#"{ mcp: { url: "http://mcp.example.test/mcp", json: [1] } }"#,
            "json",
        ),
        (r#"{ stdio: { command: "mcp-server" } }"#, "stdio"),
    ] {
        let agentic = format!(
            "            max_turns: 2\n            max_context_tokens: 100000\n            tool_handlers:\n              t: {handler}"
        );
        let err = validation_error(&spec_yaml(llm, data, &agentic));
        let text = format!("{err:?}");
        assert!(text.contains(needle), "{handler}: {text}");
    }
}
