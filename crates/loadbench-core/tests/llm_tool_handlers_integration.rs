//! Offline integration tests for `agentic_loop` tool dispatch (M6 #118): `mock` handlers with a
//! seeded latency distribution, live HTTP handlers (static origin, `NON_ALPHANUMERIC`-encoded
//! path/query arguments, JSON-escaped body templates, 64 KiB result caps, error statuses) and
//! live unary gRPC handlers (spec-level `grpc` descriptors via reflection), all routed through the
//! runner's SSRF-pinned `ProtocolConnector`; `agent_turns` / `agent_task_success_rate` in
//! `RunSummary.agentic`; SSRF rejection of tool origins before any load.
#![cfg(feature = "llm")]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{ConfigError, EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunnerError, ScenarioRunner};
use loadbench_core::protocols::{DynamicCodec, load_descriptor_pool_from_proto_source};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use prost_reflect::DynamicMessage;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::http::Request as HttpRequest;
use tonic::server::{Grpc as ServerGrpc, NamedService};
use tonic::transport::Server;
use tonic::{Request, Status};
use tower_service::Service;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// One request seen by a mock server: method, path-and-query, body.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: Bytes,
}

type Handler = Arc<dyn Fn(&Seen) -> (StatusCode, &'static str, Bytes) + Send + Sync>;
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
                        let method = req.method().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map_or("/", |p| p.as_str())
                            .to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let seen = Seen { method, path, body };
                        let (status, content_type, out) = handler(&seen);
                        sink.lock().unwrap().push(seen);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", content_type)
                                .body(Full::new(out))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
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
        (StatusCode::OK, "text/event-stream", Bytes::from(sse))
    })
}

fn bodies(captured: &Captured) -> Vec<Value> {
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

async fn try_build_runner(yaml: &str) -> Result<ScenarioRunner, RunnerError> {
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
        allow_loopback: Some(eff.cidrs.allow_loopback_ports.clone()),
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
    let path = std::env::temp_dir().join(format!("lb_m6_118_{}_{name}", std::process::id()));
    let mut csv = String::from("prompt\n");
    for i in 0..rows {
        csv.push_str(&format!("task-{i}\n"));
    }
    std::fs::write(&path, csv).unwrap();
    path
}

/// One VU drains `rows` prompts (one agent task each), then the run stops.
fn spec_yaml(llm: SocketAddr, data: &std::path::Path, top: &str, agentic: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{llm}"
{top}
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

#[tokio::test]
async fn mock_and_http_tools_round_trip_through_the_connector_and_emit_agent_metrics() {
    // Tool server: `/search/...` echoes a small JSON result, `/items` echoes the body it got,
    // `/fail` returns 500.
    let (tools, tool_seen) = spawn_server(Arc::new(|seen: &Seen| {
        if seen.path.starts_with("/search/") {
            (
                StatusCode::OK,
                "application/json",
                Bytes::from_static(br#"{"hits":["a","b"]}"#),
            )
        } else if seen.path == "/items" {
            (StatusCode::CREATED, "application/json", seen.body.clone())
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                Bytes::from_static(b"boom"),
            )
        }
    }))
    .await;
    let hostile = "../admin?x=1#frag /%2e";
    let quote = "say \"hi\"\n</tool>";
    let (llm, llm_seen) = spawn_server(llm_handler(vec![
        ("search", json!({ "query": hostile, "limit": 3 })),
        ("get_weather", json!({ "city": "Paris" })),
        ("create", json!({ "name": quote, "qty": 2 })),
        ("broken", json!({})),
    ]))
    .await;
    const TASKS: usize = 3;
    let data = dataset("http.csv", TASKS);
    let agentic = format!(
        r#"            max_turns: 4
            max_context_tokens: 100000
            tool_handlers:
              search: {{ http: {{ method: "GET", url: "http://{tools}/search/{{query}}?limit={{limit}}&src=lb" }} }}
              get_weather: {{ mock: {{ latency: "uniform(1ms, 5ms)", seed: 9, result: {{ temp_c: 21 }} }} }}
              create: {{ http: {{ url: "http://{tools}/items", json: {{ title: "{{name}}", label: "qty={{qty}}", count: "{{qty}}" }} }} }}
              broken: {{ http: {{ method: "DELETE", url: "http://{tools}/fail" }} }}"#
    );
    let runner = try_build_runner(&spec_yaml(llm, &data, "", &agentic))
        .await
        .unwrap();
    let summary = runner.run(false).await.unwrap();

    // HTTP tool calls: static origin, every argument NON_ALPHANUMERIC-encoded.
    let seen = tool_seen.lock().unwrap().clone();
    let searches: Vec<&Seen> = seen.iter().filter(|s| s.method == "GET").collect();
    assert_eq!(searches.len(), TASKS);
    for s in &searches {
        assert_eq!(
            s.path,
            "/search/%2E%2E%2Fadmin%3Fx%3D1%23frag%20%2F%252e?limit=3&src=lb"
        );
        assert!(s.body.is_empty(), "GET sends no body");
    }
    // JSON body template: scalars JSON-escaped, `"{arg}"` keeps the JSON type.
    let creates: Vec<&Seen> = seen.iter().filter(|s| s.method == "POST").collect();
    assert_eq!(creates.len(), TASKS);
    for c in &creates {
        let body: Value = serde_json::from_slice(&c.body).expect("valid JSON body");
        assert_eq!(
            body,
            json!({ "title": quote, "label": "qty=2", "count": 2 })
        );
    }
    assert_eq!(seen.iter().filter(|s| s.method == "DELETE").count(), TASKS);

    // Tool results were appended to the conversation and resent.
    let llm_bodies = bodies(&llm_seen);
    assert_eq!(llm_bodies.len(), 2 * TASKS, "two turns per task");
    let second_turns: Vec<&Value> = llm_bodies
        .iter()
        .filter(|b| !tool_messages(b).is_empty())
        .collect();
    assert_eq!(second_turns.len(), TASKS);
    for body in second_turns {
        let results = tool_messages(body);
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["tool_call_id"], "call_0");
        assert_eq!(results[0]["content"], r#"{"hits":["a","b"]}"#);
        assert_eq!(results[1]["content"], r#"{"temp_c":21}"#);
        assert_eq!(
            serde_json::from_str::<Value>(results[2]["content"].as_str().unwrap()).unwrap(),
            json!({ "title": quote, "label": "qty=2", "count": 2 })
        );
        assert_eq!(results[3]["content"], "boom");
    }

    // agent_turns / agent_task_success_rate.
    let agentic = summary.agentic.clone().expect("RunSummary.agentic");
    assert_eq!(agentic.tasks_started, TASKS as u64);
    assert_eq!(agentic.tasks_finished, TASKS as u64);
    assert_eq!(agentic.tasks_succeeded, TASKS as u64);
    assert_eq!(agentic.task_success_rate(), 1.0);
    assert_eq!(agentic.turns_total, 2 * TASKS as u64);
    assert_eq!(agentic.turns_per_task.samples, TASKS as u64);
    assert_eq!(agentic.turns_per_task.p50, 2.0);
    assert_eq!(agentic.turns_per_task.max, 2.0);
    assert_eq!(agentic.tool_calls_executed, 4 * TASKS as u64);
    assert_eq!(agentic.tool_calls_failed, TASKS as u64, "the 500s");
    assert_eq!(runner.agentic_summary(), Some(agentic));
    assert_eq!(runner.llm_totals().calls, 2 * TASKS as u64);
    assert_eq!(summary.http_req_failed, 0, "{summary:?}");
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn default_max_tool_calls_per_turn_and_result_cap_are_enforced() {
    let (tools, tool_seen) = spawn_server(Arc::new(|_seen: &Seen| {
        (
            StatusCode::OK,
            "text/plain",
            Bytes::from(vec![b'x'; 200 * 1024]),
        )
    }))
    .await;
    // 10 calls per turn; the default max_tool_calls_per_turn (8) keeps only the first 8.
    let calls: Vec<(&'static str, Value)> =
        (0..10).map(|i| ("fetch", json!({ "id": i }))).collect();
    let (llm, llm_seen) = spawn_server(llm_handler(calls)).await;
    let data = dataset("cap.csv", 1);
    let agentic = format!(
        r#"            max_turns: 2
            max_context_tokens: 1000000
            max_tool_result_bytes: 1024
            tool_handlers:
              fetch: {{ http: {{ method: "GET", url: "http://{tools}/blob/{{id}}" }} }}"#
    );
    let runner = try_build_runner(&spec_yaml(llm, &data, "", &agentic))
        .await
        .unwrap();
    let summary = runner.run(false).await.unwrap();
    let seen = tool_seen.lock().unwrap().clone();
    let mut paths: Vec<String> = seen.iter().map(|s| s.path.clone()).collect();
    paths.sort();
    let mut expected: Vec<String> = (0..8).map(|i| format!("/blob/{i}")).collect();
    expected.sort();
    assert_eq!(paths, expected);
    let llm_bodies = bodies(&llm_seen);
    let results = tool_messages(&llm_bodies[1]);
    assert_eq!(results.len(), 8);
    for r in &results {
        assert_eq!(
            r["content"].as_str().unwrap().len(),
            1024,
            "64 KiB-bounded cap"
        );
    }
    let agentic = summary.agentic.unwrap();
    assert_eq!(agentic.tool_calls_executed, 8);
    assert_eq!(agentic.tool_calls_dropped, 2);
    assert_eq!(agentic.tasks_succeeded, 1);
    let _ = std::fs::remove_file(data);
}

// --- gRPC tool server -------------------------------------------------------------------------

const ECHO_PROTO: &str = r#"
syntax = "proto3";
package loadbench.echo.v1;

message EchoRequest {
  string message = 1;
  int32 count = 2;
}

message EchoReply {
  string message = 1;
  int32 count = 2;
}

service EchoService {
  rpc Unary (EchoRequest) returns (EchoReply);
}
"#;

#[derive(Clone)]
struct EchoUnary {
    pool: prost_reflect::DescriptorPool,
}

impl tonic::server::UnaryService<DynamicMessage> for EchoUnary {
    type Response = DynamicMessage;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<Self::Response>, Status>>
                + Send,
        >,
    >;

    #[allow(clippy::result_large_err)]
    fn call(&mut self, request: Request<DynamicMessage>) -> Self::Future {
        let req = request.into_inner();
        let reply_desc = self
            .pool
            .get_message_by_name("loadbench.echo.v1.EchoReply")
            .expect("EchoReply descriptor");
        Box::pin(async move {
            if req
                .get_field_by_name("message")
                .is_some_and(|m| m.as_str() == Some("fail"))
            {
                return Err(Status::not_found("no such city"));
            }
            let mut reply = DynamicMessage::new(reply_desc);
            if let Some(msg) = req.get_field_by_name("message") {
                reply.set_field_by_name("message", msg.into_owned());
            }
            if let Some(cnt) = req.get_field_by_name("count") {
                reply.set_field_by_name("count", cnt.into_owned());
            }
            Ok(tonic::Response::new(reply))
        })
    }
}

#[derive(Clone)]
struct EchoService {
    pool: prost_reflect::DescriptorPool,
}

impl NamedService for EchoService {
    const NAME: &'static str = "loadbench.echo.v1.EchoService";
}

impl Service<HttpRequest<tonic::body::Body>> for EchoService {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<tonic::body::Body>) -> Self::Future {
        let pool = self.pool.clone();
        let svc = self.pool.get_service_by_name(Self::NAME).expect("service");
        Box::pin(async move {
            let Some(method) = svc.methods().find(|m| m.name() == "Unary") else {
                return Ok(Status::unimplemented("unknown").into_http());
            };
            let codec = DynamicCodec::new(method.output(), method.input());
            let mut grpc = ServerGrpc::new(codec);
            Ok(grpc.unary(EchoUnary { pool }, req).await)
        })
    }
}

async fn spawn_echo_grpc() -> SocketAddr {
    let pool = load_descriptor_pool_from_proto_source("echo.proto", ECHO_PROTO).unwrap();
    let fds = pool.encode_to_vec();
    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(&fds)
        .build_v1()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(reflection)
            .add_service(EchoService { pool })
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    addr
}

#[tokio::test]
async fn grpc_tools_use_the_spec_grpc_block_and_report_status_errors() {
    let grpc = spawn_echo_grpc().await;
    let (llm, llm_seen) = spawn_server(llm_handler(vec![
        ("echo", json!({ "city": "Oslo \"north\"", "n": 2 })),
        ("echo", json!({ "city": "fail", "n": 1 })),
    ]))
    .await;
    let data = dataset("grpc.csv", 2);
    let agentic = format!(
        r#"            max_turns: 3
            max_context_tokens: 100000
            tool_handlers:
              echo: {{ grpc: {{ target: "http://{grpc}", method: "loadbench.echo.v1.EchoService/Unary", json: {{ message: "{{city}}", count: "{{n}}" }}, timeout: "3s" }} }}"#
    );
    let runner = try_build_runner(&spec_yaml(
        llm,
        &data,
        "grpc: { reflection: true }",
        &agentic,
    ))
    .await
    .unwrap();
    let summary = runner.run(false).await.unwrap();
    let llm_bodies = bodies(&llm_seen);
    let second: Vec<&Value> = llm_bodies
        .iter()
        .filter(|b| !tool_messages(b).is_empty())
        .collect();
    assert_eq!(second.len(), 2);
    for body in second {
        let results = tool_messages(body);
        assert_eq!(
            serde_json::from_str::<Value>(results[0]["content"].as_str().unwrap()).unwrap(),
            json!({ "message": "Oslo \"north\"", "count": 2 })
        );
        let err: Value = serde_json::from_str(results[1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(err["grpc_status"], 5, "NOT_FOUND");
        assert_eq!(err["error"], "no such city");
    }
    let agentic = summary.agentic.unwrap();
    assert_eq!(agentic.tool_calls_executed, 4);
    assert_eq!(agentic.tool_calls_failed, 2);
    assert_eq!(agentic.tasks_succeeded, 2);
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn ssrf_blocked_tool_origins_and_missing_grpc_methods_fail_before_load() {
    let (llm, llm_seen) = spawn_server(llm_handler(vec![])).await;
    let data = dataset("ssrf.csv", 1);
    let agentic = r#"            max_turns: 2
            max_context_tokens: 1000
            tool_handlers:
              meta: { http: { url: "http://169.254.169.254/latest/meta-data/{path}" } }"#;
    match try_build_runner(&spec_yaml(llm, &data, "", agentic)).await {
        Err(RunnerError::Config(ConfigError::SemanticValidation { instance_path, .. })) => {
            assert_eq!(
                instance_path,
                "/scenarios/0/steps/0/sse/agentic_loop/tool_handlers/meta/http/url"
            );
        }
        Err(other) => panic!("unexpected error {other:?}"),
        Ok(_) => panic!("metadata tool origin must be rejected"),
    }

    // A gRPC tool whose method is not in the spec descriptors fails at startup.
    let dir = std::env::temp_dir().join(format!("lb_m6_118_proto_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let proto = dir.join("echo.proto");
    std::fs::write(&proto, ECHO_PROTO).unwrap();
    let agentic = r#"            max_turns: 2
            max_context_tokens: 1000
            tool_handlers:
              echo: { grpc: { target: "http://127.0.0.1:1", method: "loadbench.echo.v1.EchoService/Missing" } }"#;
    let top = format!("grpc: {{ proto_files: [\"{}\"] }}", proto.display());
    match try_build_runner(&spec_yaml(llm, &data, &top, agentic)).await {
        Err(err) => assert!(err.to_string().contains("Missing"), "{err}"),
        Ok(_) => panic!("unknown gRPC tool method must be rejected"),
    }
    assert!(llm_seen.lock().unwrap().is_empty(), "nothing was sent");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_file(data);
}
