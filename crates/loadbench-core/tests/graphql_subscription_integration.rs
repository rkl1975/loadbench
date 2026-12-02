//! GraphQL subscriptions over `graphql-transport-ws` and SSE (M5-F3).
#![cfg(feature = "protocols")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use loadbench_core::config::{ConfigError, EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunSummary, ScenarioRunner};
use loadbench_core::metrics::{MetricKey, StatusClass, validate_spec_json_cardinality};
use loadbench_core::protocols::{
    GraphQlWsRequest, MAX_RETAINED_SUBSCRIPTION_EVENTS, ProtocolConnector, ProtocolError,
    WsConnection, run_graphql_subscription,
};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, TlsOptions, TransportConfig, TransportTimeouts,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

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
        let dir = std::env::temp_dir().join(format!(
            "loadbench_gql_{label}_{}_{}_{id}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create TempDir");
        Self { path: dir }
    }

    fn write_file(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        std::fs::write(&p, contents).expect("write test file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const SECRET: &str = "init-secret-5577";

type Log = Arc<Mutex<Vec<Value>>>;

/// graphql-transport-ws server. The subscription query selects its behavior.
async fn spawn_ws() -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Log = Arc::default();
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let log = Arc::clone(&shared);
            tokio::spawn(async move {
                // Record instead of asserting: a panic here would only drop the connection.
                let proto_log = Arc::clone(&log);
                #[allow(clippy::result_large_err)]
                let negotiate = move |req: &http::Request<()>, mut resp: http::Response<()>| {
                    let proto = req.headers().get("sec-websocket-protocol").cloned();
                    let seen = proto.as_ref().and_then(|p| p.to_str().ok()).unwrap_or("");
                    proto_log
                        .lock()
                        .unwrap()
                        .push(json!({ "type": "handshake", "protocol": seen }));
                    if let Some(proto) = proto {
                        resp.headers_mut().insert("sec-websocket-protocol", proto);
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, negotiate).await else {
                    return;
                };
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    let msg: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    log.lock().unwrap().push(msg.clone());
                    let query = msg["payload"]["query"].as_str().unwrap_or("").to_string();
                    let replies: Vec<Value> = match msg["type"].as_str().unwrap() {
                        "connection_init" => {
                            vec![
                                json!({ "type": "ping" }),
                                json!({ "type": "connection_ack" }),
                            ]
                        }
                        "subscribe" if query.contains("flood_then_fail") => {
                            let mut out: Vec<Value> = (0..1_030)
                                .map(|n| json!({ "id": "1", "type": "next", "payload": { "data": { "tick": n } } }))
                                .collect();
                            out.push(json!({ "id": "1", "type": "error", "payload": [{ "message": format!("denied {SECRET}") }] }));
                            out
                        }
                        "subscribe" if query.contains("fail") => vec![
                            json!({ "id": "1", "type": "error", "payload": [{ "message": format!("denied {SECRET}") }] }),
                        ],
                        // Open-ended subscription: only the client can end it.
                        "subscribe" if query.contains("endless") => (0..2)
                            .map(|n| json!({ "id": "1", "type": "next", "payload": { "data": { "tick": n } } }))
                            .collect(),
                        "subscribe" => {
                            let mut out: Vec<Value> = (0..3)
                                .map(|n| json!({ "id": "1", "type": "next", "payload": { "data": { "tick": n } } }))
                                .collect();
                            out.push(json!({ "id": "1", "type": "complete" }));
                            out
                        }
                        _ => Vec::new(),
                    };
                    let delay = replies.len() <= 16;
                    for reply in replies {
                        if delay {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        if ws
                            .send(Message::Text(reply.to_string().into()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, log)
}

/// GraphQL-over-SSE server that keeps the connection open after `complete`.
async fn spawn_sse() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = Arc::clone(&shared);
            tokio::spawn(async move {
                let mut seen = String::new();
                let mut buf = [0u8; 4096];
                while !seen.contains("ticks") {
                    match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
                        _ => return,
                    }
                }
                log.lock().unwrap().push(seen);
                let body = "event: next\ndata: {\"data\":{\"tick\":0}}\n\nevent: next\ndata: {\"data\":{\"tick\":1}}\n\nevent: complete\ndata:\n\n";
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";
                let _ = sock.write_all(format!("{head}{body}").as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    (addr, log)
}

fn yaml(kind: &str, target: &str, step: &str, checks: &str) -> String {
    format!(
        "version: \"1\"\nkind: {kind}\ntarget: \"{target}\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 150ms }}\nscenarios:\n  - name: s\n    steps:\n      - name: sub\n        {step}\n        checks: [{checks}]\n"
    )
}

async fn run(yaml: &str) -> (RunSummary, ScenarioRunner) {
    run_with_timeout(yaml, Duration::from_secs(3)).await
}

async fn run_with_timeout(yaml: &str, request: Duration) -> (RunSummary, ScenarioRunner) {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid spec")
        .spec
        .unwrap();
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    let runner = ScenarioRunner::new(
        spec,
        policy,
        Some(SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        }),
        Redactor::new(),
        TransportConfig {
            timeouts: TransportTimeouts {
                request,
                ..Default::default()
            },
            ..Default::default()
        },
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
    )
    .await
    .unwrap();
    let summary = runner.run(false).await.unwrap();
    (summary, runner)
}

fn assert_series(runner: &ScenarioRunner, steps: &[&str]) {
    let agg = runner.histogram_aggregator().lock().unwrap();
    for step in steps {
        let key = MetricKey {
            scenario: "s".to_string(),
            step: (*step).to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        assert!(agg.by_key(&key).is_some_and(|h| !h.is_empty()), "{step}");
    }
}

#[tokio::test]
async fn ws_subscription_frames_metrics_and_checks() {
    let (addr, log) = spawn_ws().await;
    let step = format!(
        "ws: {{ subprotocol: graphql-transport-ws, connection_init: {{ authorization: \"Bearer {SECRET}\" }}, graphql: {{ query: \"subscription {{ ticks }}\", variables: {{ a: 1 }} }} }}"
    );
    let checks = "{ min_events: 3, max_events: 3, graphql_no_errors: true }, { jsonpath: \"$[2].data.tick\" }";
    let (summary, runner) = run(&yaml("ws", &format!("ws://{addr}"), &step, checks)).await;
    assert!(summary.completed_iterations >= 1);
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert_series(&runner, &["sub", "sub:ttfe", "sub:inter_event"]);

    let log = log.lock().unwrap();
    assert_eq!(
        log[0],
        json!({ "type": "handshake", "protocol": "graphql-transport-ws" })
    );
    let kinds: Vec<&str> = log
        .iter()
        .skip(1)
        .take(3)
        .map(|m| m["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["connection_init", "pong", "subscribe"]);
    assert_eq!(
        log[1]["payload"]["authorization"],
        format!("Bearer {SECRET}")
    );
    assert_eq!(log[3]["payload"]["variables"], json!({ "a": 1 }));
}

#[tokio::test]
async fn ws_max_events_completes_early() {
    let (addr, log) = spawn_ws().await;
    let step = "ws: { subprotocol: graphql-transport-ws, max_events: 2, graphql: { query: \"subscription { endless }\" } }";
    let checks = "{ min_events: 2, max_events: 2 }";
    let (summary, _) = run(&yaml("ws", &format!("ws://{addr}"), step, checks)).await;
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert!(log.lock().unwrap().iter().any(|m| m["type"] == "complete"));
}

#[tokio::test]
async fn ws_errors_fail_the_check_and_connection_init_secrets_are_scrubbed() {
    let (addr, _) = spawn_ws().await;
    for init in [
        format!("{{ token: \"{SECRET}\" }}"),
        // Rendered per iteration, so it is tainted through the ephemeral guard.
        format!("{{ nested: {{ api_key: \"{{{{rows.k}}}}\" }}, note: \"{SECRET}\" }}"),
    ] {
        let templated = init.contains("rows.k");
        let step = format!(
            "ws: {{ subprotocol: graphql-transport-ws, connection_init: {init}, graphql: {{ query: \"subscription {{ fail }}\" }} }}"
        );
        let mut text = yaml(
            "ws",
            &format!("ws://{addr}"),
            &step,
            "{ graphql_no_errors: true }",
        );
        let _dir = if templated {
            let dir = TempDir::new("rows");
            let csv = dir.write_file("rows.csv", format!("k\n{SECRET}\n"));
            text += &format!(
                "feeders:\n  rows: {{ path: \"{}\", on_exhausted: wrap }}\n",
                csv.display()
            );
            Some(dir)
        } else {
            None
        };
        let (summary, _) = run(&text).await;
        assert!(summary.check_failures_total >= 1);
        let errors = serde_json::to_string(&summary.errors).unwrap();
        assert!(errors.contains("GraphQL error"), "{errors}");
        assert!(errors.contains("denied [REDACTED]"), "{errors}");
        assert!(!errors.contains(SECRET), "{errors}");
    }
}

#[tokio::test]
async fn open_ended_subscriptions_close_at_the_request_timeout_with_metrics() {
    let (addr, log) = spawn_ws().await;
    // No max_events: the server never completes, so the request timeout ends the window.
    let step = "ws: { subprotocol: graphql-transport-ws, graphql: { query: \"subscription { endless }\" } }";
    let text = yaml("ws", &format!("ws://{addr}"), step, "{ min_events: 2 }")
        .replace("duration: 150ms", "duration: 700ms");
    let (summary, runner) = run_with_timeout(&text, Duration::from_millis(400)).await;
    assert!(summary.completed_iterations >= 1);
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert_series(&runner, &["sub", "sub:ttfe", "sub:inter_event"]);
    assert!(log.lock().unwrap().iter().any(|m| m["type"] == "complete"));
}

#[tokio::test]
async fn subscription_errors_fail_the_step_without_any_checks() {
    let (addr, _) = spawn_ws().await;
    let step =
        "ws: { subprotocol: graphql-transport-ws, graphql: { query: \"subscription { fail }\" } }";
    let (summary, runner) = run(&yaml("ws", &format!("ws://{addr}"), step, "")).await;
    assert!(summary.http_reqs_total >= 1);
    assert_eq!(summary.http_req_failed, summary.http_reqs_total);
    let live = runner.live_metrics();
    assert_eq!(
        live.status_2xx, 0,
        "errored subscription must not increment status_2xx"
    );
    assert!(live.status_5xx >= 1);
    {
        let agg = runner.histogram_aggregator().lock().unwrap();
        let key_2xx = MetricKey {
            scenario: "s".to_string(),
            step: "sub".to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        assert!(
            agg.by_key(&key_2xx).is_none(),
            "errored sub must not be Success2xx"
        );
        let key_5xx = MetricKey {
            scenario: "s".to_string(),
            step: "sub".to_string(),
            status_class: StatusClass::ServerError5xx,
            phase_id: None,
        };
        assert!(agg.by_key(&key_5xx).is_some_and(|h| !h.is_empty()));
    }
    let errors = serde_json::to_string(&summary.errors).unwrap();
    assert!(errors.contains("GraphQL subscription error"), "{errors}");
}

async fn connect_graphql_ws(addr: SocketAddr) -> WsConnection {
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    let connector = ProtocolConnector::new(
        dns,
        &policy,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();
    let uri: http::Uri = format!("ws://{addr}/graphql").parse().unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "sec-websocket-protocol",
        http::HeaderValue::from_static("graphql-transport-ws"),
    );
    let (conn, _) = WsConnection::connect(&connector, &uri, &headers, 0)
        .await
        .unwrap();
    conn
}

#[derive(Clone, Copy)]
enum NegativeWsMode {
    AbruptClose,
    AbruptDrop,
    BinaryFrame,
    InvalidJson,
    NextBeforeAck,
    UnknownType,
}

async fn spawn_ws_negative(mode: NegativeWsMode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                #[allow(clippy::result_large_err)]
                let negotiate = |req: &http::Request<()>, mut resp: http::Response<()>| {
                    if let Some(proto) = req.headers().get("sec-websocket-protocol").cloned() {
                        resp.headers_mut().insert("sec-websocket-protocol", proto);
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, negotiate).await else {
                    return;
                };
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    let msg: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    match msg["type"].as_str() {
                        Some("connection_init") => {
                            if matches!(mode, NegativeWsMode::NextBeforeAck) {
                                let _ = ws
                                    .send(Message::Text(
                                        json!({ "id": "1", "type": "next", "payload": {} })
                                            .to_string()
                                            .into(),
                                    ))
                                    .await;
                                return;
                            }
                            if ws
                                .send(Message::Text(
                                    json!({ "type": "connection_ack" }).to_string().into(),
                                ))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Some("subscribe") => {
                            match mode {
                                NegativeWsMode::AbruptClose => {
                                    let _ = ws.send(Message::Close(None)).await;
                                }
                                NegativeWsMode::AbruptDrop => return,
                                NegativeWsMode::BinaryFrame => {
                                    let _ = ws
                                        .send(Message::Binary(bytes::Bytes::from_static(
                                            b"\x01\x02",
                                        )))
                                        .await;
                                }
                                NegativeWsMode::InvalidJson => {
                                    let _ = ws.send(Message::Text("{not-json".into())).await;
                                }
                                NegativeWsMode::UnknownType => {
                                    let _ = ws
                                        .send(Message::Text(
                                            json!({ "type": "bogus" }).to_string().into(),
                                        ))
                                        .await;
                                }
                                NegativeWsMode::NextBeforeAck => {}
                            }
                            return;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn ws_subscription_error_frame_respects_event_caps_and_keeps_events_uniform() {
    let (addr, _) = spawn_ws().await;
    let mut conn = connect_graphql_ws(addr).await;
    let req = GraphQlWsRequest {
        init: None,
        subscribe: json!({ "query": "subscription { flood_then_fail }" }),
        max_events: None,
    };
    let outcome = run_graphql_subscription(&mut conn, &req, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(outcome.errored);
    assert_eq!(outcome.events_total, 1_030);
    assert_eq!(outcome.events.len(), MAX_RETAINED_SUBSCRIPTION_EVENTS);
    assert!(
        outcome
            .events
            .iter()
            .all(|ev| ev.get("data").is_some() && ev.get("type").is_none()),
        "outcome.events must contain only unwrapped next payloads"
    );
    assert!(outcome.error_payload.is_some());
}

#[tokio::test]
async fn ws_subscription_rejects_malformed_and_abrupt_frames() {
    for mode in [
        NegativeWsMode::AbruptClose,
        NegativeWsMode::AbruptDrop,
        NegativeWsMode::BinaryFrame,
        NegativeWsMode::InvalidJson,
        NegativeWsMode::NextBeforeAck,
        NegativeWsMode::UnknownType,
    ] {
        let addr = spawn_ws_negative(mode).await;
        let mut conn = connect_graphql_ws(addr).await;
        let req = GraphQlWsRequest {
            init: None,
            subscribe: json!({ "query": "subscription { ticks }" }),
            max_events: None,
        };
        let err = run_graphql_subscription(&mut conn, &req, Duration::from_secs(3))
            .await
            .unwrap_err();
        let ProtocolError::WebSocket(msg) = err else {
            panic!("expected ProtocolError::WebSocket, got {err:?}");
        };
        match mode {
            NegativeWsMode::AbruptClose => {
                assert!(
                    msg.contains("server closed the graphql-transport-ws connection"),
                    "{msg}"
                );
            }
            NegativeWsMode::AbruptDrop => {
                assert!(
                    msg.to_ascii_lowercase().contains("reset")
                        || msg.contains("closing handshake")
                        || msg.contains("connection ended"),
                    "{msg}"
                );
            }
            NegativeWsMode::BinaryFrame => {
                assert!(
                    msg.contains("unexpected binary frame in graphql-transport-ws"),
                    "{msg}"
                );
            }
            NegativeWsMode::InvalidJson => {
                assert!(
                    msg.contains("graphql-transport-ws message is not JSON"),
                    "{msg}"
                );
            }
            NegativeWsMode::NextBeforeAck => {
                assert!(
                    msg.contains("'next' received before 'connection_ack'"),
                    "{msg}"
                );
            }
            NegativeWsMode::UnknownType => {
                assert!(
                    msg.contains("unexpected graphql-transport-ws message type")
                        && msg.contains("bogus"),
                    "{msg}"
                );
            }
        }
    }
}

#[tokio::test]
async fn ws_subscription_runner_counts_abrupt_close_and_invalid_json_as_transport_failures() {
    let step =
        "ws: { subprotocol: graphql-transport-ws, graphql: { query: \"subscription { ticks }\" } }";
    for (mode, expected) in [
        (
            NegativeWsMode::AbruptClose,
            "server closed the graphql-transport-ws connection",
        ),
        (
            NegativeWsMode::InvalidJson,
            "graphql-transport-ws message is not JSON",
        ),
    ] {
        let addr = spawn_ws_negative(mode).await;
        let (summary, runner) = run(&yaml("ws", &format!("ws://{addr}"), step, "")).await;
        assert!(summary.http_reqs_total >= 1);
        assert_eq!(summary.http_req_failed, summary.http_reqs_total);
        let live = runner.live_metrics();
        assert_eq!(live.status_2xx, 0);
        assert!(live.status_transport_error >= 1);
        let errors = serde_json::to_string(&summary.errors).unwrap();
        assert!(errors.contains(expected), "{errors}");
    }
}

#[tokio::test]
async fn sse_preset_posts_the_operation_and_stops_at_complete() {
    let (addr, log) = spawn_sse().await;
    let step = "sse: { path: /graphql/stream, preset: graphql-sse, graphql: { query: \"subscription { ticks }\" } }";
    let checks = "{ status: 200, min_events: 2, max_events: 2, graphql_no_errors: true }, { jsonpath: \"$[1].data.tick\" }";
    let (summary, runner) = run(&yaml("sse", &format!("http://{addr}"), step, checks)).await;
    assert!(summary.completed_iterations >= 1);
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert_series(&runner, &["sub", "sub:ttfe", "sub:inter_event"]);
    let log = log.lock().unwrap();
    assert!(log[0].starts_with("POST /graphql/stream"));
    assert!(log[0].contains("text/event-stream") && log[0].contains("application/json"));
}

#[test]
fn invalid_subscription_config_is_rejected() {
    let ok = "subprotocol: graphql-transport-ws, graphql: { query: \"subscription { a }\" }";
    for (kind, fields, path) in [
        ("ws", "graphql: { query: a }", "ws/graphql"),
        ("ws", "max_events: 1", "ws/max_events"),
        ("ws", "subprotocol: graphql-transport-ws", "ws/graphql"),
        ("ws", &format!("{ok}, send_text: x"), "ws/send_text"),
        ("ws", &format!("{ok}, frames: 2"), "ws/frames"),
        ("ws", &format!("{ok}, max_events: 0"), "ws/max_events"),
        ("sse", "path: /, graphql: { query: a }", "sse/graphql"),
        ("sse", "path: /, preset: graphql-sse", "sse/graphql"),
        (
            "sse",
            "path: /, preset: graphql-sse, method: GET, graphql: { query: a }",
            "sse/method",
        ),
        (
            "sse",
            "path: /, preset: graphql-sse, json: {}, graphql: { query: a }",
            "sse/preset",
        ),
    ] {
        let target = if kind == "ws" {
            "ws://a.example.com"
        } else {
            "http://a.example.com"
        };
        let text = yaml(kind, target, &format!("{kind}: {{ {fields} }}"), "");
        match validate_str_with_env(&text, &ProcessEnv, EnvOptions::default()) {
            Err(ConfigError::SemanticValidation { instance_path, .. }) => {
                assert_eq!(
                    instance_path,
                    format!("/scenarios/0/steps/0/{path}"),
                    "{fields}"
                );
            }
            other => panic!("{fields}: {:?}", other.map(|_| ())),
        }
    }
    // Plain ws steps still cannot use event checks, and unknown subprotocols fail the schema.
    let plain = yaml("ws", "ws://a.example.com", "ws: {}", "{ min_events: 1 }");
    assert!(validate_str_with_env(&plain, &ProcessEnv, EnvOptions::default()).is_err());
    let unknown = yaml("ws", "ws://a.example.com", "ws: { subprotocol: mqtt }", "");
    assert!(validate_str_with_env(&unknown, &ProcessEnv, EnvOptions::default()).is_err());

    let text = yaml("ws", "ws://a.example.com", &format!("ws: {{ {ok} }}"), "");
    let doc = loadbench_core::config::validate_str(&text).unwrap();
    assert_eq!(
        validate_spec_json_cardinality(&doc.value, false, usize::MAX),
        Ok(3 * loadbench_core::metrics::STATUS_CLASS_COUNT)
    );
}
