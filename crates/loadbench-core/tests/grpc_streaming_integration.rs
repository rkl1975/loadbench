//! `DynamicGrpcClient` streaming outcomes against an in-process `tonic` server (M5-F2).
#![cfg(feature = "protocols")]

mod support;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http::{Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::Full;
use loadbench_core::protocols::{
    DynamicGrpcClient, GrpcStreamOptions, MAX_RETAINED_STREAM_MESSAGES, ProtocolConnector,
    ProtocolError, json_to_dynamic_message,
};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, Value as ProstValue};
use serde_json::{Value, json};
use support::{StreamProto, StreamServer, spawn_stream_server};
use tokio::net::TcpListener;
use tonic::{body::Body, server::NamedService, transport::Server};
use tower_service::Service;

const SERVER: &str = "stream.v1.StreamService/Server";
const CLIENT: &str = "stream.v1.StreamService/Client";
const BIDI: &str = "stream.v1.StreamService/Bidi";

async fn connect(
    tag: &str,
    max_in_flight: Option<u64>,
    request_timeout: Duration,
) -> (DynamicGrpcClient, StreamServer) {
    let proto = StreamProto::new(tag);
    let server = spawn_stream_server(proto.pool.clone()).await;
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        max_in_flight,
        ..Default::default()
    })
    .intersect(&Default::default());
    let connector = ProtocolConnector::new(
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        &policy,
        TransportTimeouts {
            request: request_timeout,
            ..Default::default()
        },
        &TlsOptions::default(),
    )
    .unwrap();
    let uri = format!("http://{}", server.addr).parse().unwrap();
    let client = DynamicGrpcClient::connect(Arc::new(connector), &uri, proto.pool.clone(), 0)
        .await
        .unwrap();
    (client, server)
}

fn collect() -> GrpcStreamOptions {
    GrpcStreamOptions {
        collect_messages: true,
        ..Default::default()
    }
}

fn texts(messages: &[Value]) -> Vec<&str> {
    messages
        .iter()
        .map(|m| m["text"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn server_stream_reports_ttfm_inter_msg_and_metadata() {
    let (client, _server) = connect("ss", None, Duration::from_secs(5)).await;
    let req = json!({ "text": "a", "count": 4, "delayMs": 20 });
    let out = client
        .server_streaming_json_outcome(SERVER, &req, None, collect())
        .await
        .unwrap();
    assert_eq!((out.status_code, out.message_count), (0, 4));
    assert_eq!(texts(&out.messages), ["a"; 4]);
    assert_eq!(out.metadata["x-session-token"], "meta-session-5511");
    assert!(out.ttfm.unwrap() >= Duration::from_millis(15));
    // Gaps are measured client-side, where a delayed task can read two queued messages back to
    // back, so only their sum is bounded.
    assert_eq!(out.inter_msg.len(), 3);
    assert!(out.inter_msg.iter().sum::<Duration>() >= Duration::from_millis(30));
    assert!(out.latency >= Duration::from_millis(70));
}

#[tokio::test]
async fn max_messages_stops_early_and_retention_is_bounded() {
    let (client, _server) = connect("max", None, Duration::from_secs(10)).await;
    let options = GrpcStreamOptions {
        max_messages: Some(2),
        ..collect()
    };
    let req = json!({ "text": "a", "count": 100000, "delayMs": 5 });
    let out = client
        .server_streaming_json_outcome(SERVER, &req, None, options)
        .await
        .unwrap();
    assert_eq!(
        (out.status_code, out.message_count, out.messages.len()),
        (0, 2, 2)
    );

    let total = MAX_RETAINED_STREAM_MESSAGES + 10;
    let req = json!({ "text": "a", "count": total });
    let out = client
        .server_streaming_json_outcome(SERVER, &req, None, collect())
        .await
        .unwrap();
    assert_eq!(out.message_count as usize, total);
    assert_eq!(out.messages.len(), MAX_RETAINED_STREAM_MESSAGES);
}

#[tokio::test]
async fn non_ok_status_keeps_partial_messages_and_trailers() {
    let (client, _server) = connect("status", None, Duration::from_secs(5)).await;
    let req = json!({ "text": "a", "count": 2, "failCode": 9 });
    let out = client
        .server_streaming_json_outcome(SERVER, &req, None, collect())
        .await
        .unwrap();
    assert_eq!((out.status_code, out.message_count), (9, 2));
    assert_eq!(out.status_message, "mock stream failure");
    assert_eq!(out.metadata["x-trailer"], "trailer-value");

    let reqs = [json!({ "text": "a", "failCode": 7 })];
    let out = client
        .client_streaming_json_outcome(CLIENT, &reqs, None, collect())
        .await
        .unwrap();
    assert_eq!((out.status_code, out.message_count), (7, 0));
    assert_eq!(out.metadata["x-trailer"], "trailer-value");
}

#[tokio::test]
async fn client_and_bidi_streams_send_every_message_at_the_interval() {
    let (client, server) = connect("cb", None, Duration::from_secs(5)).await;
    let reqs: Vec<Value> = ["a", "b", "c"]
        .iter()
        .map(|t| json!({ "text": t }))
        .collect();
    let options = GrpcStreamOptions {
        send_interval: Some(Duration::from_millis(25)),
        ..collect()
    };
    let out = client
        .client_streaming_json_outcome(CLIENT, &reqs, None, options)
        .await
        .unwrap();
    assert_eq!(texts(&out.messages), ["a,b,c"]);
    assert!(out.latency >= Duration::from_millis(45));

    let out = client
        .bidi_streaming_json_outcome(BIDI, &reqs, None, options)
        .await
        .unwrap();
    assert_eq!(texts(&out.messages), ["a", "b", "c"]);
    assert_eq!(out.inter_msg.len(), 2);
    assert!(out.inter_msg.iter().sum::<Duration>() >= Duration::from_millis(30));
    assert_eq!(server.stats.received.lock().unwrap().len(), 6);
}

#[tokio::test]
async fn request_timeout_bounds_the_whole_drain() {
    let (client, _server) = connect("deadline", None, Duration::from_millis(200)).await;
    let started = Instant::now();
    let req = json!({ "text": "a", "count": 1000, "delayMs": 30 });
    let out = client
        .server_streaming_json_outcome(SERVER, &req, None, collect())
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(out.status_code, 4, "{}", out.status_message);
    assert!(out.message_count >= 1 && out.message_count < 1000);

    let slow: Vec<Value> = (0..100).map(|_| json!({ "text": "a" })).collect();
    let options = GrpcStreamOptions {
        send_interval: Some(Duration::from_millis(50)),
        ..collect()
    };
    let out = client
        .client_streaming_json_outcome(CLIENT, &slow, None, options)
        .await
        .unwrap();
    assert_eq!(out.status_code, 4, "{}", out.status_message);
}

#[tokio::test]
async fn open_stream_holds_its_in_flight_permit_until_dropped() {
    let (client, _server) = connect("permit", Some(2), Duration::from_secs(5)).await;
    let input = client.resolve_method(SERVER).unwrap().input();
    let payload = |delay: i32| {
        json_to_dynamic_message(
            &input,
            &json!({ "text": "a", "count": 3, "delayMs": delay }),
        )
        .unwrap()
    };
    let mut first = client
        .server_streaming(SERVER, payload(1), None)
        .await
        .unwrap();
    let second = client
        .bidi_streaming(BIDI, futures_util::stream::pending().boxed(), None)
        .await
        .expect("second stream");
    let refused = client.server_streaming(SERVER, payload(1), None).await;
    assert!(matches!(
        refused,
        Err(ProtocolError::MaxInFlightExceeded { max: 2 })
    ));

    while first.next_message().await.unwrap().is_some() {}
    assert_eq!(first.message_count(), 3);
    assert!(first.last_message_interval().is_some());
    drop(first);
    drop(second);
    client
        .server_streaming(SERVER, payload(1), None)
        .await
        .expect("permits released");
}

#[tokio::test]
async fn runner_streams_feeder_rows_and_applies_message_checks() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use loadbench_core::safety::{Redactor, SsrfPolicy};
    use loadbench_core::transport::TransportConfig;

    let proto = StreamProto::new("feeder");
    let server = spawn_stream_server(proto.pool.clone()).await;
    let csv = proto.dir.join("rows.csv");
    std::fs::write(&csv, "word\nalpha\nbeta\ngamma\ndelta\n").unwrap();
    let yaml = format!(
        r#"
version: "1"
kind: grpc
target: "http://{}"
grpc: {{ proto_files: ["{}"] }}
feeders:
  words: {{ path: "{}", mode: unique, on_exhausted: stop }}
phases:
  - {{ name: p, executor: constant-vus, vus: 1, duration: 5s }}
scenarios:
  - name: s
    steps:
      - name: chat
        grpc:
          method: "{BIDI}"
          mode: bidi_streaming
          stream_feeder: words
          max_messages: 2
          json: {{ text: "say {{{{words.word}}}}" }}
        extract: {{ last: "$[1].text" }}
        checks:
          - {{ grpc_status: 0, min_messages: 2, max_messages: 2 }}
"#,
        server.addr,
        proto.file.display(),
        csv.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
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
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        8,
    )
    .await
    .unwrap();
    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert_eq!(summary.completed_iterations, 2);
    // `on_exhausted: stop` ended the run; nothing drew a row per iteration.
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(
        *server.stats.received.lock().unwrap(),
        ["say alpha", "say beta", "say gamma", "say delta"]
    );
    let agg = runner.histogram_aggregator().lock().unwrap();
    for (step, samples) in [("chat", 2), ("chat:ttfm", 2), ("chat:inter_msg", 2)] {
        let key = MetricKey {
            scenario: "s".to_string(),
            step: step.to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        assert_eq!(agg.by_key(&key).map(|h| h.len()), Some(samples), "{step}");
    }
}

#[tokio::test]
async fn smoke_fails_when_the_stream_feeder_is_already_exhausted() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::safety::{Redactor, SsrfPolicy};
    use loadbench_core::transport::TransportConfig;

    let proto = StreamProto::new("smoke_feeder");
    let server = spawn_stream_server(proto.pool.clone()).await;
    let csv = proto.dir.join("empty.csv");
    std::fs::write(&csv, "word\n").unwrap();
    let yaml = format!(
        "version: \"1\"\nkind: grpc\ntarget: \"http://{}\"\ngrpc: {{ proto_files: [\"{}\"] }}\nfeeders:\n  words: {{ path: \"{}\", on_exhausted: stop }}\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n      - grpc: {{ method: \"{BIDI}\", mode: bidi_streaming, stream_feeder: words, max_messages: 1, json: {{ text: \"{{{{words.word}}}}\" }} }}\n",
        server.addr,
        proto.file.display(),
        csv.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let runner = ScenarioRunner::new(
        spec,
        OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        })
        .intersect(&Default::default()),
        Some(SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        }),
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        8,
    )
    .await
    .unwrap();
    let trace = runner.run_smoke().await.unwrap();
    assert!(!trace.passed);
    assert!(
        trace.steps[0]
            .error
            .as_deref()
            .unwrap()
            .contains("exhausted")
    );
    assert!(server.stats.received.lock().unwrap().is_empty());
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
struct RawFrameService {
    payload: Bytes,
}

impl NamedService for RawFrameService {
    const NAME: &'static str = "stream.v1.StreamService";
}

impl Service<HttpRequest<Body>> for RawFrameService {
    type Response = HttpResponse<Body>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: HttpRequest<Body>) -> Self::Future {
        let payload = self.payload.clone();
        Box::pin(async move {
            Ok(HttpResponse::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(Body::new(Full::new(payload)))
                .unwrap())
        })
    }
}

async fn spawn_raw_grpc_server(payload: Bytes) -> (SocketAddr, AbortOnDrop) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures_util::stream::unfold(listener, move |listener| async move {
        let (stream, _) = listener.accept().await.ok()?;
        Some((Ok::<_, std::io::Error>(stream), listener))
    });
    let service = RawFrameService { payload };
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(service)
            .serve_with_incoming(incoming)
            .await;
    });
    (addr, AbortOnDrop(handle))
}

async fn connect_addr(addr: SocketAddr, pool: DescriptorPool) -> DynamicGrpcClient {
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    let connector = ProtocolConnector::new(
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        &policy,
        TransportTimeouts {
            request: Duration::from_secs(5),
            ..Default::default()
        },
        &TlsOptions::default(),
    )
    .unwrap();
    let uri = format!("http://{addr}").parse().unwrap();
    DynamicGrpcClient::connect(Arc::new(connector), &uri, pool, 0)
        .await
        .unwrap()
}

fn encode_grpc_frame(msg: &DynamicMessage) -> Vec<u8> {
    let encoded = msg.encode_to_vec();
    let mut frame = Vec::with_capacity(5 + encoded.len());
    frame.push(0u8);
    frame.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    frame.extend_from_slice(&encoded);
    frame
}

#[tokio::test]
async fn corrupt_protobuf_payload_returns_internal_and_preserves_prior_messages() {
    let proto = StreamProto::new("corrupt_pb");

    // Case A: corrupt protobuf frame alone.
    let corrupt_frame = Bytes::from_static(&[0, 0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff]);
    let (addr, _srv) = spawn_raw_grpc_server(corrupt_frame.clone()).await;
    let client = connect_addr(addr, proto.pool.clone()).await;
    let out = client
        .server_streaming_json_outcome(SERVER, &json!({ "text": "a" }), None, collect())
        .await
        .unwrap();
    assert_eq!(out.status_code, 13, "expected INTERNAL (13): {out:?}");
    assert_eq!(out.message_count, 0);
    assert!(
        out.status_message
            .contains("failed to decode protobuf message"),
        "{}",
        out.status_message
    );

    let req_msg = json_to_dynamic_message(
        &client.resolve_method(SERVER).unwrap().input(),
        &json!({ "text": "a" }),
    )
    .unwrap();
    let mut stream = client
        .server_streaming(SERVER, req_msg, None)
        .await
        .unwrap();
    let err = stream.next_message().await.unwrap_err();
    assert!(
        matches!(err, ProtocolError::GrpcStatus { code: 13, ref message } if message.contains("failed to decode protobuf message")),
        "unexpected error: {err:?}"
    );

    // Case B: 1 valid stream.v1.Reply frame followed by a corrupt frame preserves partial message.
    let mut reply = DynamicMessage::new(proto.pool.get_message_by_name("stream.v1.Reply").unwrap());
    reply.set_field_by_name("text", ProstValue::String("ok".to_string()));
    reply.set_field_by_name("index", ProstValue::I32(1));
    let mut mixed = encode_grpc_frame(&reply);
    mixed.extend_from_slice(&corrupt_frame);

    let (addr2, _srv2) = spawn_raw_grpc_server(Bytes::from(mixed)).await;
    let client2 = connect_addr(addr2, proto.pool.clone()).await;
    let out2 = client2
        .server_streaming_json_outcome(SERVER, &json!({ "text": "a" }), None, collect())
        .await
        .unwrap();
    assert_eq!(out2.status_code, 13, "expected INTERNAL (13): {out2:?}");
    assert_eq!(out2.message_count, 1);
    assert_eq!(texts(&out2.messages), ["ok"]);
    assert!(
        out2.status_message
            .contains("failed to decode protobuf message"),
        "{}",
        out2.status_message
    );
}

#[tokio::test]
async fn truncated_grpc_frame_returns_internal_unexpected_eof() {
    let proto = StreamProto::new("trunc_grpc");

    // Case A: 5-byte length header claims 100 bytes, only 4 payload bytes arrive.
    let truncated_payload = Bytes::from_static(&[0, 0, 0, 0, 100, 1, 2, 3, 4]);
    let (addr, _srv) = spawn_raw_grpc_server(truncated_payload).await;
    let client = connect_addr(addr, proto.pool.clone()).await;
    let out = client
        .server_streaming_json_outcome(SERVER, &json!({ "text": "a" }), None, collect())
        .await
        .unwrap();
    assert_eq!(out.status_code, 13, "expected INTERNAL (13): {out:?}");
    assert!(
        out.status_message.contains("Unexpected EOF"),
        "{}",
        out.status_message
    );

    let req_msg = json_to_dynamic_message(
        &client.resolve_method(SERVER).unwrap().input(),
        &json!({ "text": "a" }),
    )
    .unwrap();
    let mut stream = client
        .server_streaming(SERVER, req_msg, None)
        .await
        .unwrap();
    let err = stream.next_message().await.unwrap_err();
    assert!(
        matches!(err, ProtocolError::GrpcStatus { code: 13, ref message } if message.contains("Unexpected EOF")),
        "unexpected error: {err:?}"
    );

    // Case B: truncated 5-byte gRPC frame header (only 3 bytes).
    let truncated_header = Bytes::from_static(&[0, 0, 0]);
    let (addr2, _srv2) = spawn_raw_grpc_server(truncated_header).await;
    let client2 = connect_addr(addr2, proto.pool.clone()).await;
    let out2 = client2
        .server_streaming_json_outcome(SERVER, &json!({ "text": "a" }), None, collect())
        .await
        .unwrap();
    assert_eq!(out2.status_code, 13, "expected INTERNAL (13): {out2:?}");
    assert!(
        out2.status_message.contains("Unexpected EOF"),
        "{}",
        out2.status_message
    );
}
