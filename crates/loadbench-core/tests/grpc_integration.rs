#![cfg(feature = "protocols")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::Stream;
use http::{HeaderMap, Uri};
use loadbench_core::config::SafetyConfig;
use loadbench_core::protocols::grpc::run_grpc_scenario;
use loadbench_core::protocols::{
    DynamicCodec, DynamicGrpcClient, GrpcConfig, ProtocolConnector, ProtocolError,
    dynamic_message_to_json, json_to_dynamic_message, load_descriptor_pool_from_proto_source,
};
use loadbench_core::safety::{CidrPermissions, OperatorPolicy, SsrfBlockReason, SsrfError};
use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};
use prost_reflect::DynamicMessage;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::http::Request as HttpRequest;
use tonic::server::{Grpc as ServerGrpc, NamedService};
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};
use tower_service::Service;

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
  rpc ServerStream (EchoRequest) returns (stream EchoReply);
  rpc ClientStream (stream EchoRequest) returns (EchoReply);
  rpc BidiStream (stream EchoRequest) returns (stream EchoReply);
}
"#;

#[derive(Clone)]
struct DynamicMockEchoService {
    pool: prost_reflect::DescriptorPool,
}

impl DynamicMockEchoService {
    fn new(pool: prost_reflect::DescriptorPool) -> Self {
        Self { pool }
    }
}

#[derive(Clone)]
struct MockEchoSvc {
    pool: prost_reflect::DescriptorPool,
}

impl tonic::server::UnaryService<DynamicMessage> for MockEchoSvc {
    type Response = DynamicMessage;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    #[allow(clippy::result_large_err)]
    fn call(&mut self, request: Request<DynamicMessage>) -> Self::Future {
        let req = request.into_inner();
        let reply_desc = self
            .pool
            .get_message_by_name("loadbench.echo.v1.EchoReply")
            .expect("EchoReply descriptor");
        Box::pin(async move {
            let mut reply = DynamicMessage::new(reply_desc);
            if let Some(msg) = req.get_field_by_name("message") {
                reply.set_field_by_name("message", msg.into_owned());
            }
            if let Some(cnt) = req.get_field_by_name("count") {
                reply.set_field_by_name("count", cnt.into_owned());
            }
            Ok(Response::new(reply))
        })
    }
}

impl tonic::server::ServerStreamingService<DynamicMessage> for MockEchoSvc {
    type Response = DynamicMessage;
    type ResponseStream =
        Pin<Box<dyn Stream<Item = Result<Self::Response, Status>> + Send + 'static>>;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send,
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
            let msg_val = req
                .get_field_by_name("message")
                .map(|v| v.as_str().unwrap_or_default().to_owned())
                .unwrap_or_default();
            let count = req
                .get_field_by_name("count")
                .and_then(|v| v.as_i32())
                .unwrap_or(1)
                .max(1);

            let stream = futures_util::stream::iter((0..count).map(move |idx| {
                let mut reply = DynamicMessage::new(reply_desc.clone());
                reply.set_field_by_name(
                    "message",
                    prost_reflect::Value::String(format!("{msg_val}#{idx}")),
                );
                reply.set_field_by_name("count", prost_reflect::Value::I32(idx));
                Ok(reply)
            }));
            Ok(Response::new(Box::pin(stream) as Self::ResponseStream))
        })
    }
}

impl tonic::server::ClientStreamingService<DynamicMessage> for MockEchoSvc {
    type Response = DynamicMessage;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, request: Request<Streaming<DynamicMessage>>) -> Self::Future {
        let mut stream = request.into_inner();
        let reply_desc = self
            .pool
            .get_message_by_name("loadbench.echo.v1.EchoReply")
            .expect("EchoReply descriptor");
        Box::pin(async move {
            let mut parts = Vec::new();
            let mut total = 0_i32;
            while let Some(item) = stream.message().await? {
                if let Some(m) = item.get_field_by_name("message")
                    && let Some(s) = m.as_str()
                {
                    parts.push(s.to_owned());
                }
                if let Some(c) = item.get_field_by_name("count").and_then(|v| v.as_i32()) {
                    total += c;
                }
            }
            let mut reply = DynamicMessage::new(reply_desc);
            reply.set_field_by_name("message", prost_reflect::Value::String(parts.join(",")));
            reply.set_field_by_name("count", prost_reflect::Value::I32(total));
            Ok(Response::new(reply))
        })
    }
}

impl tonic::server::StreamingService<DynamicMessage> for MockEchoSvc {
    type Response = DynamicMessage;
    type ResponseStream =
        Pin<Box<dyn Stream<Item = Result<Self::Response, Status>> + Send + 'static>>;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = Result<Response<Self::ResponseStream>, Status>> + Send,
        >,
    >;

    fn call(&mut self, request: Request<Streaming<DynamicMessage>>) -> Self::Future {
        let stream = request.into_inner();
        let reply_desc = self
            .pool
            .get_message_by_name("loadbench.echo.v1.EchoReply")
            .expect("EchoReply descriptor");
        Box::pin(async move {
            let out_stream = async_stream_echo(stream, reply_desc);
            Ok(Response::new(Box::pin(out_stream) as Self::ResponseStream))
        })
    }
}

fn async_stream_echo(
    stream: Streaming<DynamicMessage>,
    reply_desc: prost_reflect::MessageDescriptor,
) -> impl Stream<Item = Result<DynamicMessage, Status>> + Send + 'static {
    futures_util::stream::unfold(
        (stream, reply_desc),
        |(mut stream, reply_desc)| async move {
            match stream.message().await {
                Ok(Some(item)) => {
                    let mut reply = DynamicMessage::new(reply_desc.clone());
                    if let Some(m) = item.get_field_by_name("message") {
                        reply.set_field_by_name("message", m.into_owned());
                    }
                    if let Some(c) = item.get_field_by_name("count") {
                        reply.set_field_by_name("count", c.into_owned());
                    }
                    Some((Ok(reply), (stream, reply_desc)))
                }
                Ok(None) => None,
                Err(e) => Some((Err(e), (stream, reply_desc))),
            }
        },
    )
}

impl tonic::server::NamedService for DynamicMockEchoService {
    const NAME: &'static str = "loadbench.echo.v1.EchoService";
}

impl Service<HttpRequest<tonic::body::Body>> for DynamicMockEchoService {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<tonic::body::Body>) -> Self::Future {
        let pool = self.pool.clone();
        let svc = self.pool.get_service_by_name(Self::NAME).expect("service");
        let path = req.uri().path().to_owned();

        Box::pin(async move {
            let method_name = path.rsplit('/').next().unwrap_or("");
            let Some(method_desc) = svc.methods().find(|m| m.name() == method_name) else {
                return Ok(Status::unimplemented(format!("unknown method {path}")).into_http());
            };
            let codec = DynamicCodec::new(method_desc.output(), method_desc.input());
            let mut grpc = ServerGrpc::new(codec);
            let handler = MockEchoSvc { pool };

            let resp = match method_name {
                "Unary" => grpc.unary(handler, req).await,
                "ServerStream" => grpc.server_streaming(handler, req).await,
                "ClientStream" => grpc.client_streaming(handler, req).await,
                "BidiStream" => grpc.streaming(handler, req).await,
                _ => Status::unimplemented("unknown").into_http(),
            };
            Ok(resp)
        })
    }
}

async fn spawn_mock_grpc_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let pool = load_descriptor_pool_from_proto_source("echo.proto", ECHO_PROTO)
        .expect("compile ECHO_PROTO");
    let fds_bytes = pool.encode_to_vec();

    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(&fds_bytes)
        .build_v1()
        .expect("reflection v1 service");

    let echo_svc = DynamicMockEchoService::new(pool);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);

    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(reflection)
            .add_service(echo_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    (addr, handle)
}

fn make_connector(
    host: &str,
    ip: IpAddr,
    allow_loopback: bool,
    allow_loopback_ports: Vec<u16>,
    max_rps: Option<u64>,
    max_in_flight: Option<u64>,
) -> Arc<ProtocolConnector> {
    let mut records = HashMap::new();
    records.insert(host.to_owned(), vec![ip]);
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));

    let op_policy = OperatorPolicy {
        allow_hosts: Some(vec![host.to_owned()]),
        max_rps,
        max_in_flight,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback,
            allow_loopback_ports,
            allow_private_cidrs: false,
            allow_metadata: false,
            allow_proxy_env: false,
        },
    };
    let effective = op_policy.intersect(&SafetyConfig::default());
    Arc::new(
        ProtocolConnector::new(
            dns,
            &effective,
            TransportTimeouts::default(),
            &TlsOptions::default(),
        )
        .expect("build connector"),
    )
}

#[tokio::test]
async fn dynamic_grpc_reflection_unary_and_streaming_calls() {
    let (addr, server) = spawn_mock_grpc_server().await;
    let connector = make_connector(
        "grpc.loadbench.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        true,
        vec![addr.port()],
        Some(500),
        Some(16),
    );
    let uri: Uri = format!("http://grpc.loadbench.test:{}", addr.port())
        .parse()
        .unwrap();

    // 1. Discover descriptors dynamically via tonic-reflection v1.
    let client = DynamicGrpcClient::connect_with_reflection(connector.clone(), &uri, &[], 0)
        .await
        .expect("connect with reflection");

    // 2. Unary JSON call.
    let (reply_json, _hdrs, _lat) = client
        .unary_json(
            "loadbench.echo.v1.EchoService/Unary",
            &serde_json::json!({"message": "hello-grpc", "count": 42}),
            Some(&HeaderMap::new()),
        )
        .await
        .expect("unary_json");
    assert_eq!(reply_json["message"], "hello-grpc");
    assert_eq!(reply_json["count"], 42);

    // 3. Server-streaming call.
    let req_desc = client
        .descriptor_pool()
        .get_message_by_name("loadbench.echo.v1.EchoRequest")
        .unwrap();
    let s_req = json_to_dynamic_message(
        &req_desc,
        &serde_json::json!({"message": "srv", "count": 3}),
    )
    .unwrap();
    let stream = client
        .server_streaming("loadbench.echo.v1.EchoService/ServerStream", s_req, None)
        .await
        .expect("server_streaming");
    let items = stream.collect_all().await.expect("collect server stream");
    assert_eq!(items.len(), 3);
    let last_json = dynamic_message_to_json(&items[2]).unwrap();
    assert_eq!(last_json["message"], "srv#2");
    assert_eq!(last_json["count"], 2);

    // 4. Client-streaming call.
    let c_msgs: Vec<DynamicMessage> = (1..=3)
        .map(|i| {
            json_to_dynamic_message(
                &req_desc,
                &serde_json::json!({"message": format!("p{i}"), "count": i}),
            )
            .unwrap()
        })
        .collect();
    let c_resp = client
        .client_streaming(
            "loadbench.echo.v1.EchoService/ClientStream",
            futures_util::stream::iter(c_msgs),
            None,
        )
        .await
        .expect("client_streaming");
    let c_json = dynamic_message_to_json(&c_resp.message).unwrap();
    assert_eq!(c_json["message"], "p1,p2,p3");
    assert_eq!(c_json["count"], 6);

    // 5. Bidirectional-streaming call.
    let b_msgs: Vec<DynamicMessage> = ["a", "b"]
        .into_iter()
        .enumerate()
        .map(|(idx, s)| {
            json_to_dynamic_message(
                &req_desc,
                &serde_json::json!({"message": s, "count": idx as i32 + 10}),
            )
            .unwrap()
        })
        .collect();
    let b_stream = client
        .bidi_streaming(
            "loadbench.echo.v1.EchoService/BidiStream",
            futures_util::stream::iter(b_msgs),
            None,
        )
        .await
        .expect("bidi_streaming");
    let b_items = b_stream.collect_all().await.expect("collect bidi stream");
    assert_eq!(b_items.len(), 2);
    assert_eq!(
        dynamic_message_to_json(&b_items[1]).unwrap()["message"],
        "b"
    );

    // 6. Scenario runner with Histogram<u64>.
    let pool = load_descriptor_pool_from_proto_source("echo.proto", ECHO_PROTO).unwrap();
    let mut cfg = GrpcConfig::new(
        uri,
        "loadbench.echo.v1.EchoService/Unary",
        serde_json::json!({"message": "bench", "count": 1}),
    );
    cfg.connections = 2;
    cfg.calls_per_connection = 5;
    let summary = run_grpc_scenario(connector, pool, &cfg)
        .await
        .expect("run_grpc_scenario");
    assert_eq!(summary.connections_opened, 2);
    assert_eq!(summary.calls_attempted, 10);
    assert_eq!(summary.calls_succeeded, 10);
    assert_eq!(summary.calls_failed, 0);
    assert_eq!(summary.latency_us.len(), 10);

    server.abort();
}

#[tokio::test]
async fn grpc_ssrf_cidr_denial_and_policy_enforcement() {
    let pool = load_descriptor_pool_from_proto_source("echo.proto", ECHO_PROTO).unwrap();

    // 1. Loopback denied when allow_loopback = false.
    let deny_loopback = make_connector(
        "grpc.loadbench.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        false,
        vec![],
        None,
        None,
    );
    let err = DynamicGrpcClient::connect(
        deny_loopback,
        &"http://grpc.loadbench.test:50051".parse().unwrap(),
        pool.clone(),
        0,
    )
    .await
    .err()
    .expect("loopback must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));

    // 2. Cloud metadata CIDR (169.254.169.254) denied.
    let deny_metadata = make_connector(
        "metadata.loadbench.test",
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        false,
        vec![],
        None,
        None,
    );
    let err = DynamicGrpcClient::connect(
        deny_metadata,
        &"http://metadata.loadbench.test:80".parse().unwrap(),
        pool.clone(),
        0,
    )
    .await
    .err()
    .expect("metadata CIDR must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));

    // 3. RFC1918 private CIDR (10.0.0.1) denied.
    let deny_private = make_connector(
        "internal.loadbench.test",
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        false,
        vec![],
        None,
        None,
    );
    let err = DynamicGrpcClient::connect(
        deny_private,
        &"http://internal.loadbench.test:50051".parse().unwrap(),
        pool.clone(),
        0,
    )
    .await
    .err()
    .expect("private CIDR must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::PrivateCidr,
            ..
        })
    ));

    // 4. Host not in allow_hosts denied.
    let deny_host = make_connector(
        "allowed.loadbench.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        true,
        vec![50051],
        None,
        None,
    );
    let err = DynamicGrpcClient::connect(
        deny_host,
        &"http://evil.loadbench.test:50051".parse().unwrap(),
        pool.clone(),
        0,
    )
    .await
    .err()
    .expect("disallowed host must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::HostNotAllowed { .. })
    ));

    // 5. operator_policy max_rps ceiling enforced per RPC.
    let (addr, server) = spawn_mock_grpc_server().await;
    let throttled_connector = make_connector(
        "grpc.loadbench.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        true,
        vec![addr.port()],
        Some(1),
        Some(4),
    );
    let uri: Uri = format!("http://grpc.loadbench.test:{}", addr.port())
        .parse()
        .unwrap();
    let client = DynamicGrpcClient::connect(throttled_connector, &uri, pool, 0)
        .await
        .expect("connect throttled client");
    let _ = client
        .unary_json(
            "loadbench.echo.v1.EchoService/Unary",
            &serde_json::json!({"message": "first", "count": 1}),
            None,
        )
        .await
        .expect("first call within max_rps=1 succeeds");
    let mut saw_throttled = false;
    for _ in 0..5 {
        if matches!(
            client
                .unary_json(
                    "loadbench.echo.v1.EchoService/Unary",
                    &serde_json::json!({"message": "burst", "count": 2}),
                    None,
                )
                .await,
            Err(ProtocolError::PolicyThrottled(_))
        ) {
            saw_throttled = true;
            break;
        }
    }
    assert!(saw_throttled, "expected max_rps=1 to throttle burst RPCs");
    server.abort();
}
