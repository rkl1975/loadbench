use crate::support;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::{MetricKey, StatusClass};
use loadbench_core::protocols::{
    DynamicCodec, load_descriptor_pool_from_cap_handles, load_descriptor_pool_from_proto_files,
};
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, REDACTED, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TlsOptions, TransportConfig, TransportTimeouts,
};
use prost_reflect::DynamicMessage;
use tokio::net::TcpListener;
use tonic::codegen::http::Request as HttpRequest;
use tonic::metadata::MetadataValue;
use tonic::server::{Grpc as ServerGrpc, NamedService};
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tower_service::Service;

const COMMON_PROTO: &str = r#"
syntax = "proto3";
package common.v1;

message RequestMeta {
  string correlation_id = 1;
}
"#;

const ORDERS_PROTO: &str = r#"
syntax = "proto3";
package orders.v1;

import "google/protobuf/empty.proto";
import "common.proto";

message AuthRequest {
  string client_id = 1;
}

message AuthReply {
  string access_token = 1;
  string opaque_blob = 2;
}

message CreateOrderRequest {
  common.v1.RequestMeta meta = 1;
  string sku = 2;
  int32 qty = 3;
}

message CreateOrderReply {
  string order_id = 1;
  string status = 2;
}

message ErrorRequest {
  string mode = 1;
}

service OrderService {
  rpc Authenticate (AuthRequest) returns (AuthReply);
  rpc CreateOrder (CreateOrderRequest) returns (CreateOrderReply);
  rpc Ping (google.protobuf.Empty) returns (google.protobuf.Empty);
  rpc TriggerError (ErrorRequest) returns (CreateOrderReply);
}
"#;

#[derive(Default)]
struct ServerStats {
    connections: AtomicUsize,
    hits: AtomicUsize,
    seen_auth_headers: std::sync::Mutex<Vec<String>>,
    seen_skus: std::sync::Mutex<Vec<String>>,
}

#[derive(Clone)]
struct DynamicOrderService {
    pool: prost_reflect::DescriptorPool,
    stats: Arc<ServerStats>,
}

#[derive(Clone)]
struct OrderUnarySvc {
    pool: prost_reflect::DescriptorPool,
    method: String,
    stats: Arc<ServerStats>,
}

impl tonic::server::UnaryService<DynamicMessage> for OrderUnarySvc {
    type Response = DynamicMessage;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, request: Request<DynamicMessage>) -> Self::Future {
        let pool = self.pool.clone();
        let method = self.method.clone();
        let stats = Arc::clone(&self.stats);
        let auth_hdr = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let req = request.into_inner();

        Box::pin(async move {
            stats.hits.fetch_add(1, Ordering::SeqCst);
            if let Some(auth) = auth_hdr {
                stats.seen_auth_headers.lock().unwrap().push(auth);
            }

            match method.as_str() {
                "Authenticate" => {
                    let desc = pool
                        .get_message_by_name("orders.v1.AuthReply")
                        .expect("AuthReply");
                    let mut reply = DynamicMessage::new(desc);
                    reply.set_field_by_name(
                        "access_token",
                        prost_reflect::Value::String("grpc_secret_tok_987654".to_string()),
                    );
                    reply.set_field_by_name(
                        "opaque_blob",
                        prost_reflect::Value::String("opaque_secret_value_445566".to_string()),
                    );
                    let mut resp = Response::new(reply);
                    resp.metadata_mut()
                        .insert("x-server-trace", MetadataValue::from_static("trace-ok-1"));
                    Ok(resp)
                }
                "CreateOrder" => {
                    let mut order_id = "ord-42".to_string();
                    if let Some(sku) = req
                        .get_field_by_name("sku")
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                    {
                        if let Some(echoed) = sku.strip_prefix("echo_boundary:") {
                            order_id = echoed.to_string();
                        }
                        stats.seen_skus.lock().unwrap().push(sku);
                    }
                    let desc = pool
                        .get_message_by_name("orders.v1.CreateOrderReply")
                        .expect("CreateOrderReply");
                    let mut reply = DynamicMessage::new(desc);
                    reply.set_field_by_name("order_id", prost_reflect::Value::String(order_id));
                    reply.set_field_by_name(
                        "status",
                        prost_reflect::Value::String("CREATED".to_string()),
                    );
                    Ok(Response::new(reply))
                }
                "Ping" => {
                    let desc = pool
                        .get_message_by_name("google.protobuf.Empty")
                        .expect("Empty");
                    Ok(Response::new(DynamicMessage::new(desc)))
                }
                "TriggerError" => {
                    let mode = req
                        .get_field_by_name("mode")
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .unwrap_or_default();
                    match mode.as_str() {
                        "not_found" => Err(Status::not_found("order missing")),
                        "unavailable" => Err(Status::unavailable("backend overloaded")),
                        s if s.starts_with("echo_boundary:") => Err(Status::internal(
                            s.trim_start_matches("echo_boundary:").to_string(),
                        )),
                        _ => Err(Status::internal("unexpected failure")),
                    }
                }
                _ => Err(Status::unimplemented("unknown method")),
            }
        })
    }
}

impl NamedService for DynamicOrderService {
    const NAME: &'static str = "orders.v1.OrderService";
}

impl Service<HttpRequest<tonic::body::Body>> for DynamicOrderService {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<tonic::body::Body>) -> Self::Future {
        let pool = self.pool.clone();
        let stats = Arc::clone(&self.stats);
        let svc = pool.get_service_by_name(Self::NAME).expect("OrderService");
        let path = req.uri().path().to_owned();

        Box::pin(async move {
            let method_name = path.rsplit('/').next().unwrap_or("").to_owned();
            let Some(method_desc) = svc.methods().find(|m| m.name() == method_name) else {
                return Ok(Status::unimplemented(format!("unknown method {path}")).into_http());
            };
            let codec = DynamicCodec::new(method_desc.output(), method_desc.input());
            let mut grpc = ServerGrpc::new(codec);
            let handler = OrderUnarySvc {
                pool,
                method: method_name,
                stats,
            };
            Ok(grpc.unary(handler, req).await)
        })
    }
}

struct TempProtoDir {
    dir: std::path::PathBuf,
    orders_proto: std::path::PathBuf,
    descriptor_set_binpb: std::path::PathBuf,
    pool: prost_reflect::DescriptorPool,
}

impl TempProtoDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_grpc_runner_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp proto dir");
        std::fs::write(dir.join("common.proto"), COMMON_PROTO).unwrap();
        let orders_proto = dir.join("orders.proto");
        std::fs::write(&orders_proto, ORDERS_PROTO).unwrap();

        let pool = load_descriptor_pool_from_proto_files(&[&orders_proto], &[&dir])
            .expect("compile orders.proto");
        let fds_bytes = pool.encode_to_vec();
        let descriptor_set_binpb = dir.join("orders.binpb");
        std::fs::write(&descriptor_set_binpb, &fds_bytes).unwrap();

        Self {
            dir,
            orders_proto,
            descriptor_set_binpb,
            pool,
        }
    }
}

impl Drop for TempProtoDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

enum ReflectionMode {
    V1,
    V1AlphaOnly,
}

async fn spawn_order_server(
    pool: prost_reflect::DescriptorPool,
    reflection_mode: ReflectionMode,
) -> (SocketAddr, Arc<ServerStats>, tokio::task::JoinHandle<()>) {
    let stats = Arc::new(ServerStats::default());
    let fds_bytes = pool.encode_to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let stats_conn = Arc::clone(&stats);
    let incoming = futures_util::stream::unfold(listener, move |listener| {
        let stats_conn = Arc::clone(&stats_conn);
        async move {
            match listener.accept().await {
                Ok((stream, _)) => {
                    stats_conn.connections.fetch_add(1, Ordering::SeqCst);
                    Some((Ok::<_, std::io::Error>(stream), listener))
                }
                Err(_) => None,
            }
        }
    });

    let order_svc = DynamicOrderService {
        pool,
        stats: Arc::clone(&stats),
    };

    let handle = match reflection_mode {
        ReflectionMode::V1 => {
            let reflection = tonic_reflection::server::Builder::configure()
                .register_encoded_file_descriptor_set(&fds_bytes)
                .build_v1()
                .expect("reflection v1");
            tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(reflection)
                    .add_service(order_svc)
                    .serve_with_incoming(incoming)
                    .await;
            })
        }
        ReflectionMode::V1AlphaOnly => {
            let reflection = tonic_reflection::server::Builder::configure()
                .register_encoded_file_descriptor_set(&fds_bytes)
                .build_v1alpha()
                .expect("reflection v1alpha");
            tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(reflection)
                    .add_service(order_svc)
                    .serve_with_incoming(incoming)
                    .await;
            })
        }
    };

    (addr, stats, handle)
}

fn build_policy(
    allow_loopback: bool,
    max_rps: Option<u64>,
) -> (loadbench_core::safety::EffectivePolicy, SsrfPolicy) {
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(allow_loopback),
        max_rps,
        ..Default::default()
    });
    let effective = op.intersect(&Default::default());
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: if effective.cidrs.allow_loopback {
            Some(effective.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: effective.cidrs.allow_private_cidrs,
        allow_metadata: effective.cidrs.allow_metadata,
        respect_proxy_env: effective.cidrs.allow_proxy_env,
        ..Default::default()
    };
    (effective, ssrf)
}

fn default_transport(graceful_stop: Duration) -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(2),
            graceful_stop,
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn grpc_proto_files_imports_extract_chaining_thresholds_and_aggregator() {
    let temp = TempProtoDir::new("proto_imports");
    let (addr, stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    let yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}"]
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 2
    duration: "180ms"
thresholds:
  - "http_req_duration{{quantile:p95}} < 2000ms"
  - "http_req_failed == 0"
scenarios:
  - name: "order_flow"
    steps:
      - name: "auth"
        grpc:
          method: "orders.v1.OrderService/Authenticate"
          json:
            client_id: "c-1"
        extract:
          access_token:
            path: "$.accessToken"
            secret: true
        checks:
          - grpc_status: 0
          - jsonpath: "$.accessToken"
            min_len: 5
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            authorization: "Bearer {{{{access_token}}}}"
          json:
            meta:
              correlation_id: "corr-1"
            sku: "sku-{{{{access_token}}}}"
            qty: 2
        checks:
          - grpc_status: 0
          - jsonpath: "$.orderId"
            min_len: 1
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
        checks:
          - grpc_status: 0
"#,
        temp.orders_proto.display(),
        temp.dir.display()
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid grpc spec")
        .spec
        .expect("materialized");
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec.clone(),
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(spec.timeouts.graceful_stop_duration().unwrap()),
        dns,
        16,
    )
    .await
    .expect("build grpc runner");

    let details = runner.run_with_details(false).await.expect("run");
    assert!(details.summary.http_reqs_total >= 3);
    assert_eq!(details.summary.http_req_failed, 0);
    assert!(
        details.thresholds_passed,
        "thresholds should pass: {:?}",
        details.threshold_outcomes
    );
    assert!(details.service_latency.samples >= 3);

    // Verify extract chaining reached the server.
    let auths = stats.seen_auth_headers.lock().unwrap();
    assert!(!auths.is_empty());
    assert!(auths.iter().all(|a| a == "Bearer grpc_secret_tok_987654"));
    let skus = stats.seen_skus.lock().unwrap();
    assert!(skus.iter().all(|s| s == "sku-grpc_secret_tok_987654"));

    // Verify HistogramAggregator recorded (scenario, step, Success2xx) series & counters.
    let agg = runner.histogram_aggregator().lock().unwrap();
    let auth_key = MetricKey {
        scenario: "order_flow".to_string(),
        step: "auth".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let create_key = MetricKey {
        scenario: "order_flow".to_string(),
        step: "create".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    assert!(agg.by_key(&auth_key).is_some_and(|h| !h.is_empty()));
    assert!(agg.by_key(&create_key).is_some_and(|h| !h.is_empty()));
    assert_eq!(
        agg.recorded_counters().http_reqs_total,
        details.summary.http_reqs_total
    );
    assert_eq!(agg.recorded_counters().http_req_failed, 0);

    server.abort();
}

#[tokio::test]
async fn grpc_reflection_v1_and_v1alpha_dry_run_zero_dial_and_smoke_redacted() {
    let temp = TempProtoDir::new("reflection");

    // 1. Reflection v1: dry_run must NOT dial; run_smoke resolves reflection and redacts secrets.
    let (addr_v1, stats_v1, server_v1) =
        spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    let yaml_v1 = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr_v1}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "smoke_sc"
    steps:
      - name: "auth"
        grpc:
          method: "orders.v1.OrderService/Authenticate"
          json:
            client_id: "smoke"
        extract:
          tok:
            path: "$.accessToken"
            secret: true
        checks:
          - grpc_status: 0
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            authorization: "Bearer {{{{tok}}}}"
          json:
            sku: "smoke-item"
            qty: 1
        checks:
          - grpc_status: 0
"#
    );

    let spec_v1 = validate_str_with_env(&yaml_v1, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_v1 = ScenarioRunner::new(
        spec_v1,
        effective.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        Arc::clone(&dns),
        16,
    )
    .await
    .expect("construct reflection runner without dialing");

    let dry = runner_v1.dry_run().await.expect("dry_run");
    assert_eq!(
        stats_v1.connections.load(Ordering::SeqCst),
        0,
        "dry_run with reflection: true must make zero network connections"
    );
    assert_eq!(dry.rendered_preview_urls.len(), 2);
    assert!(dry.rendered_preview_urls[0].contains("Authenticate"));

    let smoke = runner_v1.run_smoke().await.expect("run_smoke");
    assert!(smoke.passed, "smoke should pass: {smoke:?}");
    assert_eq!(smoke.steps.len(), 2);
    assert_eq!(smoke.steps[0].status, Some(0));
    assert!(stats_v1.connections.load(Ordering::SeqCst) >= 1);
    let smoke_json = serde_json::to_string(&smoke).unwrap();
    assert!(!smoke_json.contains("grpc_secret_tok_987654"));
    assert!(smoke_json.contains(REDACTED));
    assert!(
        smoke.steps[0]
            .response_headers
            .iter()
            .any(|(k, v)| k == "x-server-trace" && v == "trace-ok-1")
    );

    server_v1.abort();

    // 2. Reflection v1alpha-only fallback.
    let (addr_va, stats_va, server_va) =
        spawn_order_server(temp.pool.clone(), ReflectionMode::V1AlphaOnly).await;
    let yaml_va = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr_va}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "va"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            sku: "alpha-sku"
            qty: 1
        checks:
          - grpc_status: 0
"#
    );
    let spec_va = validate_str_with_env(&yaml_va, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let runner_va = ScenarioRunner::new(
        spec_va,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        dns,
        16,
    )
    .await
    .unwrap();
    let summary_va = runner_va.run(false).await.expect("v1alpha run");
    assert!(summary_va.http_reqs_total > 0);
    assert_eq!(summary_va.http_req_failed, 0);
    assert!(stats_va.hits.load(Ordering::SeqCst) > 0);
    server_va.abort();
}

#[tokio::test]
async fn grpc_status_class_mapping_checks_and_redacted_error_ring() {
    let temp = TempProtoDir::new("status_checks");
    let (addr, _stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    // 1. NotFound (5) with matching check `grpc_status: 5` -> passes, ClientError4xx counted.
    let yaml_ok_4xx = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
thresholds:
  - "http_req_failed == 0"
scenarios:
  - name: "s_not_found"
    steps:
      - name: "nf"
        grpc:
          method: "orders.v1.OrderService/TriggerError"
          json:
            mode: "not_found"
        checks:
          - grpc_status: 5
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec1 = validate_str_with_env(&yaml_ok_4xx, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner1 = ScenarioRunner::new(
        spec1,
        effective.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        Arc::clone(&dns),
        16,
    )
    .await
    .unwrap();
    let details1 = runner1.run_with_details(false).await.unwrap();
    assert!(details1.summary.http_reqs_total > 0);
    assert_eq!(details1.summary.http_req_failed, 0);
    assert!(details1.thresholds_passed);
    assert!(runner1.live_metrics().status_4xx > 0);
    {
        let agg = runner1.histogram_aggregator().lock().unwrap();
        let key = MetricKey {
            scenario: "s_not_found".to_string(),
            step: "nf".to_string(),
            status_class: StatusClass::ClientError4xx,
            phase_id: None,
        };
        assert!(agg.by_key(&key).is_some_and(|h| !h.is_empty()));
    }

    // 2. Unavailable (14) without check -> fails, ServerError5xx counted, secret redacted in error_ring.
    let yaml_5xx = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s_unavail"
    steps:
      - name: "unavail"
        grpc:
          method: "orders.v1.OrderService/TriggerError"
          metadata:
            authorization: "Bearer secret_grpc_err_tok_555"
          json:
            mode: "unavailable"
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec2 = validate_str_with_env(&yaml_5xx, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let redactor2 = Redactor::new();
    redactor2.add_global_secret("secret_grpc_err_tok_555");
    let runner2 = ScenarioRunner::new(
        spec2,
        effective,
        Some(ssrf),
        redactor2,
        default_transport(Duration::from_secs(1)),
        dns,
        8,
    )
    .await
    .unwrap();
    let summary2 = runner2.run(false).await.unwrap();
    assert!(summary2.http_req_failed > 0);
    assert!(runner2.live_metrics().status_5xx > 0);
    let err_json = serde_json::to_string(&summary2.errors).unwrap();
    assert!(!err_json.contains("secret_grpc_err_tok_555"));
    assert!(err_json.contains(REDACTED));

    server.abort();
}

#[tokio::test]
async fn grpc_single_rps_gate_and_calls_per_connection_rotation() {
    let temp = TempProtoDir::new("rps_conn");
    let (addr, stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    // 1. Single RPS gate: max_rps=2 over 200ms at rate=30 -> throttled by ScenarioRunner only,
    //    never by ProtocolConnector (status_transport_error == 0).
    let yaml_rps = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "burst"
    executor: "constant-arrival-rate"
    rate: 30
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec_rps = validate_str_with_env(&yaml_rps, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective_rps, ssrf_rps) = build_policy(true, Some(2));
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_rps = ScenarioRunner::new(
        spec_rps,
        effective_rps,
        Some(ssrf_rps),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        Arc::clone(&dns),
        16,
    )
    .await
    .unwrap();
    let summary_rps = runner_rps.run(false).await.unwrap();
    assert!(
        summary_rps.policy_throttled_total > 0,
        "expected throttling"
    );
    assert!(
        summary_rps.http_reqs_total >= 1 && summary_rps.http_reqs_total <= 4,
        "expected max_rps=2 to allow ~2 requests in 200ms, got {}",
        summary_rps.http_reqs_total
    );
    assert_eq!(summary_rps.http_req_failed, 0);
    assert_eq!(runner_rps.live_metrics().status_transport_error, 0);

    // 2. calls_per_connection: 1 opens a fresh connection per call.
    stats.connections.store(0, Ordering::SeqCst);
    stats.hits.store(0, Ordering::SeqCst);
    let yaml_conn = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "rotate"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "s_rot"
    steps:
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
          calls_per_connection: 1
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec_conn = validate_str_with_env(&yaml_conn, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective_conn, ssrf_conn) = build_policy(true, None);
    let runner_conn = ScenarioRunner::new(
        spec_conn,
        effective_conn,
        Some(ssrf_conn),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        dns,
        16,
    )
    .await
    .unwrap();
    let summary_conn = runner_conn.run(false).await.unwrap();
    assert!(summary_conn.http_reqs_total >= 2);
    assert!(
        stats.connections.load(Ordering::SeqCst) >= 2,
        "calls_per_connection: 1 must open multiple connections, got {}",
        stats.connections.load(Ordering::SeqCst)
    );

    server.abort();
}

#[tokio::test]
async fn grpc_ssrf_blocks_ipv4_mapped_ipv6_literals_and_static_dns_and_cap_std_options_work() {
    let temp = TempProtoDir::new("ssrf_cap");

    // 1. Literal IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) & metadata (::ffff:169.254.169.254)
    //    plus hostname resolving via static DNS to ::ffff:169.254.169.254.
    let (addr, stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    for (target, dns_records) in [
        (
            format!("http://[::ffff:127.0.0.1]:{}", addr.port()),
            HashMap::new(),
        ),
        (
            "http://[::ffff:169.254.169.254]:80".to_string(),
            HashMap::new(),
        ),
        (
            "http://mapped-meta.internal:80".to_string(),
            HashMap::from([(
                "mapped-meta.internal".to_string(),
                vec![IpAddr::V6(Ipv6Addr::new(
                    0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe,
                ))],
            )]),
        ),
    ] {
        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "{target}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "ssrf"
    steps:
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
"#,
            temp.descriptor_set_binpb.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (effective, ssrf) = build_policy(false, None);
        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            dns_records,
        ));
        let runner = ScenarioRunner::new(
            spec,
            effective,
            Some(ssrf),
            Redactor::new(),
            default_transport(Duration::from_secs(1)),
            dns,
            8,
        )
        .await
        .unwrap();
        let summary = runner.run(false).await.unwrap();
        assert!(
            summary.http_req_failed > 0,
            "SSRF target {target} must fail"
        );
        assert!(
            runner.live_metrics().status_transport_error > 0,
            "SSRF target {target} must record TransportError"
        );
        assert_eq!(stats.hits.load(Ordering::SeqCst), 0);
    }

    // 2. cap_std handle descriptor loading + RunnerOptions preloaded DescriptorPool.
    let cap_dir =
        cap_std::fs::Dir::open_ambient_dir(&temp.dir, cap_std::ambient_authority()).unwrap();
    let cap_file = cap_dir.open("orders.proto").unwrap();
    let inc_dir = cap_dir.try_clone().unwrap();
    let cap_pool = load_descriptor_pool_from_cap_handles(&[("orders.proto", cap_file)], &[inc_dir])
        .expect("cap_std load");

    let yaml_cap = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  proto_files: ["/nonexistent/must_not_touch_std_fs.proto"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "cap_sc"
    steps:
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
        checks:
          - grpc_status: 0
"#
    );
    let spec_cap = validate_str_with_env(&yaml_cap, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective_ok, ssrf_ok) = build_policy(true, None);
    let dns_ok = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_cap = ScenarioRunner::new_with_feeders_and_options(
        spec_cap,
        effective_ok,
        Some(ssrf_ok),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        dns_ok,
        8,
        Vec::new(),
        RunnerOptions {
            grpc_descriptor_pool: Some(cap_pool),
            ..RunnerOptions::default()
        },
    )
    .await
    .expect("preloaded cap_std DescriptorPool must bypass std::fs proto_files");

    let summary_cap = runner_cap.run(false).await.unwrap();
    assert!(summary_cap.http_reqs_total > 0);
    assert_eq!(summary_cap.http_req_failed, 0);
    let _ = BTreeMap::<String, String>::new();

    server.abort();
}

#[tokio::test]
async fn grpc_secret_extract_redacted_in_error_ring_on_same_step_check_failure_and_no_double_count()
{
    let temp = TempProtoDir::new("secret_redaction");
    let (addr, _stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;

    // 1. Same-step `secret: true` extract with a non-sensitive variable name (`opaque`)
    //    and a failing `grpc_status` check must still scrub the secret from `error_ring`.
    let yaml_check_fail = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s_secret_check_fail"
    steps:
      - name: "auth_fail_check"
        grpc:
          method: "orders.v1.OrderService/Authenticate"
          json:
            client_id: "c1"
        extract:
          opaque:
            path: "$.opaqueBlob"
            secret: true
        checks:
          - grpc_status: 5
"#,
        temp.descriptor_set_binpb.display()
    );

    let spec1 = validate_str_with_env(&yaml_check_fail, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner1 = ScenarioRunner::new(
        spec1,
        effective.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        Arc::clone(&dns),
        16,
    )
    .await
    .unwrap();
    let summary1 = runner1.run(false).await.unwrap();
    assert!(summary1.http_reqs_total > 0);
    assert_eq!(summary1.http_req_failed, summary1.http_reqs_total);
    assert_eq!(summary1.check_failures_total, summary1.http_reqs_total);
    assert_eq!(summary1.extract_failures_total, 0);
    assert!(!summary1.errors.is_empty());
    let first_snippet = summary1.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !first_snippet.contains("opaque_secret_value_445566"),
        "raw secret leaked in response_body_snippet: {first_snippet}"
    );
    assert!(
        first_snippet.contains(REDACTED),
        "expected {REDACTED} in response_body_snippet: {first_snippet}"
    );

    // 2. When BOTH check and extract fail on the same step:
    //    - `check_failures_total` and `extract_failures_total` each increment once per step
    //    - `http_req_failed` is NOT double-counted
    //    - partial `secret: true` extract is still tainted before recording errors
    let yaml_both_fail = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s_both_fail"
    steps:
      - name: "auth_fail_both"
        grpc:
          method: "orders.v1.OrderService/Authenticate"
          json:
            client_id: "c1"
        extract:
          opaque:
            path: "$.opaqueBlob"
            secret: true
          missing_field: "$.doesNotExist"
        checks:
          - grpc_status: 5
"#,
        temp.descriptor_set_binpb.display()
    );

    let spec2 = validate_str_with_env(&yaml_both_fail, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let runner2 = ScenarioRunner::new(
        spec2,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        dns,
        16,
    )
    .await
    .unwrap();
    let summary2 = runner2.run(false).await.unwrap();
    assert!(summary2.http_reqs_total > 0);
    assert_eq!(summary2.check_failures_total, summary2.http_reqs_total);
    assert_eq!(summary2.extract_failures_total, summary2.http_reqs_total);
    assert_eq!(
        summary2.http_req_failed, summary2.http_reqs_total,
        "http_req_failed must not double-count when both check and extract fail"
    );
    assert_eq!(
        runner2
            .histogram_aggregator()
            .lock()
            .unwrap()
            .recorded_counters()
            .http_req_failed,
        summary2.http_reqs_total
    );
    assert!(!summary2.errors.is_empty());
    for err in &summary2.errors {
        let snip = err.response_body_snippet.as_deref().unwrap_or("");
        assert!(
            !snip.contains("opaque_secret_value_445566"),
            "raw secret leaked on dual failure: {snip}"
        );
        assert!(snip.contains(REDACTED));
    }

    server.abort();
}

#[tokio::test]
async fn grpc_tls_custom_ca_grpcs_loopback_works() {
    let temp = TempProtoDir::new("tls_grpcs");
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures_util::stream::unfold(listener, |listener| async move {
        match listener.accept().await {
            Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), listener)),
            Err(_) => None,
        }
    });

    let stats = Arc::new(ServerStats::default());
    let order_svc = DynamicOrderService {
        pool: temp.pool.clone(),
        stats: Arc::clone(&stats),
    };
    let tls_cfg = ServerTlsConfig::new().identity(Identity::from_pem(&cert_pem, &key_pem));
    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(tls_cfg)
            .expect("tls_config")
            .add_service(order_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    // The constant-vus executor hard-cuts in-flight iterations at phase end without counting
    // them, and the first iteration here pays TCP + TLS + HTTP/2 setup on a debug build. A
    // 100ms phase let that first iteration be cut off under host CPU contention, leaving
    // `http_reqs_total == 0`; 1s keeps the assertions unchanged while removing the race.
    let yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "grpcs://127.0.0.1:{}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "tls"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s_tls"
    steps:
      - name: "ping"
        grpc:
          method: "orders.v1.OrderService/Ping"
        checks:
          - grpc_status: 0
"#,
        addr.port(),
        temp.descriptor_set_binpb.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let mut transport = default_transport(Duration::from_secs(1));
    transport.tls = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };

    let runner = ScenarioRunner::new(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        transport,
        dns,
        8,
    )
    .await
    .unwrap();
    let summary = runner.run(false).await.unwrap();
    assert!(summary.http_reqs_total > 0);
    assert_eq!(
        summary.http_req_failed, 0,
        "TLS gRPC errors: {:?}",
        summary.errors
    );
    assert!(stats.hits.load(Ordering::SeqCst) > 0);

    server.abort();
}

/// Run `steps` against the in-process streaming server, returning the runner and its summary.
async fn run_streaming(
    tag: &str,
    steps: &str,
) -> (
    ScenarioRunner,
    loadbench_core::engine::RunSummary,
    support::StreamServer,
) {
    let proto = support::StreamProto::new(tag);
    let server = support::spawn_stream_server(proto.pool.clone()).await;
    let yaml = format!(
        "version: \"1\"\nkind: grpc\ntarget: \"http://{}\"\ngrpc: {{ proto_files: [\"{}\"] }}\nphases:\n  - {{ name: p, executor: constant-vus, vus: 2, duration: 250ms }}\nscenarios:\n  - name: streams\n    steps:\n{steps}",
        server.addr,
        proto.file.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid streaming spec")
        .spec
        .expect("materialized");
    let (effective, ssrf) = build_policy(true, None);
    let runner = ScenarioRunner::new(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
    )
    .await
    .expect("build streaming runner");
    let summary = runner.run(false).await.expect("run");
    (runner, summary, server)
}

#[tokio::test]
async fn grpc_streaming_modes_record_ttfm_and_inter_msg_and_pass_checks() {
    let (runner, summary, server) = run_streaming(
        "e2e_ok",
        r#"      - name: server
        grpc: { method: "stream.v1.StreamService/Server", mode: server_streaming, json: { text: s, count: 4, delay_ms: 5 } }
        checks: [{ grpc_status: 0, min_messages: 4, max_messages: 4 }, { jsonpath: "$[3].index" }]
      - name: client
        grpc: { method: "stream.v1.StreamService/Client", mode: client_streaming, messages: [{ text: a }, { text: b }], send_interval: 5ms }
        extract: { joined: "$.text" }
        checks: [{ grpc_status: 0, min_messages: 1, max_messages: 1 }]
      - name: bidi
        grpc: { method: "stream.v1.StreamService/Bidi", mode: bidi_streaming, messages: [{ text: "{{joined}}" }, { text: y }], send_interval: 5ms }
        checks: [{ grpc_status: 0, min_messages: 2, max_messages: 2 }]
"#,
    )
    .await;
    assert!(summary.completed_iterations >= 2);
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    let received = server.stats.received.lock().unwrap();
    assert!(
        received.iter().any(|t| t == "a,b"),
        "extract chains into a stream"
    );

    let agg = runner.histogram_aggregator().lock().unwrap();
    let samples = |step: &str| {
        agg.by_key(&MetricKey {
            scenario: "streams".to_string(),
            step: step.to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        })
        .map_or(0, |h| h.len())
    };
    for mode in ["server", "client", "bidi"] {
        let calls = samples(mode);
        assert!(calls >= 2, "{mode}");
        assert_eq!(samples(&format!("{mode}:ttfm")), calls, "{mode}");
        let gaps = match mode {
            "server" => 3 * calls,
            "bidi" => calls,
            _ => 0,
        };
        assert_eq!(samples(&format!("{mode}:inter_msg")), gaps, "{mode}");
    }
}

#[tokio::test]
async fn grpc_streaming_message_bounds_and_status_fail_deterministically() {
    for (check, expected) in [
        ("{ min_messages: 4 }", "less than min_messages 4"),
        ("{ max_messages: 2 }", "exceeds max_messages 2"),
    ] {
        let step = format!(
            "      - name: s\n        grpc: {{ method: \"stream.v1.StreamService/Server\", mode: server_streaming, json: {{ count: 3 }} }}\n        checks: [{check}]\n"
        );
        let (_, summary, _server) = run_streaming("e2e_bounds", &step).await;
        assert!(summary.completed_iterations >= 1);
        assert_eq!(summary.check_failures_total, summary.http_reqs_total);
        assert!(summary.errors.iter().all(|e| e.error.contains(expected)));
    }

    // A trailing non-OK status fails by default and satisfies an explicit grpc_status check.
    for (checks, fails) in [
        ("[]", true),
        ("[{ grpc_status: 9, min_messages: 2 }]", false),
    ] {
        let step = format!(
            "      - name: s\n        grpc: {{ method: \"stream.v1.StreamService/Server\", mode: server_streaming, json: {{ count: 2, fail_code: 9 }} }}\n        checks: {checks}\n"
        );
        let (_, summary, _server) = run_streaming("e2e_status", &step).await;
        assert!(summary.http_reqs_total >= 1);
        assert_eq!(summary.http_req_failed > 0, fails, "{:?}", summary.errors);
    }
}

#[tokio::test]
async fn grpc_streaming_authorization_metadata_is_redacted() {
    for (mode, method, payload) in [
        (
            "server_streaming",
            "Server",
            "json: { count: 1, fail_code: 16, text: stream-secret-4411 }",
        ),
        (
            "client_streaming",
            "Client",
            "messages: [{ fail_code: 16, text: stream-secret-4411 }]",
        ),
        (
            "bidi_streaming",
            "Bidi",
            "messages: [{ fail_code: 16, text: stream-secret-4411 }]",
        ),
    ] {
        let step = format!(
            "      - name: s\n        grpc:\n          method: \"stream.v1.StreamService/{method}\"\n          mode: {mode}\n          metadata: {{ authorization: \"Bearer stream-secret-4411\" }}\n          {payload}\n"
        );
        let (_, summary, server) = run_streaming("e2e_redact", &step).await;
        let seen = server.stats.auth.lock().unwrap();
        assert!(!seen.is_empty() && seen.iter().all(|a| a == "Bearer stream-secret-4411"));
        assert!(!summary.errors.is_empty(), "{mode}");
        let errors = serde_json::to_string(&summary.errors).unwrap();
        assert!(!errors.contains("stream-secret-4411"), "{mode}: {errors}");
        assert!(errors.contains(REDACTED));
    }
}

#[tokio::test]
async fn grpc_runner_rejects_oversized_descriptor_set_with_semantic_validation() {
    use loadbench_core::config::ConfigError;
    use loadbench_core::engine::RunnerError;
    use loadbench_core::protocols::MAX_DESCRIPTOR_BYTES;

    struct GuardDir(std::path::PathBuf);
    impl Drop for GuardDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = GuardDir(std::env::temp_dir().join(format!(
        "loadbench_grpc_oversize_{}_{nanos}",
        std::process::id()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let huge_path = dir.0.join("huge.binpb");
    let huge_file = std::fs::File::create(&huge_path).unwrap();
    huge_file
        .set_len((MAX_DESCRIPTOR_BYTES as u64) + 1)
        .unwrap();

    let yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{}}
"#,
        huge_path.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let err = match ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_millis(50)),
        dns,
        8,
    )
    .await
    {
        Ok(_) => panic!("oversized descriptor_set must fail ScenarioRunner::new"),
        Err(e) => e,
    };

    match err {
        RunnerError::Config(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => {
            assert_eq!(instance_path, "/grpc/descriptor_set");
            assert!(
                message.contains("16777216") && message.contains("exceeds maximum allowed size"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected SemanticValidation error, got {other:?}"),
    }
}

#[tokio::test]
async fn grpc_smoke_snippet_scrubs_secret_straddling_1024_cap() {
    let temp = TempProtoDir::new("smoke_boundary");
    let (addr, _stats, server) = spawn_order_server(temp.pool.clone(), ReflectionMode::V1).await;
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // 1. JSON response body: secret straddling the 1024-byte snippet cap.
    // Serialized JSON begins with `{"orderId":"` (12 bytes), so 1002 padding bytes puts
    // the secret at byte 1014, straddling byte 1024.
    let json_secret = "grpc_json_1024_val_000000_tail";
    let sku_payload = format!("echo_boundary:{}{json_secret}_after", "g".repeat(1002));
    let yaml_ok = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "grpc_json_1024"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            sku: "{sku_payload}"
            qty: 1
        checks:
          - grpc_status: 0
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec_ok = validate_str_with_env(&yaml_ok, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let redactor_ok = Redactor::new();
    assert!(redactor_ok.add_global_secret(json_secret));
    let runner_ok = ScenarioRunner::new(
        spec_ok,
        effective.clone(),
        Some(ssrf.clone()),
        redactor_ok,
        default_transport(Duration::from_secs(1)),
        Arc::clone(&dns),
        16,
    )
    .await
    .unwrap();
    let smoke_ok = runner_ok.run_smoke().await.unwrap();
    assert!(smoke_ok.passed, "grpc json smoke failed: {smoke_ok:?}");
    let snip_ok = smoke_ok.steps[0]
        .response_body_snippet
        .as_deref()
        .expect("grpc json smoke snippet");
    assert!(
        !snip_ok.contains(&json_secret[..8]),
        "grpc json secret prefix leaked across 1024-byte cap: {snip_ok}"
    );
    assert!(
        snip_ok.contains(REDACTED),
        "expected [REDACTED] in grpc json smoke snippet: {snip_ok}"
    );

    // 2. Non-OK status_message (`response_json == None`): secret straddling byte 1024.
    let err_secret = "grpc_err_1024_val_000000_tail";
    let mode_payload = format!("echo_boundary:{}{err_secret}_after", "h".repeat(1014));
    let yaml_err = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "grpc_err_1024"
    steps:
      - name: "trigger"
        grpc:
          method: "orders.v1.OrderService/TriggerError"
          json:
            mode: "{mode_payload}"
"#,
        temp.descriptor_set_binpb.display()
    );
    let spec_err = validate_str_with_env(&yaml_err, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let redactor_err = Redactor::new();
    assert!(redactor_err.add_global_secret(err_secret));
    let runner_err = ScenarioRunner::new(
        spec_err,
        effective,
        Some(ssrf),
        redactor_err,
        default_transport(Duration::from_secs(1)),
        dns,
        16,
    )
    .await
    .unwrap();
    let smoke_err = runner_err.run_smoke().await.unwrap();
    assert!(!smoke_err.passed);
    let snip_err = smoke_err.steps[0]
        .response_body_snippet
        .as_deref()
        .expect("grpc error status_message smoke snippet");
    assert!(
        !snip_err.contains(&err_secret[..8]),
        "grpc status_message secret prefix leaked across 1024-byte cap: {snip_err}"
    );
    assert!(
        snip_err.contains(REDACTED),
        "expected [REDACTED] in grpc status_message smoke snippet: {snip_err}"
    );

    server.abort();
}
