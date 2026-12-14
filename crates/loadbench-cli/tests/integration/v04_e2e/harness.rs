#![allow(dead_code)]

use std::collections::BTreeMap;
#[cfg(feature = "mcp")]
use std::io::Write as _;
#[cfg(any(feature = "mcp", feature = "cluster"))]
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(feature = "mcp")]
use std::process::ChildStdin;
#[cfg(any(feature = "mcp", feature = "cluster"))]
use std::process::{Child, Stdio};
use std::process::{Command, Output};
use std::sync::Arc;
#[cfg(any(feature = "protocols", feature = "http3"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
#[cfg(feature = "telemetry")]
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(feature = "protocols")]
use std::pin::Pin;
#[cfg(feature = "protocols")]
use std::task::{Context, Poll};

#[cfg(feature = "protocols")]
use futures_util::{SinkExt, StreamExt};
#[cfg(feature = "protocols")]
use loadbench_core::protocols::{
    DynamicCodec, dynamic_message_to_json, load_descriptor_pool_from_proto_files,
};
#[cfg(feature = "protocols")]
use prost_reflect::{DescriptorPool, DynamicMessage};
#[cfg(feature = "protocols")]
use tokio_stream::wrappers::TcpListenerStream;
#[cfg(feature = "protocols")]
use tokio_tungstenite::tungstenite::Message as WsMessage;
#[cfg(feature = "protocols")]
use tonic::codegen::http::Request as TonicHttpRequest;
#[cfg(feature = "protocols")]
use tonic::server::{Grpc as ServerGrpc, NamedService};
#[cfg(feature = "protocols")]
use tonic::transport::Server as TonicServer;
#[cfg(feature = "protocols")]
use tonic::{Request as TonicRequest, Response as TonicResponse, Status as TonicStatus};
#[cfg(feature = "protocols")]
use tower_service::Service;

#[cfg(any(feature = "protocols", feature = "http3", feature = "mcp"))]
use rustls::pki_types::pem::PemObject;
#[cfg(any(feature = "protocols", feature = "http3", feature = "mcp"))]
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

#[cfg(feature = "http3")]
use bytes::Bytes;
#[cfg(feature = "http3")]
use http::Response as HttpResponse;
#[cfg(feature = "http3")]
pub use http::StatusCode;
#[cfg(feature = "http3")]
use quinn::crypto::rustls::QuicServerConfig;

#[cfg(feature = "telemetry")]
use http_body_util::{BodyExt, Full};
#[cfg(feature = "telemetry")]
use hyper::body::Incoming;
#[cfg(feature = "telemetry")]
use hyper::server::conn::http1 as hyper_http1;
#[cfg(feature = "telemetry")]
use hyper::service::service_fn;

// ============================================================================
// RAII TempDir & Binary Execution Harness
// ============================================================================

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_v04_e2e_{label}_{}_{}_{id}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create E2E TempDir");
        Self { path: dir }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_file(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs in TempDir");
        }
        std::fs::write(&p, contents).expect("write file in TempDir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

pub fn loadbench_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loadbench")
}

/// Variables an isolated `loadbench` subprocess keeps from the test's environment. Everything
/// else (cloud / LLM provider / `LOADBENCH_*` credentials, proxies, ...) is stripped so the host
/// shell's secrets and config never leak into the run.
pub const ISOLATED_ENV_KEEP: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "SYSTEMROOT",
    "RUST_BACKTRACE",
    "LLVM_PROFILE_FILE",
];

/// A `loadbench` [`Command`] with a cleared environment plus [`ISOLATED_ENV_KEEP`].
pub fn isolated_loadbench_command() -> Command {
    let mut cmd = Command::new(loadbench_bin());
    cmd.env_clear();
    for key in ISOLATED_ENV_KEEP {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

pub fn run_cli(args: &[&str], envs: &[(&str, &str)], cwd: Option<&Path>) -> CliOutput {
    let mut cmd = Command::new(loadbench_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out: Output = cmd.output().expect("spawn loadbench binary");
    CliOutput {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

pub async fn run_cli_async(
    args: Vec<String>,
    envs: Vec<(String, String)>,
    cwd: Option<PathBuf>,
) -> CliOutput {
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(loadbench_bin());
        cmd.args(&args);
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let out = cmd.output().expect("spawn loadbench binary");
        CliOutput {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    })
    .await
    .expect("CLI blocking task panicked")
}

pub fn example_http_basic_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/http-basic.yaml")
        .canonicalize()
        .expect("locate examples/http-basic.yaml")
}

pub fn reserve_ephemeral_port() -> u16 {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    std_listener.local_addr().expect("local_addr").port()
}

// ============================================================================
// Lightweight HTTP/1.1 Mock Server & Raw Client (Unconditional — zero extra deps)
// ============================================================================

#[derive(Debug, Clone)]
pub struct CapturedHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MockHttpReply {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay: Duration,
}

impl MockHttpReply {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            reason: status_reason(status).to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.to_string().into_bytes(),
            delay: Duration::ZERO,
        }
    }

    pub fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            reason: status_reason(status).to_string(),
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: body.as_bytes().to_vec(),
            delay: Duration::ZERO,
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub async fn read_http1_request(stream: &mut TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 256 * 1024 {
            return None;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(CapturedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub async fn spawn_mock_http_router<F>(
    handler: F,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    JoinHandle<()>,
)
where
    F: Fn(&CapturedHttpRequest) -> MockHttpReply + Send + Sync + 'static,
{
    spawn_mock_http_router_on("127.0.0.1:0", handler).await
}

pub async fn spawn_mock_http_router_ipv6<F>(
    handler: F,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    JoinHandle<()>,
)
where
    F: Fn(&CapturedHttpRequest) -> MockHttpReply + Send + Sync + 'static,
{
    spawn_mock_http_router_on("[::1]:0", handler).await
}

async fn spawn_mock_http_router_on<F>(
    bind_addr: &str,
    handler: F,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    JoinHandle<()>,
)
where
    F: Fn(&CapturedHttpRequest) -> MockHttpReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("bind mock http listener");
    let addr = listener.local_addr().expect("mock http local_addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured_ref);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                loop {
                    let Some(req) = read_http1_request(&mut stream).await else {
                        break;
                    };
                    let reply = handler(&req);
                    captured.lock().await.push(req);
                    if !reply.delay.is_zero() {
                        tokio::time::sleep(reply.delay).await;
                    }
                    let mut raw = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
                        reply.status,
                        reply.reason,
                        reply.body.len()
                    );
                    for (k, v) in &reply.headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    if stream.write_all(raw.as_bytes()).await.is_err() {
                        break;
                    }
                    if !reply.body.is_empty() && stream.write_all(&reply.body).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, captured, handle)
}

pub async fn try_send_raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<(u16, BTreeMap<String, String>, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let has_custom_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = if has_custom_host {
        format!(
            "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await?;
    let header_end = find_subslice(&resp_bytes, b"\r\n\r\n").unwrap_or(resp_bytes.len());
    let head = String::from_utf8_lossy(&resp_bytes[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_start = (header_end + 4).min(resp_bytes.len());
    let resp_body = String::from_utf8_lossy(&resp_bytes[body_start..]).into_owned();
    Ok((status, resp_headers, resp_body))
}

pub async fn send_raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    try_send_raw_http_request(addr, method, path, headers, body)
        .await
        .expect("connect raw http")
}

// ============================================================================
// TLS / PKI Test Helpers (rcgen + rustls)
// ============================================================================

#[cfg(any(feature = "protocols", feature = "http3", feature = "mcp"))]
pub struct TestPki {
    pub ca_pem: String,
    pub leaf_cert_pem: String,
    pub leaf_key_pem: String,
}

#[cfg(any(feature = "protocols", feature = "http3", feature = "mcp"))]
pub fn generate_loopback_pki() -> TestPki {
    loadbench_core::transport::install_rustls_ring_provider();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("generate CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let srv_params = rcgen::CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ])
    .expect("leaf cert params");
    let srv_key = rcgen::KeyPair::generate().expect("generate leaf key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("sign leaf cert");

    TestPki {
        ca_pem: ca_cert.pem(),
        leaf_cert_pem: srv_cert.pem(),
        leaf_key_pem: srv_key.serialize_pem(),
    }
}

#[cfg(any(feature = "protocols", feature = "http3", feature = "mcp"))]
pub fn parse_rustls_cert_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert PEM");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key PEM");
    (certs, key)
}

// ============================================================================
// gRPC Mock Server & Proto Fixtures (`protocols` feature)
// ============================================================================

#[cfg(feature = "protocols")]
pub const COMMON_PROTO: &str = r#"
syntax = "proto3";
package orders.common.v1;

message Money {
  string currency = 1;
  int64 units = 2;
}
"#;

#[cfg(feature = "protocols")]
pub const ORDERS_PROTO: &str = r#"
syntax = "proto3";
package orders.v1;

import "common.proto";

message CreateOrderRequest {
  string account_id = 1;
  orders.common.v1.Money amount = 2;
  string note = 3;
}

message CreateOrderReply {
  string order_id = 1;
  string status = 2;
  string token = 3;
}

message GetOrderRequest {
  string order_id = 1;
}

message GetOrderReply {
  string order_id = 1;
  string status = 2;
  string echoed_note = 3;
}

service OrderService {
  rpc CreateOrder (CreateOrderRequest) returns (CreateOrderReply);
  rpc GetOrder (GetOrderRequest) returns (GetOrderReply);
  rpc FailAuth (CreateOrderRequest) returns (CreateOrderReply);
}
"#;

#[cfg(feature = "protocols")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflectionMode {
    None,
    V1,
    V1Alpha,
}

#[cfg(feature = "protocols")]
#[derive(Debug, Clone)]
pub struct CapturedGrpcCall {
    pub method: String,
    pub metadata: BTreeMap<String, String>,
    pub payload: serde_json::Value,
}

#[cfg(feature = "protocols")]
pub fn write_orders_proto_tree(dir: &Path) -> (PathBuf, PathBuf, DescriptorPool) {
    let inc_dir = dir.join("protos/inc");
    let svc_dir = dir.join("protos");
    std::fs::create_dir_all(&inc_dir).unwrap();
    let common_path = inc_dir.join("common.proto");
    let orders_path = svc_dir.join("orders.proto");
    std::fs::write(&common_path, COMMON_PROTO).unwrap();
    std::fs::write(&orders_path, ORDERS_PROTO).unwrap();
    let pool = load_descriptor_pool_from_proto_files(&[&orders_path], &[&inc_dir, &svc_dir])
        .expect("compile orders.proto");
    (orders_path, inc_dir, pool)
}

#[cfg(feature = "protocols")]
#[derive(Clone)]
struct DynamicOrderSvc {
    pool: DescriptorPool,
    captured: Arc<Mutex<Vec<CapturedGrpcCall>>>,
    error_secret_echo: Option<String>,
}

#[cfg(feature = "protocols")]
#[derive(Clone)]
struct OrderMethodHandler {
    method_name: String,
    pool: DescriptorPool,
    metadata: BTreeMap<String, String>,
    captured: Arc<Mutex<Vec<CapturedGrpcCall>>>,
    error_secret_echo: Option<String>,
}

#[cfg(feature = "protocols")]
impl tonic::server::UnaryService<DynamicMessage> for OrderMethodHandler {
    type Response = DynamicMessage;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = Result<TonicResponse<Self::Response>, TonicStatus>>
                + Send,
        >,
    >;

    #[allow(clippy::result_large_err)]
    fn call(&mut self, request: TonicRequest<DynamicMessage>) -> Self::Future {
        let req = request.into_inner();
        let method_name = self.method_name.clone();
        let pool = self.pool.clone();
        let metadata = self.metadata.clone();
        let captured = Arc::clone(&self.captured);
        let error_secret_echo = self.error_secret_echo.clone();

        Box::pin(async move {
            let payload_json = dynamic_message_to_json(&req).unwrap_or(serde_json::Value::Null);
            captured.lock().await.push(CapturedGrpcCall {
                method: method_name.clone(),
                metadata,
                payload: payload_json.clone(),
            });

            if method_name == "FailAuth" {
                let msg = match error_secret_echo {
                    Some(secret) => format!("permission denied with {secret}"),
                    None => "permission denied".to_string(),
                };
                return Err(TonicStatus::permission_denied(msg));
            }

            if method_name == "CreateOrder" {
                let account_id = req
                    .get_field_by_name("account_id")
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default();
                if account_id.starts_with("deny-") {
                    return Err(TonicStatus::permission_denied("permission denied"));
                }
                let desc = pool
                    .get_message_by_name("orders.v1.CreateOrderReply")
                    .expect("CreateOrderReply");
                let mut reply = DynamicMessage::new(desc);
                reply
                    .set_field_by_name("order_id", prost_reflect::Value::String("ord-4242".into()));
                reply.set_field_by_name("status", prost_reflect::Value::String("CREATED".into()));
                reply.set_field_by_name(
                    "token",
                    prost_reflect::Value::String("tok_secret_998877".into()),
                );
                return Ok(TonicResponse::new(reply));
            }

            if method_name == "GetOrder" {
                let order_id = req
                    .get_field_by_name("order_id")
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default();
                let desc = pool
                    .get_message_by_name("orders.v1.GetOrderReply")
                    .expect("GetOrderReply");
                let mut reply = DynamicMessage::new(desc);
                reply.set_field_by_name("order_id", prost_reflect::Value::String(order_id));
                reply.set_field_by_name("status", prost_reflect::Value::String("CONFIRMED".into()));
                reply.set_field_by_name("echoed_note", prost_reflect::Value::String("ok".into()));
                return Ok(TonicResponse::new(reply));
            }

            Err(TonicStatus::unimplemented(format!(
                "unknown method {method_name}"
            )))
        })
    }
}

#[cfg(feature = "protocols")]
impl NamedService for DynamicOrderSvc {
    const NAME: &'static str = "orders.v1.OrderService";
}

#[cfg(feature = "protocols")]
impl Service<TonicHttpRequest<tonic::body::Body>> for DynamicOrderSvc {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: TonicHttpRequest<tonic::body::Body>) -> Self::Future {
        let pool = self.pool.clone();
        let captured = Arc::clone(&self.captured);
        let error_secret_echo = self.error_secret_echo.clone();
        let svc = self
            .pool
            .get_service_by_name(Self::NAME)
            .expect("OrderService");
        let path = req.uri().path().to_owned();

        let mut metadata = BTreeMap::new();
        for (k, v) in req.headers() {
            if let Ok(s) = v.to_str() {
                metadata.insert(k.as_str().to_ascii_lowercase(), s.to_string());
            }
        }

        Box::pin(async move {
            let method_name = path.rsplit('/').next().unwrap_or("").to_string();
            let Some(method_desc) = svc.methods().find(|m| m.name() == method_name) else {
                return Ok(TonicStatus::unimplemented(format!("unknown method {path}")).into_http());
            };
            let codec = DynamicCodec::new(method_desc.output(), method_desc.input());
            let mut grpc = ServerGrpc::new(codec);
            let handler = OrderMethodHandler {
                method_name,
                pool,
                metadata,
                captured,
                error_secret_echo,
            };
            let resp = grpc.unary(handler, req).await;
            Ok(resp)
        })
    }
}

#[cfg(feature = "protocols")]
pub async fn spawn_mock_orders_grpc_server(
    reflection: ReflectionMode,
    error_secret_echo: Option<String>,
) -> (
    SocketAddr,
    DescriptorPool,
    Arc<Mutex<Vec<CapturedGrpcCall>>>,
    JoinHandle<()>,
) {
    let tmp = TempDir::new("grpc_mock_proto");
    let (_, _, pool) = write_orders_proto_tree(tmp.path());
    let fds_bytes = pool.encode_to_vec();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let svc = DynamicOrderSvc {
        pool: pool.clone(),
        captured: Arc::clone(&captured),
        error_secret_echo,
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc mock");
    let addr = listener.local_addr().expect("grpc local_addr");
    let incoming = TcpListenerStream::new(listener);

    let handle = match reflection {
        ReflectionMode::None => tokio::spawn(async move {
            let _ = TonicServer::builder()
                .add_service(svc)
                .serve_with_incoming(incoming)
                .await;
        }),
        ReflectionMode::V1 => {
            let refl = tonic_reflection::server::Builder::configure()
                .register_encoded_file_descriptor_set(&fds_bytes)
                .build_v1()
                .expect("reflection v1");
            tokio::spawn(async move {
                let _ = TonicServer::builder()
                    .add_service(refl)
                    .add_service(svc)
                    .serve_with_incoming(incoming)
                    .await;
            })
        }
        ReflectionMode::V1Alpha => {
            let refl = tonic_reflection::server::Builder::configure()
                .register_encoded_file_descriptor_set(&fds_bytes)
                .build_v1alpha()
                .expect("reflection v1alpha");
            tokio::spawn(async move {
                let _ = TonicServer::builder()
                    .add_service(refl)
                    .add_service(svc)
                    .serve_with_incoming(incoming)
                    .await;
            })
        }
    };

    (addr, pool, captured, handle)
}

// ============================================================================
// WebSocket Mock Servers (`protocols` feature)
// ============================================================================

#[cfg(feature = "protocols")]
#[derive(Debug, Clone)]
pub struct CapturedWsConn {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub text_frames: Vec<String>,
    pub binary_frames: Vec<Vec<u8>>,
    pub pings_received: usize,
}

#[cfg(feature = "protocols")]
pub async fn spawn_ws_echo_server(
    close_after_frames: Option<usize>,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<CapturedWsConn>>>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws mock");
    let addr = listener.local_addr().expect("ws local_addr");
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_ref = Arc::clone(&conn_count);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let count = Arc::clone(&conn_count_ref);
            let cap = Arc::clone(&captured_ref);
            tokio::spawn(async move {
                let path_cell = Arc::new(std::sync::Mutex::new(String::new()));
                let hdr_cell = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
                let p_c = Arc::clone(&path_cell);
                let h_c = Arc::clone(&hdr_cell);
                #[allow(clippy::result_large_err)]
                let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    *p_c.lock().unwrap() = req.uri().path().to_string();
                    let mut map = BTreeMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    *h_c.lock().unwrap() = map;
                    Ok(resp)
                };

                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tcp, cb).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);

                let mut info = CapturedWsConn {
                    path: path_cell.lock().unwrap().clone(),
                    headers: hdr_cell.lock().unwrap().clone(),
                    text_frames: Vec::new(),
                    binary_frames: Vec::new(),
                    pings_received: 0,
                };
                let mut seen_data_frames = 0usize;

                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        WsMessage::Text(t) => {
                            info.text_frames.push(t.to_string());
                            seen_data_frames += 1;
                            if let Some(limit) = close_after_frames
                                && seen_data_frames >= limit
                            {
                                break;
                            }
                            if ws.send(WsMessage::Text(t)).await.is_err() {
                                break;
                            }
                        }
                        WsMessage::Binary(b) => {
                            info.binary_frames.push(b.to_vec());
                            seen_data_frames += 1;
                            if let Some(limit) = close_after_frames
                                && seen_data_frames >= limit
                            {
                                break;
                            }
                            if ws.send(WsMessage::Binary(b)).await.is_err() {
                                break;
                            }
                        }
                        WsMessage::Ping(p) => {
                            info.pings_received += 1;
                            if ws.send(WsMessage::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        WsMessage::Close(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                        _ => {}
                    }
                }
                cap.lock().await.push(info);
            });
        }
    });

    (addr, conn_count, captured, handle)
}

#[cfg(feature = "protocols")]
pub async fn spawn_ws_reject_server(status_line: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws reject");
    let addr = listener.local_addr().expect("ws reject local_addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = read_http1_request(&mut tcp).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrejected"
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });
    (addr, handle)
}

// ============================================================================
// SSE Mock Server (`protocols` feature)
// ============================================================================

#[cfg(feature = "protocols")]
#[derive(Debug, Clone)]
pub enum SseMockBehavior {
    Events {
        count: usize,
        ttfe_delay: Duration,
        inter_delay: Duration,
        payload_prefix: String,
    },
    StatusError {
        status: u16,
        body: String,
    },
    TruncatedHang {
        partial_chunk: String,
    },
}

#[cfg(feature = "protocols")]
pub async fn spawn_sse_mock_server(
    behavior: SseMockBehavior,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sse mock");
    let addr = listener.local_addr().expect("sse local_addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&captured_ref);
            let beh = behavior.clone();
            tokio::spawn(async move {
                let Some(req) = read_http1_request(&mut stream).await else {
                    return;
                };
                cap.lock().await.push(req);

                match beh {
                    SseMockBehavior::StatusError { status, body } => {
                        let resp = format!(
                            "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            status_reason(status),
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                    SseMockBehavior::TruncatedHang { partial_chunk } => {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(partial_chunk.as_bytes()).await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    SseMockBehavior::Events {
                        count,
                        ttfe_delay,
                        inter_delay,
                        payload_prefix,
                    } => {
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        for idx in 1..=count {
                            let delay = if idx == 1 { ttfe_delay } else { inter_delay };
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let event = format!(
                                "id: {idx}\nevent: token\ndata: {{\"seq\":{idx},\"text\":\"{payload_prefix}-{idx}\"}}\n\n"
                            );
                            if stream.write_all(event.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = stream.flush().await;
                        }
                        let _ = stream.shutdown().await;
                    }
                }
            });
        }
    });

    (addr, captured, handle)
}

// ============================================================================
// HTTP/3 (QUIC) Mock Server (`http3` feature)
// ============================================================================

#[cfg(feature = "http3")]
#[derive(Debug, Clone)]
pub struct CapturedH3Req {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
}

#[cfg(feature = "http3")]
pub type MockH3ServerHandle = (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<CapturedH3Req>>>,
    JoinHandle<()>,
);

#[cfg(feature = "http3")]
pub fn spawn_mock_h3_server(
    bind_ip: std::net::IpAddr,
    alpn_protocols: Vec<Vec<u8>>,
    status: StatusCode,
    pki: &TestPki,
) -> MockH3ServerHandle {
    loadbench_core::transport::install_rustls_ring_provider();
    let (certs, key) = parse_rustls_cert_and_key(&pki.leaf_cert_pem, &pki.leaf_key_pem);

    let mut server_tls = rustls::ServerConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("server tls config");
    server_tls.alpn_protocols = alpn_protocols;
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(bind_ip, 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("h3 local_addr");
    let connections_seen = Arc::new(AtomicUsize::new(0));
    let conns_ref = Arc::clone(&connections_seen);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
            conns_ref.fetch_add(1, Ordering::SeqCst);
            let cap = Arc::clone(&captured_ref);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    let method = req.method().to_string();
                    let path = req.uri().path().to_owned();
                    let mut hdrs = BTreeMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    cap.lock().await.push(CapturedH3Req {
                        method: method.clone(),
                        path: path.clone(),
                        headers: hdrs,
                    });

                    let alt_svc_val =
                        format!(r#"h3=":{port}"; ma=86400"#, port = server_addr.port());
                    let resp = HttpResponse::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .header("alt-svc", alt_svc_val)
                        .body(())
                        .expect("build h3 response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    let body = serde_json::json!({
                        "id": "h3-99",
                        "method": method,
                        "path": path,
                        "ok": status.is_success(),
                    })
                    .to_string();
                    let _ = stream.send_data(Bytes::from(body)).await;
                    let _ = stream.finish().await;
                }
            });
        }
    });

    (server_addr, connections_seen, captured, handle)
}

// ============================================================================
// Telemetry Mock Collector (`telemetry` feature)
// ============================================================================

#[cfg(feature = "telemetry")]
#[derive(Debug, Clone)]
pub struct TelemetryMockResponse {
    pub status: http::StatusCode,
    pub body: bytes::Bytes,
    pub delay: Duration,
}

#[cfg(feature = "telemetry")]
impl Default for TelemetryMockResponse {
    fn default() -> Self {
        Self {
            status: http::StatusCode::NO_CONTENT,
            body: bytes::Bytes::new(),
            delay: Duration::ZERO,
        }
    }
}

#[cfg(feature = "telemetry")]
pub async fn spawn_mock_telemetry_collector(
    reply: TelemetryMockResponse,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<(http::HeaderMap, bytes::Bytes)>>>,
    watch::Sender<bool>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind telemetry mock");
    let addr = listener.local_addr().expect("telemetry local_addr");
    let received = Arc::new(Mutex::new(Vec::new()));
    let received_ref = Arc::clone(&received);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let rec = Arc::clone(&received_ref);
                    let rep = reply.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: http::Request<Incoming>| {
                            let rec = Arc::clone(&rec);
                            let rep = rep.clone();
                            async move {
                                let headers = req.headers().clone();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                rec.lock().await.push((headers, body));
                                if !rep.delay.is_zero() {
                                    tokio::time::sleep(rep.delay).await;
                                }
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(rep.status)
                                        .body(Full::new(rep.body))
                                        .unwrap(),
                                )
                            }
                        });
                        let io = TokioHyperIo(stream);
                        let _ = hyper_http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, received, stop_tx, handle)
}

#[cfg(any(feature = "telemetry", feature = "mcp"))]
pub struct TokioHyperIo<T>(pub T);

#[cfg(any(feature = "telemetry", feature = "mcp"))]
impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioHyperIo<T> {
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

#[cfg(any(feature = "telemetry", feature = "mcp"))]
impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioHyperIo<T> {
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

// ============================================================================
// Subprocess Pipe Drainer (`mcp` / `cluster` features)
// ============================================================================

#[cfg(any(feature = "mcp", feature = "cluster"))]
fn spawn_stderr_drainer<R: std::io::Read + Send + 'static>(
    reader: R,
) -> Arc<std::sync::Mutex<String>> {
    let buf = Arc::new(std::sync::Mutex::new(String::new()));
    let buf_ref = Arc::clone(&buf);
    std::thread::spawn(move || {
        let mut br = BufReader::new(reader);
        let mut line = String::new();
        while let Ok(n) = br.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if let Ok(mut guard) = buf_ref.lock()
                && guard.len() < 64 * 1024
            {
                guard.push_str(&line);
            }
            line.clear();
        }
    });
    buf
}

// ============================================================================
// MCP Subprocess Client (`mcp` feature — stdio JSON-RPC + Streamable HTTP)
// ============================================================================

#[cfg(feature = "mcp")]
pub struct McpStdioClient {
    child: Child,
    stdin: ChildStdin,
    lines_rx: std::sync::mpsc::Receiver<String>,
    stderr_buf: Arc<std::sync::Mutex<String>>,
    next_id: u64,
}

#[cfg(feature = "mcp")]
impl McpStdioClient {
    pub fn spawn(args: &[&str], envs: &[(&str, &str)], cwd: Option<&Path>) -> Self {
        let mut cmd = Command::new(loadbench_bin());
        cmd.arg("mcp")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd.spawn().expect("spawn loadbench mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = child.stdout.take().expect("mcp stdout");
        let stderr = child.stderr.take().expect("mcp stderr");
        let stderr_buf = spawn_stderr_drainer(stderr);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if !line.trim().is_empty() && tx.send(line).is_err() {
                    break;
                }
            }
        });

        let mut client = Self {
            child,
            stdin,
            lines_rx: rx,
            stderr_buf,
            next_id: 1,
        };
        client.initialize();
        client
    }

    pub fn captured_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn send_json(&mut self, msg: &serde_json::Value) {
        writeln!(self.stdin, "{msg}").expect("write mcp stdin");
        self.stdin.flush().expect("flush mcp stdin");
    }

    fn recv_json(&mut self) -> serde_json::Value {
        let line = self
            .lines_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|e| {
                panic!(
                    "mcp response timeout ({e}); stderr={}",
                    self.captured_stderr()
                )
            });
        serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!(
                "parse mcp json-rpc response ({e}): line={line}; stderr={}",
                self.captured_stderr()
            )
        })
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
                "clientInfo": { "name": "v04-e2e-suite", "version": "0.4.0" }
            }
        }));
        let resp = self.recv_json();
        assert_eq!(
            resp["id"],
            id,
            "unexpected init response: {resp}; stderr={}",
            self.captured_stderr()
        );
        self.send_json(&serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }));
        let resp = self.recv_json();
        if let Some(err) = resp.get("error") {
            return Err(err.clone());
        }
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "missing tool result text in {resp}; stderr={}",
                    self.captured_stderr()
                )
            });
        let parsed: serde_json::Value =
            serde_json::from_str(text).unwrap_or_else(|_| serde_json::Value::String(text.into()));
        Ok(parsed)
    }
}

#[cfg(feature = "mcp")]
impl Drop for McpStdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "mcp")]
pub struct McpHttpProcess {
    child: Child,
    pub addr: SocketAddr,
    pub bearer_token: String,
    stderr_buf: Arc<std::sync::Mutex<String>>,
    session_id: Option<String>,
    next_id: u64,
}

#[cfg(feature = "mcp")]
impl McpHttpProcess {
    pub async fn spawn(args: &[&str], envs: &[(&str, &str)], bearer_token: &str) -> Self {
        let port = reserve_ephemeral_port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut cmd = Command::new(loadbench_bin());
        cmd.arg("mcp")
            .arg("--http")
            .arg(addr.to_string())
            .arg("--bearer-token")
            .arg(bearer_token)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn loadbench mcp --http");
        let stderr = child.stderr.take().expect("mcp --http stderr");
        let stderr_buf = spawn_stderr_drainer(stderr);

        // Wait for TCP listen socket readiness.
        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(addr).await.is_ok() {
                ready = true;
                break;
            }
            if let Ok(Some(st)) = child.try_wait() {
                let err = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
                panic!("loadbench mcp --http exited early ({st}): stderr={err}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !ready {
            let err = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
            panic!("loadbench mcp --http failed to bind {addr}: stderr={err}");
        }

        let mut proc = Self {
            child,
            addr,
            bearer_token: bearer_token.to_string(),
            stderr_buf,
            session_id: None,
            next_id: 1,
        };
        proc.initialize().await;
        proc
    }

    pub fn captured_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    async fn post_rpc(&mut self, payload: &serde_json::Value) -> (u16, serde_json::Value) {
        let body = payload.to_string();
        let mut hdrs = vec![
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ];
        let auth_val = format!("Bearer {}", self.bearer_token);
        hdrs.push(("Authorization", auth_val.as_str()));
        let sid_owned = self.session_id.clone();
        if let Some(sid) = sid_owned.as_deref() {
            hdrs.push(("Mcp-Session-Id", sid));
        }
        let (status, resp_hdrs, resp_body) =
            send_raw_http_request(self.addr, "POST", "/mcp", &hdrs, body.as_bytes()).await;
        if let Some(sid) = resp_hdrs.get("mcp-session-id") {
            self.session_id = Some(sid.clone());
        }
        let json_val = if resp_body.trim_start().starts_with('{') {
            serde_json::from_str(&resp_body).unwrap_or(serde_json::Value::Null)
        } else {
            // Streamable HTTP may wrap JSON-RPC payload inside SSE `data: {...}`.
            let data_line = resp_body
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim)
                .find(|l| l.starts_with('{'))
                .unwrap_or("{}");
            serde_json::from_str(data_line).unwrap_or(serde_json::Value::Null)
        };
        (status, json_val)
    }

    async fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        let (status, resp) = self
            .post_rpc(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "v04-e2e-http", "version": "0.4.0" }
                }
            }))
            .await;
        assert_eq!(
            status,
            200,
            "MCP HTTP init failed: {resp}; stderr={}",
            self.captured_stderr()
        );
        let _ = self
            .post_rpc(&serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .await;
    }

    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        let (status, resp) = self
            .post_rpc(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments
                }
            }))
            .await;
        assert_eq!(
            status,
            200,
            "MCP HTTP tool call status {status}: {resp}; stderr={}",
            self.captured_stderr()
        );
        if let Some(err) = resp.get("error") {
            return Err(err.clone());
        }
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "missing tool result text in {resp}; stderr={}",
                    self.captured_stderr()
                )
            });
        Ok(serde_json::from_str(text).unwrap_or_else(|_| serde_json::Value::String(text.into())))
    }
}

#[cfg(feature = "mcp")]
impl Drop for McpHttpProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ============================================================================
// Cluster Subprocess Wrapper (`cluster` feature — coordinator / worker CLI)
// ============================================================================

#[cfg(feature = "cluster")]
pub struct ClusterProc {
    child: Child,
    stdout_rx: std::sync::mpsc::Receiver<String>,
    stdout_buf: Arc<std::sync::Mutex<String>>,
    stderr_buf: Arc<std::sync::Mutex<String>>,
}

#[cfg(feature = "cluster")]
impl ClusterProc {
    pub fn spawn(args: &[&str], envs: &[(&str, &str)], cwd: Option<&Path>) -> Self {
        let mut cmd = Command::new(loadbench_bin());
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd.spawn().expect("spawn cluster subprocess");
        let stdout = child.stdout.take().expect("cluster stdout");
        let stderr = child.stderr.take().expect("cluster stderr");
        let stderr_buf = spawn_stderr_drainer(stderr);
        let stdout_buf = Arc::new(std::sync::Mutex::new(String::new()));
        let stdout_buf_ref = Arc::clone(&stdout_buf);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut guard) = stdout_buf_ref.lock()
                    && guard.len() < 64 * 1024
                {
                    guard.push_str(&line);
                    guard.push('\n');
                }
                let _ = tx.send(line);
            }
        });
        Self {
            child,
            stdout_rx: rx,
            stdout_buf,
            stderr_buf,
        }
    }

    pub fn captured_stdout(&self) -> String {
        self.stdout_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn captured_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn wait_for_listening_addr(&mut self) -> SocketAddr {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            while let Ok(line) = self.stdout_rx.try_recv() {
                if let Some(rest) = line.strip_prefix("coordinator listening on ")
                    && let Ok(addr) = rest.trim().parse::<SocketAddr>()
                {
                    return addr;
                }
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "coordinator exited ({status}) before listening; stdout={}, stderr={}",
                    self.captured_stdout(),
                    self.captured_stderr()
                );
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for coordinator listening addr; stdout={}, stderr={}",
                    self.captured_stdout(),
                    self.captured_stderr()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub async fn wait_for_exit(&mut self, timeout: Duration) -> CliOutput {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    return CliOutput {
                        code: status.code(),
                        stdout: self.captured_stdout(),
                        stderr: self.captured_stderr(),
                    };
                }
                Ok(None) => {
                    if tokio::time::Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        panic!(
                            "cluster subprocess timed out after {timeout:?}; stdout={}, stderr={}",
                            self.captured_stdout(),
                            self.captured_stderr()
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => panic!("try_wait failed: {e}"),
            }
        }
    }
}

#[cfg(feature = "cluster")]
impl Drop for ClusterProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
