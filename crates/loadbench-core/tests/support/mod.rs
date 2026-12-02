//! In-process mock servers shared by integration tests.
#![allow(dead_code, clippy::result_large_err)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use loadbench_core::protocols::{DynamicCodec, load_descriptor_pool_from_proto_source};
use prost_reflect::{DescriptorPool, DynamicMessage, Value};
use tokio::net::TcpListener;
use tonic::codegen::http::Request as HttpRequest;
use tonic::metadata::MetadataValue;
use tonic::server::{Grpc as ServerGrpc, NamedService};
use tonic::transport::Server;
use tonic::{Code, Request, Response, Status, Streaming};
use tower_service::Service;

pub const STREAM_PROTO: &str = r#"
syntax = "proto3";
package stream.v1;

message Req {
  string text = 1;
  int32 count = 2;
  int32 delay_ms = 3;
  int32 fail_code = 4;
}

message Reply {
  string text = 1;
  int32 index = 2;
}

service StreamService {
  rpc Echo (Req) returns (Reply);
  rpc Server (Req) returns (stream Reply);
  rpc Client (stream Req) returns (Reply);
  rpc Bidi (stream Req) returns (stream Reply);
}
"#;

/// `stream.proto` written to a unique temp directory, removed on drop.
pub struct StreamProto {
    pub dir: PathBuf,
    pub file: PathBuf,
    pub pool: DescriptorPool,
}

impl StreamProto {
    pub fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_stream_{tag}_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("stream.proto");
        std::fs::write(&file, STREAM_PROTO).unwrap();
        let pool = load_descriptor_pool_from_proto_source("stream.proto", STREAM_PROTO).unwrap();
        Self { dir, file, pool }
    }
}

impl Drop for StreamProto {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
pub struct StreamStats {
    pub connections: AtomicUsize,
    pub auth: Mutex<Vec<String>>,
    pub received: Mutex<Vec<String>>,
}

pub struct StreamServer {
    pub addr: SocketAddr,
    pub stats: Arc<StreamStats>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for StreamServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_stream_server(pool: DescriptorPool) -> StreamServer {
    let stats = Arc::new(StreamStats::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_stats = Arc::clone(&stats);
    let incoming = futures_util::stream::unfold(listener, move |listener| {
        let stats = Arc::clone(&conn_stats);
        async move {
            let (stream, _) = listener.accept().await.ok()?;
            stats.connections.fetch_add(1, Ordering::SeqCst);
            Some((Ok::<_, std::io::Error>(stream), listener))
        }
    });
    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(&pool.encode_to_vec())
        .build_v1()
        .unwrap();
    let service = StreamService {
        pool,
        stats: Arc::clone(&stats),
    };
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(reflection)
            .add_service(service)
            .serve_with_incoming(incoming)
            .await;
    });
    StreamServer {
        addr,
        stats,
        handle,
    }
}

#[derive(Clone)]
struct StreamService {
    pool: DescriptorPool,
    stats: Arc<StreamStats>,
}

impl NamedService for StreamService {
    const NAME: &'static str = "stream.v1.StreamService";
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type ReplyStream = Pin<Box<dyn Stream<Item = Result<DynamicMessage, Status>> + Send>>;

impl Service<HttpRequest<tonic::body::Body>> for StreamService {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<tonic::body::Body>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let method = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            let codec = DynamicCodec::new(
                this.pool.get_message_by_name("stream.v1.Reply").unwrap(),
                this.pool.get_message_by_name("stream.v1.Req").unwrap(),
            );
            let mut grpc = ServerGrpc::new(codec);
            Ok(match method.as_str() {
                "Echo" => grpc.unary(this, req).await,
                "Server" => grpc.server_streaming(this, req).await,
                "Client" => grpc.client_streaming(this, req).await,
                _ => grpc.streaming(this, req).await,
            })
        })
    }
}

impl StreamService {
    fn record_auth<T>(&self, req: &Request<T>) {
        if let Some(v) = req.metadata().get("authorization") {
            let auth = v.to_str().unwrap_or("").to_string();
            self.stats.auth.lock().unwrap().push(auth);
        }
    }

    fn reply(&self, text: String, index: i32) -> DynamicMessage {
        let mut msg =
            DynamicMessage::new(self.pool.get_message_by_name("stream.v1.Reply").unwrap());
        msg.set_field_by_name("text", Value::String(text));
        msg.set_field_by_name("index", Value::I32(index));
        msg
    }

    fn record_text(&self, msg: &DynamicMessage) -> String {
        let text = str_field(msg, "text");
        self.stats.received.lock().unwrap().push(text.clone());
        text
    }
}

fn int_field(msg: &DynamicMessage, name: &str) -> i32 {
    msg.get_field_by_name(name)
        .and_then(|v| v.as_i32())
        .unwrap_or(0)
}

fn str_field(msg: &DynamicMessage, name: &str) -> String {
    msg.get_field_by_name(name)
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

fn failure(code: i32) -> Option<Status> {
    (code != 0).then(|| {
        let mut status = Status::new(Code::from_i32(code), "mock stream failure");
        status
            .metadata_mut()
            .insert("x-trailer", MetadataValue::from_static("trailer-value"));
        status
    })
}

fn with_metadata<T>(body: T) -> Response<T> {
    let mut resp = Response::new(body);
    resp.metadata_mut().insert(
        "x-session-token",
        MetadataValue::from_static("meta-session-5511"),
    );
    resp
}

impl tonic::server::UnaryService<DynamicMessage> for StreamService {
    type Response = DynamicMessage;
    type Future = BoxFuture<Result<Response<DynamicMessage>, Status>>;

    fn call(&mut self, req: Request<DynamicMessage>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            this.record_auth(&req);
            let text = this.record_text(req.get_ref());
            match failure(int_field(req.get_ref(), "fail_code")) {
                Some(status) => Err(status),
                None => Ok(with_metadata(this.reply(text, 0))),
            }
        })
    }
}

impl tonic::server::ServerStreamingService<DynamicMessage> for StreamService {
    type Response = DynamicMessage;
    type ResponseStream = ReplyStream;
    type Future = BoxFuture<Result<Response<ReplyStream>, Status>>;

    fn call(&mut self, req: Request<DynamicMessage>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            this.record_auth(&req);
            let msg = req.into_inner();
            let text = this.record_text(&msg);
            let (count, delay) = (int_field(&msg, "count"), int_field(&msg, "delay_ms"));
            let tail = failure(int_field(&msg, "fail_code")).map(Err);
            let replies: Vec<_> = (0..count)
                .map(|i| Ok(this.reply(text.clone(), i)))
                .chain(tail)
                .collect();
            let stream: ReplyStream = Box::pin(futures_util::stream::iter(replies).then(
                move |item| async move {
                    tokio::time::sleep(Duration::from_millis(delay as u64)).await;
                    item
                },
            ));
            Ok(with_metadata(stream))
        })
    }
}

impl tonic::server::ClientStreamingService<DynamicMessage> for StreamService {
    type Response = DynamicMessage;
    type Future = BoxFuture<Result<Response<DynamicMessage>, Status>>;

    fn call(&mut self, req: Request<Streaming<DynamicMessage>>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            this.record_auth(&req);
            let mut inbound = req.into_inner();
            let (mut texts, mut code) = (Vec::new(), 0);
            while let Some(msg) = inbound.message().await? {
                texts.push(this.record_text(&msg));
                code = code.max(int_field(&msg, "fail_code"));
            }
            match failure(code) {
                Some(status) => Err(status),
                None => Ok(with_metadata(
                    this.reply(texts.join(","), texts.len() as i32),
                )),
            }
        })
    }
}

impl tonic::server::StreamingService<DynamicMessage> for StreamService {
    type Response = DynamicMessage;
    type ResponseStream = ReplyStream;
    type Future = BoxFuture<Result<Response<ReplyStream>, Status>>;

    fn call(&mut self, req: Request<Streaming<DynamicMessage>>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            this.record_auth(&req);
            let stream: ReplyStream =
                Box::pin(req.into_inner().enumerate().map(move |(i, item)| {
                    let msg = item?;
                    let text = this.record_text(&msg);
                    match failure(int_field(&msg, "fail_code")) {
                        Some(status) => Err(status),
                        None => Ok(this.reply(text, i as i32)),
                    }
                }));
            Ok(with_metadata(stream))
        })
    }
}
