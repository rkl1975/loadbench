//! Zero-compile dynamic gRPC client via `protox`, `prost-reflect` (`DynamicMessage`),
//! and `tonic-reflection` with a custom `tonic::codec::Codec` supporting unary and
//! streaming RPCs, routed through `loadbench-core`'s SSRF-pinned `ProtocolConnector`
//! and `EffectivePolicy`.

use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::future::Future;
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Buf;
use futures_util::{Stream, StreamExt};
use hdrhistogram::Histogram;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use prost::Message as ProstMessage;
use prost_reflect::prost_types::{FileDescriptorProto, FileDescriptorSet};
use prost_reflect::{
    DescriptorPool, DynamicMessage, MessageDescriptor, MethodDescriptor, ReflectMessage,
};
pub use protox::file::{
    ChainFileResolver, File as ProtoxFile, FileResolver as ProtoxFileResolver, GoogleFileResolver,
};
use protox::file::{File, FileResolver};
use serde::de::DeserializeSeed;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tonic::client::Grpc;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status, Streaming};
use tonic_reflection::pb::v1::ServerReflectionRequest as V1ReflectionRequest;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient as V1ReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest as V1MessageRequest;
use tonic_reflection::pb::v1::server_reflection_response::MessageResponse as V1MessageResponse;
use tonic_reflection::pb::v1alpha::ServerReflectionRequest as V1AlphaReflectionRequest;
use tonic_reflection::pb::v1alpha::server_reflection_client::ServerReflectionClient as V1AlphaReflectionClient;
use tonic_reflection::pb::v1alpha::server_reflection_request::MessageRequest as V1AlphaMessageRequest;
use tonic_reflection::pb::v1alpha::server_reflection_response::MessageResponse as V1AlphaMessageResponse;
use tower_service::Service;

use super::{PinnedDial, PinnedStream, ProtocolConnector, ProtocolError};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, MetricsFlushPayload, WorkerMetricsBuffer,
    collect_from_channel, merge_u32_into_u64, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::transport::pool::TokioIo;

/// Custom [`tonic::codec::Encoder`] for [`DynamicMessage`].
#[derive(Debug, Clone)]
pub struct DynamicEncoder {
    desc: MessageDescriptor,
}

impl Encoder for DynamicEncoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        if item.descriptor() != self.desc {
            return Err(Status::internal(format!(
                "request message descriptor mismatch: expected '{}', got '{}'",
                self.desc.full_name(),
                item.descriptor().full_name()
            )));
        }
        item.encode(dst)
            .map_err(|e| Status::internal(format!("failed to encode protobuf message: {e}")))
    }
}

/// Custom [`tonic::codec::Decoder`] for [`DynamicMessage`].
#[derive(Debug, Clone)]
pub struct DynamicDecoder {
    desc: MessageDescriptor,
}

impl Decoder for DynamicDecoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let len = src.remaining();
        let bytes = src.copy_to_bytes(len);
        let msg = DynamicMessage::decode(self.desc.clone(), bytes)
            .map_err(|e| Status::internal(format!("failed to decode protobuf message: {e}")))?;
        Ok(Some(msg))
    }
}

/// Custom [`tonic::codec::Codec`] encoding and decoding [`DynamicMessage`] payloads
/// without build-time `tonic-build` codegen.
#[derive(Debug, Clone)]
pub struct DynamicCodec {
    input_desc: MessageDescriptor,
    output_desc: MessageDescriptor,
}

impl DynamicCodec {
    /// Create a [`DynamicCodec`] from a [`MethodDescriptor`].
    #[must_use]
    pub fn from_method(method: &MethodDescriptor) -> Self {
        Self {
            input_desc: method.input(),
            output_desc: method.output(),
        }
    }

    /// Create a [`DynamicCodec`] from explicit input and output [`MessageDescriptor`]s.
    #[must_use]
    pub fn new(input_desc: MessageDescriptor, output_desc: MessageDescriptor) -> Self {
        Self {
            input_desc,
            output_desc,
        }
    }
}

impl Codec for DynamicCodec {
    type Encode = DynamicMessage;
    type Decode = DynamicMessage;
    type Encoder = DynamicEncoder;
    type Decoder = DynamicDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        DynamicEncoder {
            desc: self.input_desc.clone(),
        }
    }

    fn decoder(&mut self) -> Self::Decoder {
        DynamicDecoder {
            desc: self.output_desc.clone(),
        }
    }
}

/// Maximum bytes read per `.proto` file when compiling from `cap_std` handles (16 MiB).
const MAX_CAP_PROTO_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized `FileDescriptorSet` file size read from disk (16 MiB).
pub const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024 * 1024;

/// Maximum reflection request/response rounds when resolving transitive dependencies.
pub const MAX_REFLECTION_ROUNDS: usize = 64;

/// Maximum distinct descriptor files collected during gRPC server reflection.
pub const MAX_REFLECTION_FILES: usize = 256;

/// Maximum cumulative raw `FileDescriptorProto` bytes buffered during gRPC server reflection (16 MiB).
pub const MAX_REFLECTION_BYTES: usize = 16 * 1024 * 1024;

/// Compile `.proto` files on disk into a [`DescriptorPool`] using `protox` (zero `protoc` binary).
pub fn load_descriptor_pool_from_proto_files<P1: AsRef<Path>, P2: AsRef<Path>>(
    files: &[P1],
    includes: &[P2],
) -> Result<DescriptorPool, ProtocolError> {
    let mut effective_includes: Vec<PathBuf> =
        includes.iter().map(|p| p.as_ref().to_path_buf()).collect();
    if effective_includes.is_empty() {
        let mut seen = HashSet::new();
        for file in files {
            let dir = file
                .as_ref()
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            if seen.insert(dir.clone()) {
                effective_includes.push(dir);
            }
        }
        if effective_includes.is_empty() {
            effective_includes.push(PathBuf::from("."));
        }
    }

    let mut compiler = protox::Compiler::new(&effective_includes)
        .map_err(|e| ProtocolError::Proto(format!("failed to initialize protox compiler: {e}")))?;
    compiler.include_imports(true);
    compiler.include_source_info(false);
    compiler
        .open_files(files)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile .proto files: {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// Compile `.proto` files into a [`DescriptorPool`] using a custom [`protox::file::FileResolver`].
pub fn load_descriptor_pool_with_resolver<R, P>(
    resolver: R,
    files: &[P],
) -> Result<DescriptorPool, ProtocolError>
where
    R: FileResolver + 'static,
    P: AsRef<Path>,
{
    let mut compiler = protox::Compiler::with_file_resolver(resolver);
    compiler.include_imports(true);
    compiler.include_source_info(false);
    compiler
        .open_files(files)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile .proto files: {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// [`protox::file::FileResolver`] backed strictly by pre-opened `cap_std::fs` handles (zero `std::fs` I/O).
pub struct CapStdFileResolver {
    preloaded: HashMap<String, String>,
    include_dirs: Vec<cap_std::fs::Dir>,
    fallback: GoogleFileResolver,
}

impl CapStdFileResolver {
    /// Build a [`CapStdFileResolver`] by reading pre-opened `files` (capped at 16 MiB each)
    /// and cloning `include_dirs` handles for import lookup.
    pub fn new(
        files: &[(&str, cap_std::fs::File)],
        include_dirs: &[cap_std::fs::Dir],
    ) -> Result<Self, ProtocolError> {
        let mut preloaded = HashMap::with_capacity(files.len());
        for (raw_name, file) in files {
            let norm = normalize_cap_proto_name(raw_name)?;
            let contents = read_cap_file_bounded(&norm, file)?;
            preloaded.insert(norm, contents);
        }

        let mut dirs = Vec::with_capacity(include_dirs.len());
        for dir in include_dirs {
            dirs.push(dir.try_clone().map_err(ProtocolError::Io)?);
        }

        Ok(Self {
            preloaded,
            include_dirs: dirs,
            fallback: GoogleFileResolver::new(),
        })
    }
}

impl FileResolver for CapStdFileResolver {
    fn resolve_path(&self, path: &Path) -> Option<String> {
        let raw = path.to_string_lossy();
        let norm = normalize_cap_proto_name(&raw).ok()?;
        if self.preloaded.contains_key(&norm) {
            Some(norm)
        } else {
            None
        }
    }

    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        if let Some(source) = self.preloaded.get(name) {
            return File::from_source(name, source);
        }

        if let Ok(rel_name) = normalize_cap_proto_name(name) {
            if let Some(source) = self.preloaded.get(&rel_name) {
                return File::from_source(name, source);
            }
            for dir in &self.include_dirs {
                if let Ok(file) = dir.open(&rel_name) {
                    let contents = read_cap_file_bounded(&rel_name, &file).map_err(|e| {
                        protox::Error::new(format!("failed to read '{name}' via cap_std: {e}"))
                    })?;
                    return File::from_source(name, &contents);
                }
            }
        }

        self.fallback.open_file(name)
    }
}

/// Compile `.proto` files into a [`DescriptorPool`] strictly from `cap_std` file/dir handles
/// (zero `std::fs` path access).
pub fn load_descriptor_pool_from_cap_handles(
    files: &[(&str, cap_std::fs::File)],
    include_dirs: &[cap_std::fs::Dir],
) -> Result<DescriptorPool, ProtocolError> {
    let mut normalized_names = Vec::with_capacity(files.len());
    for (raw_name, _) in files {
        normalized_names.push(normalize_cap_proto_name(raw_name)?);
    }
    let resolver = CapStdFileResolver::new(files, include_dirs)?;
    load_descriptor_pool_with_resolver(resolver, &normalized_names)
}

fn normalize_cap_proto_name(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::Proto(
            "proto path must not be empty".to_string(),
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| ProtocolError::Proto(format!("non-UTF-8 proto path '{raw}'")))?;
                parts.push(s_str);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ProtocolError::Proto(format!(
                    "disallowed path component in proto path '{raw}'"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(ProtocolError::Proto(format!("invalid proto path '{raw}'")));
    }
    Ok(parts.join("/"))
}

fn read_cap_file_bounded(name: &str, file: &cap_std::fs::File) -> Result<String, ProtocolError> {
    let meta = file.metadata().map_err(ProtocolError::Io)?;
    if !meta.is_file() {
        return Err(ProtocolError::Proto(format!(
            "proto path '{name}' is not a regular file"
        )));
    }
    if meta.len() > MAX_CAP_PROTO_BYTES as u64 {
        return Err(ProtocolError::Proto(format!(
            "proto file '{name}' exceeds maximum allowed size ({MAX_CAP_PROTO_BYTES} bytes)"
        )));
    }
    let mut buf = Vec::new();
    let mut handle = file.try_clone().map_err(ProtocolError::Io)?;
    handle
        .by_ref()
        .take((MAX_CAP_PROTO_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(ProtocolError::Io)?;
    if buf.len() > MAX_CAP_PROTO_BYTES {
        return Err(ProtocolError::Proto(format!(
            "proto file '{name}' exceeds maximum allowed size ({MAX_CAP_PROTO_BYTES} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| ProtocolError::Proto(format!("proto file '{name}' is not valid UTF-8: {e}")))
}

struct InMemoryFileResolver {
    files: HashMap<String, String>,
    fallback: GoogleFileResolver,
}

impl FileResolver for InMemoryFileResolver {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        if let Some(source) = self.files.get(name) {
            return File::from_source(name, source);
        }
        self.fallback.open_file(name)
    }
}

/// Compile an in-memory `.proto` source string into a [`DescriptorPool`] using `protox`.
pub fn load_descriptor_pool_from_proto_source(
    file_name: &str,
    source: &str,
) -> Result<DescriptorPool, ProtocolError> {
    let mut files = HashMap::new();
    files.insert(file_name.to_owned(), source.to_owned());
    let resolver = InMemoryFileResolver {
        files,
        fallback: GoogleFileResolver::new(),
    };
    let mut compiler = protox::Compiler::with_file_resolver(resolver);
    compiler.include_source_info(false);
    compiler
        .open_file(file_name)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile '{file_name}': {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// Read a serialized `FileDescriptorSet` file from disk, enforcing [`MAX_DESCRIPTOR_BYTES`].
pub fn read_descriptor_set_file(path: impl AsRef<Path>) -> Result<Vec<u8>, ProtocolError> {
    let path = path.as_ref();
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_DESCRIPTOR_BYTES as u64 {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' exceeds maximum allowed size ({MAX_DESCRIPTOR_BYTES} bytes)",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take((MAX_DESCRIPTOR_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_DESCRIPTOR_BYTES {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' exceeds maximum allowed size ({MAX_DESCRIPTOR_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Decode a serialized `FileDescriptorSet` protobuf payload into a [`DescriptorPool`].
pub fn load_descriptor_pool_from_bytes(bytes: &[u8]) -> Result<DescriptorPool, ProtocolError> {
    DescriptorPool::decode(bytes)
        .map_err(|e| ProtocolError::Proto(format!("failed to decode FileDescriptorSet: {e}")))
}

/// Encode a [`DescriptorPool`] as serialized `FileDescriptorSet` protobuf bytes.
#[must_use]
pub fn encode_descriptor_pool(pool: &DescriptorPool) -> Vec<u8> {
    pool.encode_to_vec()
}

/// Merge several serialized `FileDescriptorSet`s (e.g. reflected from different targets) into one.
///
/// Identical files are deduplicated; the same file name with different contents is an error.
pub fn merge_descriptor_sets<B: AsRef<[u8]>>(sets: &[B]) -> Result<Vec<u8>, ProtocolError> {
    // `DescriptorPool` silently keeps the first file of a given name, so compare explicitly.
    let mut by_name: HashMap<String, FileDescriptorProto> = HashMap::new();
    for set in sets {
        let decoded = FileDescriptorSet::decode(set.as_ref())
            .map_err(|e| ProtocolError::Proto(format!("invalid FileDescriptorSet: {e}")))?;
        for file in decoded.file {
            let name = file.name().to_string();
            match by_name.get(&name) {
                Some(existing) if *existing != file => {
                    return Err(ProtocolError::Proto(format!(
                        "conflicting gRPC descriptors across targets: '{name}' differs"
                    )));
                }
                Some(_) => {}
                None => {
                    by_name.insert(name, file);
                }
            }
        }
    }
    let file = topo_sort_descriptors(by_name.into_values().collect());
    let pool = DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file })
        .map_err(|e| ProtocolError::Proto(format!("invalid merged descriptor set: {e}")))?;
    Ok(encode_descriptor_pool(&pool))
}

/// Resolve a `Spec`'s [`GrpcSpecConfig`](crate::config::GrpcSpecConfig) once into serialized
/// `FileDescriptorSet` bytes (supporting `descriptor_set`, `proto_files`+`include_paths`,
/// and `reflection: true`).
pub async fn resolve_grpc_descriptor_bytes(
    grpc_cfg: &crate::config::GrpcSpecConfig,
    connector: Arc<ProtocolConnector>,
    target_uri: &Uri,
) -> Result<Vec<u8>, ProtocolError> {
    let pool = if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
        let bytes = read_descriptor_set_file(desc_path)?;
        load_descriptor_pool_from_bytes(&bytes)?
    } else if !grpc_cfg.proto_files.is_empty() {
        load_descriptor_pool_from_proto_files(&grpc_cfg.proto_files, &grpc_cfg.include_paths)?
    } else if grpc_cfg.reflection {
        let client =
            DynamicGrpcClient::connect_with_reflection(connector, target_uri, &[], 0).await?;
        client.descriptor_pool().clone()
    } else {
        return Err(ProtocolError::Proto(
            "grpc configuration must specify 'proto_files', 'descriptor_set', or 'reflection: true'"
                .to_string(),
        ));
    };
    Ok(encode_descriptor_pool(&pool))
}

/// Convert a [`serde_json::Value`] into a [`DynamicMessage`] matching `desc`.
pub fn json_to_dynamic_message(
    desc: &MessageDescriptor,
    value: &serde_json::Value,
) -> Result<DynamicMessage, ProtocolError> {
    let json_str = serde_json::to_string(value)
        .map_err(|e| ProtocolError::Proto(format!("failed to serialize JSON input: {e}")))?;
    let mut deserializer = serde_json::Deserializer::from_str(&json_str);
    let msg = desc.clone().deserialize(&mut deserializer).map_err(|e| {
        ProtocolError::Proto(format!(
            "JSON payload does not match message '{}': {e}",
            desc.full_name()
        ))
    })?;
    deserializer.end().map_err(|e| {
        ProtocolError::Proto(format!(
            "trailing data in JSON payload for '{}': {e}",
            desc.full_name()
        ))
    })?;
    Ok(msg)
}

/// Convert a [`DynamicMessage`] into a [`serde_json::Value`].
pub fn dynamic_message_to_json(msg: &DynamicMessage) -> Result<serde_json::Value, ProtocolError> {
    serde_json::to_value(msg)
        .map_err(|e| ProtocolError::Proto(format!("failed to convert DynamicMessage to JSON: {e}")))
}

/// Wrapper around [`PinnedStream`] implementing `tokio::io::{AsyncRead, AsyncWrite}`
/// for `tonic::transport::Endpoint::connect_with_connector`.
struct PinnedGrpcStream {
    inner: PinnedStream,
}

impl AsyncRead for PinnedGrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PinnedGrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct ConnectFailure {
    message: String,
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for ConnectFailure {}

/// Tower [`Service`] that routes `tonic` dials through [`ProtocolConnector::dial_pinned`].
#[derive(Clone)]
struct PinnedGrpcConnector {
    connector: Arc<ProtocolConnector>,
    target_uri: Uri,
    vu_id: u64,
    last_error: Arc<Mutex<Option<ProtocolError>>>,
}

impl Service<Uri> for PinnedGrpcConnector {
    type Response = TokioIo<PinnedGrpcStream>;
    type Error = ConnectFailure;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let connector = Arc::clone(&self.connector);
        let target_uri = self.target_uri.clone();
        let vu_id = self.vu_id;
        let last_error = Arc::clone(&self.last_error);

        Box::pin(async move {
            match connector
                .dial_pinned(&target_uri, ("http", "https"), vu_id, false)
                .await
            {
                Ok(PinnedDial { stream, .. }) => {
                    Ok(TokioIo::new(PinnedGrpcStream { inner: stream }))
                }
                Err(err) => {
                    let message = err.to_string();
                    if let Ok(mut guard) = last_error.lock() {
                        *guard = Some(err);
                    }
                    Err(ConnectFailure { message })
                }
            }
        })
    }
}

fn normalize_grpc_uri(uri: &Uri) -> Result<Uri, ProtocolError> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
    let normalized_scheme =
        if scheme.eq_ignore_ascii_case("grpc") || scheme.eq_ignore_ascii_case("http") {
            "http"
        } else if scheme.eq_ignore_ascii_case("grpcs") || scheme.eq_ignore_ascii_case("https") {
            "https"
        } else {
            return Err(ProtocolError::UnsupportedScheme(scheme.to_owned()));
        };

    let authority = uri
        .authority()
        .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
    let path_and_query = uri
        .path_and_query()
        .map(PathAndQuery::as_str)
        .unwrap_or("/");

    Uri::builder()
        .scheme(normalized_scheme)
        .authority(authority.as_str())
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| ProtocolError::InvalidUri(uri.to_string()))
}

/// Map a gRPC status code (`tonic::Code as i32`) to a bounded [`StatusClass`].
///
/// - `0` (`Ok`) -> [`StatusClass::Success2xx`]
/// - Client error codes (`3` `InvalidArgument`, `5` `NotFound`, `6` `AlreadyExists`,
///   `7` `PermissionDenied`, `9` `FailedPrecondition`, `11` `OutOfRange`, `16` `Unauthenticated`)
///   -> [`StatusClass::ClientError4xx`]
/// - Server/transient/unknown codes (`1`, `2`, `4`, `8`, `10`, `12`, `13`, `14`, `15`, `_`)
///   -> [`StatusClass::ServerError5xx`]
#[must_use]
pub const fn grpc_code_to_status_class(code: i32) -> StatusClass {
    match code {
        0 => StatusClass::Success2xx,
        3 | 5 | 6 | 7 | 9 | 11 | 16 => StatusClass::ClientError4xx,
        _ => StatusClass::ServerError5xx,
    }
}

/// Resolve a gRPC method inside `pool` by `"package.Service/Method"`, `"/package.Service/Method"`,
/// or `"package.Service.Method"`.
pub fn resolve_method_in_pool(
    pool: &DescriptorPool,
    method: &str,
) -> Result<MethodDescriptor, ProtocolError> {
    let trimmed = method.trim_start_matches('/');
    let (service_name, method_name) = if let Some((svc, m)) = trimmed.split_once('/') {
        (svc, m)
    } else if let Some((svc, m)) = trimmed.rsplit_once('.') {
        (svc, m)
    } else {
        return Err(ProtocolError::Proto(format!(
            "invalid gRPC method identifier '{method}'; expected 'package.Service/Method'"
        )));
    };

    let service = pool.get_service_by_name(service_name).ok_or_else(|| {
        ProtocolError::Proto(format!(
            "gRPC service '{service_name}' not found in descriptors"
        ))
    })?;
    service
        .methods()
        .find(|m| m.name() == method_name)
        .ok_or_else(|| {
            ProtocolError::Proto(format!(
                "gRPC method '{method_name}' not found on service '{service_name}'"
            ))
        })
}

/// Outcome of a dynamic gRPC unary JSON call, preserving elapsed latency and metadata
/// even when the server returns a non-OK `tonic::Status`.
#[derive(Debug, Clone)]
pub struct GrpcJsonCallOutcome {
    pub status_code: i32,
    pub status_message: String,
    pub response_json: Option<serde_json::Value>,
    pub metadata: HeaderMap,
    pub latency: Duration,
}

/// Response from a unary or client-streaming dynamic gRPC call.
#[derive(Debug, Clone)]
pub struct GrpcUnaryResponse {
    pub message: DynamicMessage,
    pub metadata: HeaderMap,
    pub latency: Duration,
}

/// Streaming response handle for server-streaming and bidirectional-streaming dynamic gRPC calls.
pub struct DynamicGrpcStream {
    inner: Streaming<DynamicMessage>,
    metadata: HeaderMap,
    started_at: Instant,
    first_message_at: Option<Instant>,
    last_message_at: Option<Instant>,
    last_interval: Option<Duration>,
    message_count: u64,
    /// Held until the stream is drained or dropped so streams count against `max_in_flight`.
    _in_flight_permit: Option<OwnedSemaphorePermit>,
}

impl DynamicGrpcStream {
    fn new(
        response: tonic::Response<Streaming<DynamicMessage>>,
        started_at: Instant,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let metadata = metadata_to_headers(response.metadata());
        Self {
            inner: response.into_inner(),
            metadata,
            started_at,
            first_message_at: None,
            last_message_at: None,
            last_interval: None,
            message_count: 0,
            _in_flight_permit: permit,
        }
    }

    async fn next_raw(&mut self) -> Result<Option<DynamicMessage>, Box<Status>> {
        let msg = self.inner.message().await.map_err(Box::new)?;
        if msg.is_some() {
            let now = Instant::now();
            self.last_interval = self
                .last_message_at
                .map(|prev| now.saturating_duration_since(prev));
            self.first_message_at.get_or_insert(now);
            self.last_message_at = Some(now);
            self.message_count += 1;
        }
        Ok(msg)
    }

    /// Interval between the two most recently received messages.
    #[must_use]
    pub const fn last_message_interval(&self) -> Option<Duration> {
        self.last_interval
    }

    /// Initial response metadata headers returned by the gRPC server.
    #[must_use]
    pub fn metadata(&self) -> &HeaderMap {
        &self.metadata
    }

    /// Receive the next [`DynamicMessage`] from the stream, returning `Ok(None)` on clean EOF.
    pub async fn next_message(&mut self) -> Result<Option<DynamicMessage>, ProtocolError> {
        self.next_raw()
            .await
            .map_err(|status| status_to_protocol_error(*status))
    }

    /// Collect all remaining messages in the stream.
    pub async fn collect_all(mut self) -> Result<Vec<DynamicMessage>, ProtocolError> {
        let mut out = Vec::new();
        while let Some(msg) = self.next_message().await? {
            out.push(msg);
        }
        Ok(out)
    }

    /// Time to first received message, if at least one message arrived.
    #[must_use]
    pub fn time_to_first_message(&self) -> Option<Duration> {
        self.first_message_at
            .map(|t| t.saturating_duration_since(self.started_at))
    }

    /// Total number of messages received so far.
    #[must_use]
    pub const fn message_count(&self) -> u64 {
        self.message_count
    }
}

/// Maximum decoded response messages a [`GrpcStreamOutcome`] retains for checks and extraction.
pub const MAX_RETAINED_STREAM_MESSAGES: usize = 1_024;
/// Maximum encoded bytes of retained response messages per call.
pub const MAX_RETAINED_STREAM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum inter-message intervals kept per call for `<step>:inter_msg`.
pub const MAX_INTERVAL_SAMPLES: usize = 10_000;

/// Limits applied while draining a streaming gRPC call.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrpcStreamOptions {
    /// Stop (and cancel the RPC) after this many received messages.
    pub max_messages: Option<usize>,
    /// Retain decoded messages as JSON, up to [`MAX_RETAINED_STREAM_MESSAGES`].
    pub collect_messages: bool,
    /// Delay between consecutive outbound messages.
    pub send_interval: Option<Duration>,
}

/// Outcome of a streaming gRPC call, preserving partial results, trailers, and non-OK status.
#[derive(Debug, Clone)]
pub struct GrpcStreamOutcome {
    pub status_code: i32,
    pub status_message: String,
    /// Retained response messages (empty unless `collect_messages`).
    pub messages: Vec<serde_json::Value>,
    /// Total messages received, including those not retained.
    pub message_count: u64,
    /// Initial response metadata merged with trailers.
    pub metadata: HeaderMap,
    pub latency: Duration,
    /// Time to first response message.
    pub ttfm: Option<Duration>,
    /// Inter-message intervals (first [`MAX_INTERVAL_SAMPLES`]).
    pub inter_msg: Vec<Duration>,
    retained_bytes: usize,
}

impl GrpcStreamOutcome {
    fn new() -> Result<Self, ProtocolError> {
        Ok(Self {
            status_code: Code::Ok as i32,
            status_message: String::new(),
            messages: Vec::new(),
            message_count: 0,
            metadata: HeaderMap::new(),
            latency: Duration::ZERO,
            ttfm: None,
            inter_msg: Vec::new(),
            retained_bytes: 0,
        })
    }

    fn set_status(&mut self, status: &Status, started: Instant, limit: Duration) {
        // tonic reports its own endpoint timeout as `Cancelled`; surface it as a deadline.
        let timed_out = status.code() == Code::Cancelled && started.elapsed() >= limit;
        self.status_code = if timed_out {
            Code::DeadlineExceeded as i32
        } else {
            status.code() as i32
        };
        self.status_message = status.message().to_owned();
        self.metadata.extend(metadata_to_headers(status.metadata()));
    }

    fn set_deadline_exceeded(&mut self, limit: Duration) {
        self.status_code = Code::DeadlineExceeded as i32;
        self.status_message = format!("stream exceeded timeouts.request ({limit:?})");
    }

    fn push(&mut self, msg: &DynamicMessage, collect: bool) -> Result<(), ProtocolError> {
        let size = msg.encoded_len();
        if collect
            && self.messages.len() < MAX_RETAINED_STREAM_MESSAGES
            && self.retained_bytes + size <= MAX_RETAINED_STREAM_BYTES
        {
            self.retained_bytes += size;
            self.messages.push(dynamic_message_to_json(msg)?);
        }
        Ok(())
    }
}

/// Pace outbound messages: the first is immediate, the rest wait `interval`.
fn paced_stream(
    messages: Vec<DynamicMessage>,
    interval: Option<Duration>,
) -> impl Stream<Item = DynamicMessage> + Send + 'static {
    futures_util::stream::iter(messages.into_iter().enumerate()).then(
        move |(idx, msg)| async move {
            if idx > 0
                && let Some(delay) = interval
            {
                tokio::time::sleep(delay).await;
            }
            msg
        },
    )
}

/// Dynamic gRPC client backed by a [`DescriptorPool`] and an SSRF-pinned [`ProtocolConnector`].
#[derive(Clone)]
pub struct DynamicGrpcClient {
    channel: Channel,
    connector: Arc<ProtocolConnector>,
    pool: Arc<DescriptorPool>,
}

impl DynamicGrpcClient {
    /// Connect to `uri` through `connector` (enforcing `EffectivePolicy` SSRF/DNS/TLS rules)
    /// using a pre-loaded [`DescriptorPool`].
    pub async fn connect(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        pool: DescriptorPool,
        vu_id: u64,
    ) -> Result<Self, ProtocolError> {
        let channel = Self::connect_channel(Arc::clone(&connector), uri, vu_id).await?;
        Ok(Self {
            channel,
            connector,
            pool: Arc::new(pool),
        })
    }

    /// Connect to `uri` through `connector` and discover service descriptors via
    /// gRPC Server Reflection (`grpc.reflection.v1`, with fallback to `v1alpha`).
    ///
    /// If `services` is empty, all non-reflection services reported by `ListServices` are loaded.
    pub async fn connect_with_reflection(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        services: &[&str],
        vu_id: u64,
    ) -> Result<Self, ProtocolError> {
        let channel = Self::connect_channel(Arc::clone(&connector), uri, vu_id).await?;
        let pool = fetch_descriptor_pool_via_reflection(channel.clone(), services).await?;
        Ok(Self {
            channel,
            connector,
            pool: Arc::new(pool),
        })
    }

    async fn connect_channel(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        vu_id: u64,
    ) -> Result<Channel, ProtocolError> {
        let target_uri = normalize_grpc_uri(uri)?;
        let timeouts = connector.timeouts();
        let last_error = Arc::new(Mutex::new(None));
        let grpc_connector = PinnedGrpcConnector {
            connector,
            target_uri: target_uri.clone(),
            vu_id,
            last_error: Arc::clone(&last_error),
        };

        // Pass an `http://` URI to `Endpoint` because `PinnedGrpcConnector` already handles
        // TLS via `ProtocolConnector::dial_pinned`; preserve `target_uri` as `origin` so
        // HTTP/2 `:scheme` and `:authority` reflect the actual target scheme (`http` or `https`).
        let endpoint_uri = Uri::builder()
            .scheme("http")
            .authority(
                target_uri
                    .authority()
                    .ok_or_else(|| ProtocolError::InvalidUri(target_uri.to_string()))?
                    .as_str(),
            )
            .path_and_query(
                target_uri
                    .path_and_query()
                    .map(PathAndQuery::as_str)
                    .unwrap_or("/"),
            )
            .build()
            .map_err(|_| ProtocolError::InvalidUri(target_uri.to_string()))?;

        let endpoint = Endpoint::from_shared(endpoint_uri.to_string())
            .map_err(|e| ProtocolError::InvalidUri(format!("{target_uri}: {e}")))?
            .origin(target_uri)
            .connect_timeout(timeouts.connect)
            .timeout(timeouts.request);

        endpoint
            .connect_with_connector(grpc_connector)
            .await
            .map_err(|err| {
                if let Ok(mut guard) = last_error.lock()
                    && let Some(protocol_err) = guard.take()
                {
                    return protocol_err;
                }
                ProtocolError::Grpc(format!("gRPC connection failed: {err}"))
            })
    }

    /// Access the underlying [`DescriptorPool`].
    #[must_use]
    pub fn descriptor_pool(&self) -> &DescriptorPool {
        &self.pool
    }

    /// Access the [`ProtocolConnector`] used by this client.
    #[must_use]
    pub fn connector(&self) -> &ProtocolConnector {
        &self.connector
    }

    /// Resolve a gRPC method by either `"package.Service/Method"`, `"/package.Service/Method"`,
    /// or `"package.Service.Method"`.
    pub fn resolve_method(&self, method: &str) -> Result<MethodDescriptor, ProtocolError> {
        resolve_method_in_pool(&self.pool, method)
    }

    /// Invoke a unary gRPC call using a [`DynamicMessage`] request.
    pub async fn unary(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcUnaryResponse, ProtocolError> {
        self.connector.limiter().check()?;
        let _permit = self.connector.acquire_in_flight_permit()?;

        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let codec = DynamicCodec::from_method(&desc);
        let req = build_tonic_request(payload, metadata)?;

        let started = Instant::now();
        let mut client = Grpc::new(self.channel.clone());
        client
            .ready()
            .await
            .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))?;

        let response = client
            .unary(req, path, codec)
            .await
            .map_err(status_to_protocol_error)?;

        let latency = started.elapsed();
        let resp_headers = metadata_to_headers(response.metadata());
        Ok(GrpcUnaryResponse {
            message: response.into_inner(),
            metadata: resp_headers,
            latency,
        })
    }

    /// Invoke a unary gRPC call using a [`serde_json::Value`] request and returning JSON.
    pub async fn unary_json(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
    ) -> Result<(serde_json::Value, HeaderMap, Duration), ProtocolError> {
        let desc = self.resolve_method(method)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        let resp = self.unary(method, payload, metadata).await?;
        let json = dynamic_message_to_json(&resp.message)?;
        Ok((json, resp.metadata, resp.latency))
    }

    /// Invoke a unary gRPC call using a [`serde_json::Value`] request, returning a
    /// [`GrpcJsonCallOutcome`] that preserves latency and metadata on non-OK `tonic::Status`.
    pub async fn unary_json_outcome(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcJsonCallOutcome, ProtocolError> {
        self.connector.limiter().check()?;
        let _permit = self.connector.acquire_in_flight_permit()?;

        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        let codec = DynamicCodec::from_method(&desc);
        let req = build_tonic_request(payload, metadata)?;

        let started = Instant::now();
        let mut client = Grpc::new(self.channel.clone());
        client
            .ready()
            .await
            .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))?;

        match client.unary(req, path, codec).await {
            Ok(response) => {
                let latency = started.elapsed();
                let resp_headers = metadata_to_headers(response.metadata());
                let json = dynamic_message_to_json(&response.into_inner())?;
                Ok(GrpcJsonCallOutcome {
                    status_code: Code::Ok as i32,
                    status_message: String::new(),
                    response_json: Some(json),
                    metadata: resp_headers,
                    latency,
                })
            }
            Err(status) => {
                let latency = started.elapsed();
                let resp_headers = metadata_to_headers(status.metadata());
                Ok(GrpcJsonCallOutcome {
                    status_code: status.code() as i32,
                    status_message: status.message().to_owned(),
                    response_json: None,
                    metadata: resp_headers,
                    latency,
                })
            }
        }
    }

    /// Invoke a server-streaming gRPC call.
    pub async fn server_streaming(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, ProtocolError> {
        Ok(self.open_server_stream(method, payload, metadata).await?)
    }

    async fn open_server_stream(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, StreamCallError> {
        let (mut client, path, codec, permit) = self.prepare_call(method)?;
        let req = build_tonic_request(payload, metadata)?;
        let started_at = Instant::now();
        ready(&mut client).await?;
        let response = client
            .server_streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))?;
        Ok(DynamicGrpcStream::new(response, started_at, permit))
    }

    /// Invoke a client-streaming gRPC call.
    pub async fn client_streaming<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcUnaryResponse, ProtocolError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let started = Instant::now();
        let response = self.call_client_stream(method, requests, metadata).await?;
        let latency = started.elapsed();
        let metadata = metadata_to_headers(response.metadata());
        Ok(GrpcUnaryResponse {
            message: response.into_inner(),
            metadata,
            latency,
        })
    }

    async fn call_client_stream<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<tonic::Response<DynamicMessage>, StreamCallError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let (mut client, path, codec, _permit) = self.prepare_call(method)?;
        let req = build_tonic_request(requests, metadata)?;
        ready(&mut client).await?;
        client
            .client_streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))
    }

    /// Invoke a bidirectional-streaming gRPC call.
    pub async fn bidi_streaming<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, ProtocolError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        Ok(self.open_bidi_stream(method, requests, metadata).await?)
    }

    async fn open_bidi_stream<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, StreamCallError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let (mut client, path, codec, permit) = self.prepare_call(method)?;
        let req = build_tonic_request(requests, metadata)?;
        let started_at = Instant::now();
        ready(&mut client).await?;
        let response = client
            .streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))?;
        Ok(DynamicGrpcStream::new(response, started_at, permit))
    }

    /// Apply policy gates and resolve everything needed to start a streaming call.
    #[allow(clippy::type_complexity)]
    fn prepare_call(
        &self,
        method: &str,
    ) -> Result<
        (
            Grpc<Channel>,
            PathAndQuery,
            DynamicCodec,
            Option<OwnedSemaphorePermit>,
        ),
        ProtocolError,
    > {
        self.connector.limiter().check()?;
        let permit = self.connector.acquire_in_flight_permit()?;
        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let codec = DynamicCodec::from_method(&desc);
        Ok((Grpc::new(self.channel.clone()), path, codec, permit))
    }

    /// Invoke a server-streaming call with a JSON request, draining it within `timeouts.request`.
    pub async fn server_streaming_json_outcome(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let desc = self.resolve_method(method)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        self.drain_outcome(self.open_server_stream(method, payload, metadata), options)
            .await
    }

    /// Invoke a bidirectional-streaming call with JSON requests, draining it within
    /// `timeouts.request`.
    pub async fn bidi_streaming_json_outcome(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let messages = self.encode_requests(method, requests_json)?;
        let requests = paced_stream(messages, options.send_interval);
        self.drain_outcome(self.open_bidi_stream(method, requests, metadata), options)
            .await
    }

    /// Invoke a client-streaming call with JSON requests, completing within `timeouts.request`.
    pub async fn client_streaming_json_outcome(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let messages = self.encode_requests(method, requests_json)?;
        let requests = paced_stream(messages, options.send_interval);
        let mut outcome = GrpcStreamOutcome::new()?;
        let limit = self.connector.timeouts().request;
        let started = Instant::now();
        let call = self.call_client_stream(method, requests, metadata);
        match tokio::time::timeout(limit, call).await {
            Err(_) => outcome.set_deadline_exceeded(limit),
            Ok(Err(StreamCallError::Protocol(err))) => return Err(err),
            Ok(Err(StreamCallError::Status(status))) => {
                outcome.set_status(&status, started, limit);
            }
            Ok(Ok(response)) => {
                outcome.metadata = metadata_to_headers(response.metadata());
                outcome.ttfm = Some(started.elapsed());
                outcome.message_count = 1;
                outcome.push(response.get_ref(), options.collect_messages)?;
            }
        }
        outcome.latency = started.elapsed();
        Ok(outcome)
    }

    fn encode_requests(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
    ) -> Result<Vec<DynamicMessage>, ProtocolError> {
        let input = self.resolve_method(method)?.input();
        requests_json
            .iter()
            .map(|value| json_to_dynamic_message(&input, value))
            .collect()
    }

    async fn drain_outcome(
        &self,
        open: impl Future<Output = Result<DynamicGrpcStream, StreamCallError>>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let mut outcome = GrpcStreamOutcome::new()?;
        let limit = self.connector.timeouts().request;
        let started = Instant::now();
        // `outcome` lives outside the timed future so a deadline keeps partial results.
        let drained = tokio::time::timeout(limit, async {
            let mut stream = match open.await {
                Ok(stream) => stream,
                Err(StreamCallError::Protocol(err)) => return Err(err),
                Err(StreamCallError::Status(status)) => {
                    outcome.set_status(&status, started, limit);
                    return Ok(());
                }
            };
            outcome.metadata = stream.metadata().clone();
            loop {
                match stream.next_raw().await {
                    Ok(Some(msg)) => {
                        outcome.message_count = stream.message_count();
                        if outcome.ttfm.is_none() {
                            outcome.ttfm = stream.time_to_first_message();
                        }
                        if let Some(interval) = stream.last_message_interval()
                            && outcome.inter_msg.len() < MAX_INTERVAL_SAMPLES
                        {
                            outcome.inter_msg.push(interval);
                        }
                        outcome.push(&msg, options.collect_messages)?;
                        if options
                            .max_messages
                            .is_some_and(|max| outcome.message_count >= max as u64)
                        {
                            return Ok(());
                        }
                    }
                    Ok(None) => {
                        if let Ok(Some(trailers)) = stream.inner.trailers().await {
                            outcome.metadata.extend(metadata_to_headers(&trailers));
                        }
                        return Ok(());
                    }
                    Err(status) => {
                        outcome.set_status(&status, started, limit);
                        return Ok(());
                    }
                }
            }
        })
        .await;
        match drained {
            Ok(result) => result?,
            Err(_) => outcome.set_deadline_exceeded(limit),
        }
        outcome.latency = started.elapsed();
        Ok(outcome)
    }
}

/// Streaming call failure that keeps the full [`Status`] (including trailers).
enum StreamCallError {
    Protocol(ProtocolError),
    Status(Box<Status>),
}

impl From<ProtocolError> for StreamCallError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<StreamCallError> for ProtocolError {
    fn from(err: StreamCallError) -> Self {
        match err {
            StreamCallError::Protocol(err) => err,
            StreamCallError::Status(status) => status_to_protocol_error(*status),
        }
    }
}

async fn ready(client: &mut Grpc<Channel>) -> Result<(), ProtocolError> {
    client
        .ready()
        .await
        .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))
}

fn method_path(desc: &MethodDescriptor) -> Result<PathAndQuery, ProtocolError> {
    let raw = format!("/{}/{}", desc.parent_service().full_name(), desc.name());
    raw.parse::<PathAndQuery>()
        .map_err(|e| ProtocolError::Proto(format!("invalid gRPC method path '{raw}': {e}")))
}

fn build_tonic_request<T>(
    inner: T,
    metadata: Option<&HeaderMap>,
) -> Result<Request<T>, ProtocolError> {
    let mut req = Request::new(inner);
    if let Some(headers) = metadata {
        let meta = req.metadata_mut();
        for (name, val) in headers {
            if let Ok(key) = MetadataKey::from_bytes(name.as_str().as_bytes())
                && let Ok(v) = MetadataValue::try_from(val.as_bytes())
            {
                meta.insert(key, v);
            }
        }
    }
    Ok(req)
}

fn metadata_to_headers(meta: &MetadataMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for kv in meta.iter() {
        if let tonic::metadata::KeyAndValueRef::Ascii(key, val) = kv
            && let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(key.as_str().as_bytes()),
                HeaderValue::from_bytes(val.as_bytes()),
            )
        {
            headers.insert(name, value);
        }
    }
    headers
}

fn status_to_protocol_error(status: Status) -> ProtocolError {
    ProtocolError::GrpcStatus {
        code: status.code() as i32,
        message: status.message().to_owned(),
    }
}

async fn fetch_descriptor_pool_via_reflection(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    match fetch_reflection_v1(channel.clone(), services).await {
        Ok(pool) => Ok(pool),
        Err(ProtocolError::GrpcStatus { code, .. }) if code == Code::Unimplemented as i32 => {
            fetch_reflection_v1alpha(channel, services).await
        }
        Err(err) => Err(err),
    }
}

struct ReflectionCollector {
    rounds: usize,
    total_bytes: usize,
    seen_names: HashSet<String>,
    requested_files: HashSet<String>,
    files: Vec<FileDescriptorProto>,
}

impl ReflectionCollector {
    fn new() -> Self {
        Self {
            rounds: 0,
            total_bytes: 0,
            seen_names: HashSet::new(),
            requested_files: HashSet::new(),
            files: Vec::new(),
        }
    }

    fn begin_round(&mut self) -> Result<(), ProtocolError> {
        self.rounds += 1;
        if self.rounds > MAX_REFLECTION_ROUNDS {
            return Err(ProtocolError::Proto(format!(
                "gRPC reflection exceeded maximum of {MAX_REFLECTION_ROUNDS} dependency rounds"
            )));
        }
        Ok(())
    }

    fn ingest_descriptor_bytes(&mut self, raw: &[u8]) -> Result<Vec<String>, ProtocolError> {
        // Count cumulative raw descriptor bytes BEFORE decoding and regardless of duplicate names
        // so a reflection server cannot bypass the cap via duplicate-name replay or decode CPU bombs.
        self.total_bytes = self.total_bytes.checked_add(raw.len()).ok_or_else(|| {
            ProtocolError::Proto(format!(
                "gRPC reflection descriptor payload exceeds maximum of {MAX_REFLECTION_BYTES} bytes"
            ))
        })?;
        if self.total_bytes > MAX_REFLECTION_BYTES {
            return Err(ProtocolError::Proto(format!(
                "gRPC reflection descriptor payload exceeds maximum of {MAX_REFLECTION_BYTES} bytes"
            )));
        }

        let fdp = FileDescriptorProto::decode(raw).map_err(|e| {
            ProtocolError::Proto(format!("invalid reflection FileDescriptorProto: {e}"))
        })?;
        let name = fdp.name.clone().unwrap_or_default();
        if self.seen_names.insert(name) {
            if self.files.len() >= MAX_REFLECTION_FILES {
                return Err(ProtocolError::Proto(format!(
                    "gRPC reflection exceeded maximum of {MAX_REFLECTION_FILES} descriptor files"
                )));
            }
            let mut new_deps = Vec::new();
            for dep in &fdp.dependency {
                if !self.seen_names.contains(dep) && self.requested_files.insert(dep.clone()) {
                    if self.requested_files.len() > MAX_REFLECTION_FILES {
                        return Err(ProtocolError::Proto(format!(
                            "gRPC reflection exceeded maximum of {MAX_REFLECTION_FILES} descriptor files"
                        )));
                    }
                    new_deps.push(dep.clone());
                }
            }
            self.files.push(fdp);
            return Ok(new_deps);
        }
        Ok(Vec::new())
    }

    fn finish(self) -> Result<DescriptorPool, ProtocolError> {
        let sorted = topo_sort_descriptors(self.files);
        DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: sorted })
            .map_err(|e| ProtocolError::Proto(format!("invalid reflection descriptor set: {e}")))
    }
}

fn validate_reflection_service_list(services: &[&str]) -> Result<Vec<String>, ProtocolError> {
    if services.len() > MAX_REFLECTION_FILES {
        return Err(ProtocolError::Proto(format!(
            "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
        )));
    }
    Ok(services.iter().map(|s| (*s).to_owned()).collect())
}

async fn fetch_reflection_v1(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    let mut client = V1ReflectionClient::new(channel);

    let target_services: Vec<String> = if services.is_empty() {
        let req = futures_util::stream::iter([V1ReflectionRequest {
            host: String::new(),
            message_request: Some(V1MessageRequest::ListServices(String::new())),
        }]);
        let mut resp = client
            .server_reflection_info(req)
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();
        let mut seen_services = HashSet::new();
        let mut names = Vec::new();
        let mut total_listed = 0usize;
        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1MessageResponse::ListServicesResponse(list)) => {
                    for svc in list.service {
                        if !svc.name.starts_with("grpc.reflection.") {
                            total_listed += 1;
                            if total_listed > MAX_REFLECTION_FILES * 4 {
                                return Err(ProtocolError::Proto(format!(
                                    "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                )));
                            }
                            if seen_services.insert(svc.name.clone()) {
                                if names.len() >= MAX_REFLECTION_FILES {
                                    return Err(ProtocolError::Proto(format!(
                                        "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                    )));
                                }
                                names.push(svc.name);
                            }
                        }
                    }
                }
                Some(V1MessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
        names
    } else {
        validate_reflection_service_list(services)?
    };

    let mut collector = ReflectionCollector::new();
    let mut pending_reqs: Vec<V1ReflectionRequest> = target_services
        .into_iter()
        .map(|sym| V1ReflectionRequest {
            host: String::new(),
            message_request: Some(V1MessageRequest::FileContainingSymbol(sym)),
        })
        .collect();

    while !pending_reqs.is_empty() {
        collector.begin_round()?;
        let mut resp = client
            .server_reflection_info(futures_util::stream::iter(std::mem::take(
                &mut pending_reqs,
            )))
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();

        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1MessageResponse::FileDescriptorResponse(fd_resp)) => {
                    for raw in fd_resp.file_descriptor_proto {
                        for dep in collector.ingest_descriptor_bytes(raw.as_slice())? {
                            pending_reqs.push(V1ReflectionRequest {
                                host: String::new(),
                                message_request: Some(V1MessageRequest::FileByFilename(dep)),
                            });
                        }
                    }
                }
                Some(V1MessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
    }

    collector.finish()
}

async fn fetch_reflection_v1alpha(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    let mut client = V1AlphaReflectionClient::new(channel);

    let target_services: Vec<String> = if services.is_empty() {
        let req = futures_util::stream::iter([V1AlphaReflectionRequest {
            host: String::new(),
            message_request: Some(V1AlphaMessageRequest::ListServices(String::new())),
        }]);
        let mut resp = client
            .server_reflection_info(req)
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();
        let mut seen_services = HashSet::new();
        let mut names = Vec::new();
        let mut total_listed = 0usize;
        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1AlphaMessageResponse::ListServicesResponse(list)) => {
                    for svc in list.service {
                        if !svc.name.starts_with("grpc.reflection.") {
                            total_listed += 1;
                            if total_listed > MAX_REFLECTION_FILES * 4 {
                                return Err(ProtocolError::Proto(format!(
                                    "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                )));
                            }
                            if seen_services.insert(svc.name.clone()) {
                                if names.len() >= MAX_REFLECTION_FILES {
                                    return Err(ProtocolError::Proto(format!(
                                        "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                    )));
                                }
                                names.push(svc.name);
                            }
                        }
                    }
                }
                Some(V1AlphaMessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
        names
    } else {
        validate_reflection_service_list(services)?
    };

    let mut collector = ReflectionCollector::new();
    let mut pending_reqs: Vec<V1AlphaReflectionRequest> = target_services
        .into_iter()
        .map(|sym| V1AlphaReflectionRequest {
            host: String::new(),
            message_request: Some(V1AlphaMessageRequest::FileContainingSymbol(sym)),
        })
        .collect();

    while !pending_reqs.is_empty() {
        collector.begin_round()?;
        let mut resp = client
            .server_reflection_info(futures_util::stream::iter(std::mem::take(
                &mut pending_reqs,
            )))
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();

        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1AlphaMessageResponse::FileDescriptorResponse(fd_resp)) => {
                    for raw in fd_resp.file_descriptor_proto {
                        for dep in collector.ingest_descriptor_bytes(raw.as_slice())? {
                            pending_reqs.push(V1AlphaReflectionRequest {
                                host: String::new(),
                                message_request: Some(V1AlphaMessageRequest::FileByFilename(dep)),
                            });
                        }
                    }
                }
                Some(V1AlphaMessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
    }

    collector.finish()
}

fn topo_sort_descriptors(files: Vec<FileDescriptorProto>) -> Vec<FileDescriptorProto> {
    fn visit(
        name: &str,
        by_name: &mut HashMap<String, FileDescriptorProto>,
        visiting: &mut HashSet<String>,
        out: &mut Vec<FileDescriptorProto>,
    ) {
        if !visiting.insert(name.to_owned()) {
            return;
        }
        let deps = by_name
            .get(name)
            .map(|f| f.dependency.clone())
            .unwrap_or_default();
        for dep in deps {
            if by_name.contains_key(&dep) {
                visit(&dep, by_name, visiting, out);
            }
        }
        if let Some(fdp) = by_name.remove(name) {
            out.push(fdp);
        }
    }

    let names: Vec<String> = files
        .iter()
        .map(|f| f.name.clone().unwrap_or_default())
        .collect();
    let mut by_name: HashMap<String, FileDescriptorProto> = files
        .into_iter()
        .map(|f| (f.name.clone().unwrap_or_default(), f))
        .collect();
    let mut visiting = HashSet::new();
    let mut out = Vec::with_capacity(by_name.len());
    for name in names {
        if by_name.contains_key(&name) {
            visit(&name, &mut by_name, &mut visiting, &mut out);
        }
    }
    out
}

/// Configuration for a dynamic gRPC unary load scenario.
#[derive(Debug, Clone)]
pub struct GrpcConfig {
    pub uri: Uri,
    pub method: String,
    pub payload_json: serde_json::Value,
    pub metadata: HeaderMap,
    pub connections: usize,
    pub calls_per_connection: usize,
    pub scenario: String,
    pub step: String,
}

impl GrpcConfig {
    /// Create a default [`GrpcConfig`] targeting `uri` and `method` with a JSON payload.
    #[must_use]
    pub fn new(uri: Uri, method: impl Into<String>, payload_json: serde_json::Value) -> Self {
        Self {
            uri,
            method: method.into(),
            payload_json,
            metadata: HeaderMap::new(),
            connections: 1,
            calls_per_connection: 1,
            scenario: "grpc".to_owned(),
            step: "grpc".to_owned(),
        }
    }
}

/// Summary of a dynamic gRPC scenario run.
#[derive(Debug)]
pub struct GrpcRunSummary {
    pub connections_opened: usize,
    pub calls_attempted: u64,
    pub calls_succeeded: u64,
    pub calls_failed: u64,
    pub latency_us: Histogram<u64>,
    pub aggregator: HistogramAggregator,
    pub elapsed: Duration,
}

/// Run a concurrent dynamic gRPC unary scenario through [`ProtocolConnector`],
/// recording per-RPC latency into `Histogram<u64>`.
pub async fn run_grpc_scenario(
    connector: Arc<ProtocolConnector>,
    pool: DescriptorPool,
    config: &GrpcConfig,
) -> Result<GrpcRunSummary, ProtocolError> {
    let run_start = Instant::now();
    let (tx, rx) = mpsc::channel::<MetricsFlushPayload>(config.connections.max(1) * 4);
    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let metric_key = MetricKey {
        scenario: config.scenario.clone(),
        step: config.step.clone(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };

    let mut handles = Vec::with_capacity(config.connections);
    for worker_idx in 0..config.connections {
        let connector = Arc::clone(&connector);
        let pool = pool.clone();
        let uri = config.uri.clone();
        let method = config.method.clone();
        let payload_json = config.payload_json.clone();
        let metadata = config.metadata.clone();
        let calls = config.calls_per_connection;
        let metric_key = metric_key.clone();
        let tx = tx.clone();

        handles.push(tokio::spawn(async move {
            let client =
                DynamicGrpcClient::connect(connector, &uri, pool, worker_idx as u64).await?;
            let mut latency_shard = LatencyShard::new()?;
            let mut worker_buf = WorkerMetricsBuffer::new();
            let mut succeeded = 0_u64;
            let mut failed = 0_u64;

            for _ in 0..calls {
                match client
                    .unary_json(&method, &payload_json, Some(&metadata))
                    .await
                {
                    Ok((_resp, _hdrs, latency)) => {
                        succeeded += 1;
                        let us = u64::try_from(latency.as_micros().max(1)).unwrap_or(u64::MAX);
                        latency_shard.record_us(us);
                        let _ = worker_buf.record_latency(stamp, metric_key.clone(), us);
                    }
                    Err(_) => {
                        failed += 1;
                    }
                }
            }

            worker_buf.record_counters(
                stamp,
                CounterDelta {
                    http_reqs_total: succeeded + failed,
                    retries_total: 0,
                    http_req_failed: failed,
                    policy_throttled_total: 0,
                },
            );
            let _ = worker_buf.flush_to(&tx).await;

            Ok::<(u64, u64, LatencyShard), ProtocolError>((succeeded, failed, latency_shard))
        }));
    }
    drop(tx);

    let mut connections_opened = 0usize;
    let mut calls_succeeded = 0_u64;
    let mut calls_failed = 0_u64;
    let mut latency_us = new_u64_aggregate()?;
    for handle in handles {
        let res = handle
            .await
            .map_err(|e| ProtocolError::Grpc(format!("gRPC worker task panicked: {e}")))??;
        connections_opened += 1;
        calls_succeeded += res.0;
        calls_failed += res.1;
        merge_u32_into_u64(&mut latency_us, res.2.histogram())?;
    }

    let aggregator = collect_from_channel(rx).await?;

    Ok(GrpcRunSummary {
        connections_opened,
        calls_attempted: calls_succeeded + calls_failed,
        calls_succeeded,
        calls_failed,
        latency_us,
        aggregator,
        elapsed: run_start.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn merged_descriptor_sets_reject_same_name_with_different_contents() {
        let set = |src: &str| {
            encode_descriptor_pool(
                &load_descriptor_pool_from_proto_source("api.proto", src).unwrap(),
            )
        };
        let a = set("syntax = \"proto3\"; package a; message M {}");
        let b = set("syntax = \"proto3\"; package b; message M {}");
        let err = merge_descriptor_sets(&[a.clone(), b]).unwrap_err();
        assert!(err.to_string().contains("'api.proto' differs"), "{err}");

        let merged = merge_descriptor_sets(&[a.clone(), a.clone()]).unwrap();
        assert!(load_descriptor_pool_from_bytes(&merged).is_ok());
        let other = encode_descriptor_pool(
            &load_descriptor_pool_from_proto_source(
                "other.proto",
                "syntax = \"proto3\"; package o; message N {}",
            )
            .unwrap(),
        );
        let union =
            load_descriptor_pool_from_bytes(&merge_descriptor_sets(&[a, other]).unwrap()).unwrap();
        assert!(union.get_message_by_name("a.M").is_some());
        assert!(union.get_message_by_name("o.N").is_some());
    }

    use super::*;

    #[test]
    fn grpc_code_maps_to_expected_status_class() {
        assert_eq!(grpc_code_to_status_class(0), StatusClass::Success2xx);
        for client_code in [3, 5, 6, 7, 9, 11, 16] {
            assert_eq!(
                grpc_code_to_status_class(client_code),
                StatusClass::ClientError4xx,
                "code {client_code} should map to ClientError4xx"
            );
        }
        for server_code in [1, 2, 4, 8, 10, 12, 13, 14, 15, 99] {
            assert_eq!(
                grpc_code_to_status_class(server_code),
                StatusClass::ServerError5xx,
                "code {server_code} should map to ServerError5xx"
            );
        }
    }

    #[test]
    fn load_descriptor_pool_from_proto_files_and_cap_handles_support_imports() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_proto_cap_test_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test proto dir");

        let common_proto = dir.join("common.proto");
        let orders_proto = dir.join("orders.proto");
        std::fs::write(
            &common_proto,
            r#"
syntax = "proto3";
package common.v1;
message Meta { string request_id = 1; }
"#,
        )
        .unwrap();
        std::fs::write(
            &orders_proto,
            r#"
syntax = "proto3";
package orders.v1;
import "google/protobuf/empty.proto";
import "common.proto";
message CreateOrderRequest { common.v1.Meta meta = 1; }
service OrderService {
  rpc CreateOrder (CreateOrderRequest) returns (google.protobuf.Empty);
}
"#,
        )
        .unwrap();

        // Empty include_paths should still succeed by falling back to parent directories.
        let pool_empty_inc =
            load_descriptor_pool_from_proto_files(&[&orders_proto], &[] as &[&Path])
                .expect("empty include_paths should fall back to parent dir");
        resolve_method_in_pool(&pool_empty_inc, "orders.v1.OrderService/CreateOrder")
            .expect("resolve method");

        // Explicit include_paths works too.
        let pool_with_inc = load_descriptor_pool_from_proto_files(&[&orders_proto], &[&dir])
            .expect("explicit include_paths");
        resolve_method_in_pool(&pool_with_inc, "/orders.v1.OrderService/CreateOrder")
            .expect("resolve method with leading slash");

        // cap_std handle compilation (zero std::fs calls inside loader).
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(&dir, cap_std::ambient_authority()).unwrap();
        let cap_file = cap_dir.open("orders.proto").unwrap();
        let inc_dir = cap_dir.try_clone().unwrap();
        let cap_pool =
            load_descriptor_pool_from_cap_handles(&[("./orders.proto", cap_file)], &[inc_dir])
                .expect("cap_std handle loading with imports");
        resolve_method_in_pool(&cap_pool, "orders.v1.OrderService/CreateOrder")
            .expect("resolve method from cap_std pool");

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "loadbench_grpc_{tag}_{}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_descriptor_set_file_rejects_oversized_and_non_regular_files() {
        assert_eq!(MAX_DESCRIPTOR_BYTES, 16 * 1024 * 1024);
        let guard = TempDirGuard::new("desc_cap");

        // 1. Valid regular file succeeds.
        let valid_bytes = encode_descriptor_pool(
            &load_descriptor_pool_from_proto_source(
                "valid.proto",
                "syntax = \"proto3\"; package valid; message M {}",
            )
            .unwrap(),
        );
        let valid_path = guard.0.join("valid.binpb");
        std::fs::write(&valid_path, &valid_bytes).unwrap();
        let read_back = read_descriptor_set_file(&valid_path).expect("valid descriptor_set ok");
        assert_eq!(read_back, valid_bytes);

        // 2. Sparse oversized file (> MAX_DESCRIPTOR_BYTES) is rejected without reading into OOM.
        let huge_path = guard.0.join("huge.binpb");
        let huge_file = std::fs::File::create(&huge_path).unwrap();
        huge_file
            .set_len((MAX_DESCRIPTOR_BYTES as u64) + 1)
            .unwrap();
        let err = read_descriptor_set_file(&huge_path).expect_err("oversized descriptor_set fails");
        assert!(
            matches!(&err, ProtocolError::Proto(msg) if msg.contains("16777216") && msg.contains("exceeds maximum allowed size")),
            "unexpected oversized error: {err:?}"
        );

        // 3. Directory path is rejected as non-regular file.
        let dir_err = read_descriptor_set_file(&guard.0).expect_err("directory must fail");
        assert!(
            matches!(&dir_err, ProtocolError::Proto(msg) if msg.contains("not a regular file")),
            "unexpected directory error: {dir_err:?}"
        );
    }
}
