use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{Stream, StreamExt};
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use prost::Message as ProstMessage;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use tokio::sync::OwnedSemaphorePermit;
use tonic::client::Grpc;
use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status, Streaming};

use super::codec::{DynamicCodec, dynamic_message_to_json, json_to_dynamic_message};
use super::connector::{PinnedGrpcConnector, normalize_grpc_uri};
use super::descriptors::resolve_method_in_pool;
use super::reflection::fetch_descriptor_pool_via_reflection;
use crate::metrics::StatusClass;
use crate::protocols::{ProtocolConnector, ProtocolError};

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
    // allow-public-api: used by grpc_integration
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

pub(super) fn status_to_protocol_error(status: Status) -> ProtocolError {
    ProtocolError::GrpcStatus {
        code: status.code() as i32,
        message: status.message().to_owned(),
    }
}
