use std::time::{Duration, Instant};

use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue};
use prost::Message as ProstMessage;
use prost_reflect::DynamicMessage;
use tokio::sync::OwnedSemaphorePermit;
use tonic::metadata::MetadataMap;
use tonic::{Code, Status, Streaming};

use super::super::codec::dynamic_message_to_json;
use crate::metrics::StatusClass;
use crate::protocols::ProtocolError;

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
    pub(super) inner: Streaming<DynamicMessage>,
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
    pub(super) fn new(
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

    pub(super) async fn next_raw(&mut self) -> Result<Option<DynamicMessage>, Box<Status>> {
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
    pub(super) fn new() -> Result<Self, ProtocolError> {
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

    pub(super) fn set_status(&mut self, status: &Status, started: Instant, limit: Duration) {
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

    pub(super) fn set_deadline_exceeded(&mut self, limit: Duration) {
        self.status_code = Code::DeadlineExceeded as i32;
        self.status_message = format!("stream exceeded timeouts.request ({limit:?})");
    }

    pub(super) fn push(
        &mut self,
        msg: &DynamicMessage,
        collect: bool,
    ) -> Result<(), ProtocolError> {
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
pub(super) fn paced_stream(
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

/// Streaming call failure that keeps the full [`Status`] (including trailers).
pub(super) enum StreamCallError {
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

pub(super) fn metadata_to_headers(meta: &MetadataMap) -> HeaderMap {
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

pub(in crate::protocols::grpc) fn status_to_protocol_error(status: Status) -> ProtocolError {
    ProtocolError::GrpcStatus {
        code: status.code() as i32,
        message: status.message().to_owned(),
    }
}
