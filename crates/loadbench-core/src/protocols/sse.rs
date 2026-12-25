//! Zero-copy General SSE framer over `hyper` (`Accept-Encoding: identity`)
//! timestamping events at `poll_frame()` arrival for TTFE, inter-event latency,
//! event throughput, and stream completion.

use std::future::poll_fn;
use std::pin::Pin;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use hdrhistogram::Histogram;
use http::header::{ACCEPT, ACCEPT_ENCODING, HOST};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Body;
use hyper::client::conn::{http1, http2};
use tokio::sync::mpsc;

use super::{ProtocolConnector, ProtocolError};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, WorkerMetricsBuffer, collect_from_channel, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::transport::pool::{TokioExecutor, TokioIo};
use crate::transport::{HandshakeTimings, TimeoutPhase};

/// Maximum retained SSE events per [`SseStreamSummary`] when `collect_events` is enabled.
pub const MAX_RETAINED_SSE_EVENTS: usize = 1_024;
/// Maximum retained SSE payload bytes per [`SseStreamSummary`] when `collect_events` is enabled.
pub const MAX_RETAINED_SSE_BYTES: usize = 16 * 1024 * 1024;

/// Default cap on one SSE event: a buffered partial line plus the event's accumulated `data:`
/// parts (review round 2). A server that streams a larger event (or never terminates one) makes
/// [`SseFramer::overflowed`] true and the stream fails instead of growing memory per VU. Plain
/// SSE steps keep a generous cap (equal to [`MAX_RETAINED_SSE_BYTES`]); LLM streams use the
/// tighter [`SseObserver::max_event_bytes`] of their observer.
pub const MAX_SSE_EVENT_BYTES: usize = MAX_RETAINED_SSE_BYTES;

/// A single parsed Server-Sent Event with its exact `poll_frame()` arrival timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<Bytes>,
    pub data: Bytes,
    pub id: Option<Bytes>,
    pub retry_ms: Option<u64>,
    pub arrival: Instant,
}

/// Incremental, zero-copy WHATWG Server-Sent Events framer.
///
/// Scans `bytes::Bytes` chunks using `Bytes::slice` without allocating per-line `String`s
/// when fields fit within a single chunk. Only boundary-crossing partial lines/events are
/// buffered in `BytesMut`.
#[derive(Debug)]
pub struct SseFramer {
    buf: BytesMut,
    /// Number of leading bytes in `buf` already scanned for line terminators.
    scan_offset: usize,
    current_event: Option<Bytes>,
    current_data_parts: Vec<Bytes>,
    current_id: Option<Bytes>,
    current_retry_ms: Option<u64>,
    has_fields: bool,
    last_event_id: Option<Bytes>,
    /// Bytes of `current_data_parts` (plus separators) of the event being assembled.
    current_data_bytes: usize,
    /// Cap on one event (partial line + data parts); see [`MAX_SSE_EVENT_BYTES`].
    max_event_bytes: usize,
    /// Set once an event exceeded `max_event_bytes`; no further events are produced.
    overflowed: bool,
}

impl Default for SseFramer {
    fn default() -> Self {
        Self::with_max_event_bytes(MAX_SSE_EVENT_BYTES)
    }
}

impl SseFramer {
    /// Create a new empty [`SseFramer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a framer whose events (partial line + accumulated `data:` parts) are capped at
    /// `max_event_bytes`.
    #[must_use]
    pub fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            scan_offset: 0,
            current_event: None,
            current_data_parts: Vec::new(),
            current_id: None,
            current_retry_ms: None,
            has_fields: false,
            last_event_id: None,
            current_data_bytes: 0,
            max_event_bytes,
            overflowed: false,
        }
    }

    /// `true` once an event (or an unterminated line) exceeded the framer's event size cap.
    /// The caller must fail the stream; the framer discards its buffered state and produces no
    /// further events.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The event size cap of this framer.
    #[must_use]
    pub const fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Check the pending (partial line + data parts) size; on overflow drop all buffered state.
    fn check_overflow(&mut self) -> bool {
        if !self.overflowed
            && self.buf.len().saturating_add(self.current_data_bytes) > self.max_event_bytes
        {
            self.trip_overflow();
        }
        self.overflowed
    }

    fn trip_overflow(&mut self) {
        self.overflowed = true;
        self.buf = BytesMut::new();
        self.scan_offset = 0;
        self.current_data_parts = Vec::new();
        self.current_data_bytes = 0;
        self.current_event = None;
        self.current_id = None;
        self.has_fields = false;
    }

    /// Return the most recent `id:` value observed across events.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&Bytes> {
        self.last_event_id.as_ref()
    }

    /// Feed a `Bytes` chunk received at `arrival` (`Instant::now()` from `poll_frame()`)
    /// and return all complete [`SseEvent`]s parsed from it.
    pub fn push_chunk(&mut self, chunk: Bytes, arrival: Instant) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if chunk.is_empty() || self.overflowed {
            return events;
        }

        // Fast zero-copy path when no partial line is buffered: slice directly from `chunk`.
        if self.buf.is_empty() {
            let mut pos = 0usize;
            while let Ok((line_end, next_pos)) = find_line_end_from(&chunk, pos) {
                let line = chunk.slice(pos..line_end);
                if let Some(ev) = self.process_line(line, arrival) {
                    events.push(ev);
                }
                if self.check_overflow() {
                    return events;
                }
                pos = next_pos;
            }
            if pos < chunk.len() {
                if chunk.len() - pos > self.max_event_bytes {
                    // Never buffer an oversized partial line.
                    self.trip_overflow();
                    return events;
                }
                self.buf.extend_from_slice(&chunk[pos..]);
                self.scan_offset = if chunk.last() == Some(&b'\r') {
                    self.buf.len() - 1
                } else {
                    self.buf.len()
                };
                self.check_overflow();
            }
            return events;
        }

        // Boundary path: append to `buf`, scan only the unscanned suffix from `scan_offset`,
        // and freeze complete lines as zero-copy `Bytes` slices.
        self.buf.extend_from_slice(&chunk);
        loop {
            match find_line_end_from(&self.buf, self.scan_offset) {
                Ok((line_end, next_pos)) => {
                    let line_buf = self.buf.split_to(next_pos);
                    self.scan_offset = 0;
                    let line = line_buf.freeze().slice(..line_end);
                    if let Some(ev) = self.process_line(line, arrival) {
                        events.push(ev);
                    }
                    if self.check_overflow() {
                        return events;
                    }
                }
                Err(next_scan) => {
                    self.scan_offset = next_scan;
                    break;
                }
            }
        }
        self.check_overflow();

        events
    }

    /// Flush any trailing buffered line at EOF and dispatch a pending event if present.
    pub fn finish(&mut self, arrival: Instant) -> Option<SseEvent> {
        if self.overflowed {
            return None;
        }
        if !self.buf.is_empty() {
            self.scan_offset = 0;
            let rem = self.buf.split().freeze();
            if let Some(ev) = self.process_line(rem, arrival) {
                return Some(ev);
            }
        }
        self.dispatch_event(arrival)
    }

    fn process_line(&mut self, line: Bytes, arrival: Instant) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch_event(arrival);
        }
        // Comment line starting with ':'
        if line[0] == b':' {
            return None;
        }

        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let field = line.slice(..colon);
                let mut val_start = colon + 1;
                if val_start < line.len() && line[val_start] == b' ' {
                    val_start += 1;
                }
                (field, line.slice(val_start..))
            }
            None => (line, Bytes::new()),
        };

        match field.as_ref() {
            b"event" => {
                self.current_event = Some(value);
                self.has_fields = true;
            }
            b"data" => {
                self.current_data_bytes = self
                    .current_data_bytes
                    .saturating_add(value.len())
                    .saturating_add(usize::from(!self.current_data_parts.is_empty()));
                self.current_data_parts.push(value);
                self.has_fields = true;
            }
            b"id" => {
                if !value.contains(&0u8) {
                    self.current_id = Some(value.clone());
                    self.last_event_id = Some(value);
                }
                self.has_fields = true;
            }
            b"retry" => {
                if let Ok(s) = std::str::from_utf8(&value)
                    && let Ok(ms) = s.parse::<u64>()
                {
                    self.current_retry_ms = Some(ms);
                }
                self.has_fields = true;
            }
            _ => {}
        }

        None
    }

    fn dispatch_event(&mut self, arrival: Instant) -> Option<SseEvent> {
        if !self.has_fields && self.current_data_parts.is_empty() {
            return None;
        }

        let data = match self.current_data_parts.len() {
            0 => Bytes::new(),
            1 => self.current_data_parts.pop().expect("len == 1"),
            _ => {
                let total_len: usize = self
                    .current_data_parts
                    .iter()
                    .map(Bytes::len)
                    .sum::<usize>()
                    + self.current_data_parts.len()
                    - 1;
                let mut joined = BytesMut::with_capacity(total_len);
                for (i, part) in self.current_data_parts.drain(..).enumerate() {
                    if i > 0 {
                        joined.put_u8(b'\n');
                    }
                    joined.extend_from_slice(&part);
                }
                joined.freeze()
            }
        };

        let event = self.current_event.take();
        let id = self.current_id.take();
        let retry_ms = self.current_retry_ms.take();
        self.has_fields = false;
        self.current_data_bytes = 0;

        Some(SseEvent {
            event,
            data,
            id,
            retry_ms,
            arrival,
        })
    }
}

/// Find the end of the next line (`\r\n`, `\n`, or `\r`) starting at `start`.
/// Returns `Ok((line_len_without_eol, next_pos_after_eol))`, or `Err(next_scan_offset)`
/// when no complete terminator is available yet.
fn find_line_end_from(bytes: &[u8], start: usize) -> Result<(usize, usize), usize> {
    if start >= bytes.len() {
        return Err(bytes.len());
    }
    if let Some(rel) = bytes[start..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
    {
        let i = start + rel;
        if bytes[i] == b'\n' {
            return Ok((i, i + 1));
        }
        if i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                return Ok((i, i + 2));
            }
            return Ok((i, i + 1));
        }
        // Wait for potential `\n` if `\r` is the very last byte in the buffer.
        return Err(i);
    }
    Err(bytes.len())
}

/// Configuration for executing an SSE stream over `hyper`.
#[derive(Debug, Clone)]
pub struct SseConfig {
    pub uri: Uri,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
    pub max_events: Option<usize>,
    pub collect_events: bool,
    /// GraphQL-over-SSE: an `event: complete` ends the stream and is not counted as an event.
    pub graphql: bool,
    pub scenario: String,
    pub step: String,
}

impl SseConfig {
    fn is_graphql_complete(&self, event: &SseEvent) -> bool {
        self.graphql && event.event.as_deref() == Some(b"complete".as_slice())
    }

    /// Create a default `GET` SSE stream config targeting `uri`.
    #[must_use]
    pub fn new(uri: Uri) -> Self {
        Self {
            uri,
            method: Method::GET,
            headers: HeaderMap::new(),
            body: None,
            max_events: None,
            collect_events: true,
            graphql: false,
            scenario: "sse".to_owned(),
            step: "sse".to_owned(),
        }
    }
}

/// Summary and latency histograms (`Histogram<u32>` shards & `Histogram<u64>` aggregates)
/// for an SSE stream execution.
#[derive(Debug)]
pub struct SseStreamSummary {
    pub status: StatusCode,
    pub response_headers: HeaderMap,
    pub raw_error_body: Option<Bytes>,
    pub handshake: HandshakeTimings,
    pub events_total: u64,
    pub bytes_received: u64,
    pub ttfe: Option<Duration>,
    pub stream_duration: Duration,
    pub events_per_sec: f64,
    pub completed_cleanly: bool,
    pub last_event_id: Option<Bytes>,
    pub ttfe_shard: LatencyShard,
    pub inter_event_shard: LatencyShard,
    pub ttfe_u64: Histogram<u64>,
    pub inter_event_u64: Histogram<u64>,
    pub aggregator: HistogramAggregator,
    pub events: Vec<SseEvent>,
}

/// Callbacks invoked inline by [`run_sse_stream_observed`] while a stream is read.
///
/// Unlike [`SseStreamSummary::events`] (bounded by `collect_events` retention caps), an observer
/// sees **every** event with its exact `poll_frame()` arrival instant, and keeps whatever it
/// collected even if the stream later fails or times out.
pub trait SseObserver {
    /// Response headers arrived. `request_start` is the origin used for `ttfe`.
    fn on_headers(&mut self, _status: StatusCode, _headers: &HeaderMap, _request_start: Instant) {}
    /// One complete SSE event was framed (GraphQL `complete` sentinels are not delivered).
    fn on_event(&mut self, _event: &SseEvent) {}
    /// The response stream ended cleanly (end of body, `max_events` reached, or a GraphQL
    /// `complete`). `at` is taken immediately after the final `poll_frame()`. Not called when the
    /// stream fails or times out.
    fn on_stream_end(&mut self, _at: Instant) {}
    /// Cap on one framed SSE event for this stream (see [`MAX_SSE_EVENT_BYTES`]); exceeding it
    /// fails the stream with [`ProtocolError::Sse`].
    fn max_event_bytes(&self) -> usize {
        MAX_SSE_EVENT_BYTES
    }
}

struct NoopObserver;
impl SseObserver for NoopObserver {}

/// Dial `config.uri` through `connector` (SSRF-pinned, `EffectivePolicy`-enforced),
/// send the HTTP request with `Accept-Encoding: identity`, and frame SSE events at
/// `poll_frame()` arrival.
pub async fn run_sse_stream(
    connector: &ProtocolConnector,
    config: &SseConfig,
    vu_id: u64,
) -> Result<SseStreamSummary, ProtocolError> {
    run_sse_stream_observed(connector, config, vu_id, &mut NoopObserver).await
}

/// [`run_sse_stream`] that also feeds `observer` (used by the LLM execution choke point).
pub async fn run_sse_stream_observed(
    connector: &ProtocolConnector,
    config: &SseConfig,
    vu_id: u64,
    observer: &mut (dyn SseObserver + Send),
) -> Result<SseStreamSummary, ProtocolError> {
    let dial = connector
        .dial_pinned(&config.uri, ("http", "https"), vu_id, true)
        .await?;
    let _permit = dial._in_flight_permit;
    let handshake = dial.handshake;

    let authority = config
        .uri
        .authority()
        .ok_or_else(|| ProtocolError::InvalidUri(config.uri.to_string()))?
        .as_str()
        .to_owned();
    let path_and_query = config
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut headers = config.headers.clone();
    if !headers.contains_key(HOST)
        && let Ok(val) = HeaderValue::from_str(&authority)
    {
        headers.insert(HOST, val);
    }
    headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
    // Enforce identity encoding so frames are never compressed and can be sliced zero-copy.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let mut builder = Request::builder()
        .method(config.method.clone())
        .uri(path_and_query);
    for (name, val) in &headers {
        builder = builder.header(name, val);
    }
    let body_bytes = config.body.clone().unwrap_or_default();
    let hyper_req = builder
        .body(Full::new(body_bytes))
        .map_err(|e| ProtocolError::Http(e.to_string()))?;

    let stream_timeout = connector.timeouts().request;
    let request_start = Instant::now();
    let deadline = tokio::time::Instant::from_std(request_start + stream_timeout);

    let send_fut = async {
        if dial.negotiated_h2 {
            let (mut sender, conn) = http2::Builder::new(TokioExecutor)
                .handshake(TokioIo::new(dial.stream))
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .ready()
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            sender
                .send_request(hyper_req)
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(dial.stream))
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .ready()
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            sender
                .send_request(hyper_req)
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))
        }
    };

    let resp = match tokio::time::timeout_at(deadline, send_fut).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: request_start.elapsed().min(stream_timeout),
            });
        }
    };

    let (parts, mut incoming) = resp.into_parts();
    let status = parts.status;
    let response_headers = parts.headers;
    observer.on_headers(status, &response_headers, request_start);

    let mut framer = SseFramer::with_max_event_bytes(observer.max_event_bytes());
    let mut ttfe_shard = LatencyShard::new()?;
    let mut inter_event_shard = LatencyShard::new()?;
    let mut ttfe_u64 = new_u64_aggregate()?;
    let mut inter_event_u64 = new_u64_aggregate()?;

    let mut worker_buf = WorkerMetricsBuffer::new();
    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let ttfe_key = MetricKey {
        scenario: config.scenario.clone(),
        step: format!("{}:ttfe", config.step),
        status_class: StatusClass::from_status(Some(status.as_u16())),
        phase_id: None,
    };
    let inter_key = MetricKey {
        scenario: config.scenario.clone(),
        step: format!("{}:inter_event", config.step),
        status_class: StatusClass::from_status(Some(status.as_u16())),
        phase_id: None,
    };

    let mut events_total = 0u64;
    let mut bytes_received = 0u64;
    let mut ttfe: Option<Duration> = None;
    let mut prev_event_arrival: Option<Instant> = None;
    let mut collected_events = Vec::new();
    let mut retained_bytes = 0usize;
    let mut error_body_buf = BytesMut::new();
    const MAX_SSE_ERROR_BODY_BYTES: usize = 4096;

    let retain_event = |ev: SseEvent, collected: &mut Vec<SseEvent>, retained: &mut usize| {
        if !config.collect_events || collected.len() >= MAX_RETAINED_SSE_EVENTS {
            return;
        }
        let ev_bytes = ev.data.len()
            + ev.event.as_ref().map_or(0, Bytes::len)
            + ev.id.as_ref().map_or(0, Bytes::len);
        if retained.saturating_add(ev_bytes) <= MAX_RETAINED_SSE_BYTES {
            *retained += ev_bytes;
            collected.push(ev);
        }
    };

    let read_fut = async {
        loop {
            let polled = poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)).await;
            let arrival = Instant::now();

            match polled {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        bytes_received = bytes_received.saturating_add(data.len() as u64);
                        if !status.is_success() && error_body_buf.len() < MAX_SSE_ERROR_BODY_BYTES {
                            let remaining = MAX_SSE_ERROR_BODY_BYTES - error_body_buf.len();
                            let take = data.len().min(remaining);
                            error_body_buf.extend_from_slice(&data[..take]);
                        }
                        let parsed = framer.push_chunk(data, arrival);
                        let overflowed = framer.overflowed();
                        for ev in parsed {
                            if config.is_graphql_complete(&ev) {
                                return Ok(());
                            }
                            observer.on_event(&ev);
                            record_sse_event(
                                &ev,
                                request_start,
                                &mut ttfe,
                                &mut prev_event_arrival,
                                &mut ttfe_shard,
                                &mut inter_event_shard,
                                &mut worker_buf,
                                stamp,
                                &ttfe_key,
                                &inter_key,
                            )?;
                            events_total = events_total.saturating_add(1);
                            retain_event(ev, &mut collected_events, &mut retained_bytes);
                            if let Some(max) = config.max_events
                                && events_total >= max as u64
                            {
                                return Ok::<(), ProtocolError>(());
                            }
                        }
                        if overflowed {
                            return Err(ProtocolError::Sse(format!(
                                "SSE event exceeds {} bytes (unterminated or oversized event)",
                                framer.max_event_bytes()
                            )));
                        }
                    }
                }
                Some(Err(e)) => {
                    return Err(ProtocolError::Http(e.to_string()));
                }
                None => {
                    if let Some(ev) = framer
                        .finish(arrival)
                        .filter(|ev| !config.is_graphql_complete(ev))
                    {
                        observer.on_event(&ev);
                        record_sse_event(
                            &ev,
                            request_start,
                            &mut ttfe,
                            &mut prev_event_arrival,
                            &mut ttfe_shard,
                            &mut inter_event_shard,
                            &mut worker_buf,
                            stamp,
                            &ttfe_key,
                            &inter_key,
                        )?;
                        events_total = events_total.saturating_add(1);
                        retain_event(ev, &mut collected_events, &mut retained_bytes);
                    }
                    return Ok(());
                }
            }
        }
    };

    match tokio::time::timeout_at(deadline, read_fut).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: request_start.elapsed().min(stream_timeout),
            });
        }
    }
    observer.on_stream_end(Instant::now());
    let completed_cleanly = true;
    let raw_error_body =
        (!status.is_success() && !error_body_buf.is_empty()).then(|| error_body_buf.freeze());

    let stream_duration = request_start.elapsed();
    let secs = stream_duration.as_secs_f64();
    let events_per_sec = if secs > 0.0 {
        events_total as f64 / secs
    } else {
        0.0
    };

    crate::metrics::histogram::merge_u32_into_u64(&mut ttfe_u64, ttfe_shard.histogram())?;
    crate::metrics::histogram::merge_u32_into_u64(
        &mut inter_event_u64,
        inter_event_shard.histogram(),
    )?;

    worker_buf.record_counters(
        stamp,
        CounterDelta {
            http_reqs_total: 1,
            retries_total: 0,
            http_req_failed: u64::from(!completed_cleanly),
            policy_throttled_total: 0,
        },
    );

    let (tx, rx) = mpsc::channel(4);
    worker_buf.flush_to(&tx).await?;
    drop(tx);
    let aggregator = collect_from_channel(rx).await?;

    Ok(SseStreamSummary {
        status,
        response_headers,
        raw_error_body,
        handshake,
        events_total,
        bytes_received,
        ttfe,
        stream_duration,
        events_per_sec,
        completed_cleanly,
        last_event_id: framer.last_event_id().cloned(),
        ttfe_shard,
        inter_event_shard,
        ttfe_u64,
        inter_event_u64,
        aggregator,
        events: collected_events,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_sse_event(
    ev: &SseEvent,
    request_start: Instant,
    ttfe: &mut Option<Duration>,
    prev_event_arrival: &mut Option<Instant>,
    ttfe_shard: &mut LatencyShard,
    inter_event_shard: &mut LatencyShard,
    worker_buf: &mut WorkerMetricsBuffer,
    stamp: PhaseStamp,
    ttfe_key: &MetricKey,
    inter_key: &MetricKey,
) -> Result<(), ProtocolError> {
    if ttfe.is_none() {
        let first_dur = ev.arrival.duration_since(request_start);
        *ttfe = Some(first_dur);
        let us = u64::try_from(first_dur.as_micros()).unwrap_or(u64::MAX);
        ttfe_shard.record_us(us);
        worker_buf.record_latency(stamp, ttfe_key.clone(), us)?;
    } else if let Some(prev) = *prev_event_arrival {
        let delta = ev.arrival.duration_since(prev);
        let us = u64::try_from(delta.as_micros()).unwrap_or(u64::MAX);
        inter_event_shard.record_us(us);
        worker_buf.record_latency(stamp, inter_key.clone(), us)?;
    }
    *prev_event_arrival = Some(ev.arrival);
    Ok(())
}

#[cfg(test)]
#[path = "sse_tests.rs"]
mod tests;
