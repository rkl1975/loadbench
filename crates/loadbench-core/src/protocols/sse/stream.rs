use std::future::poll_fn;
use std::pin::Pin;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use hdrhistogram::Histogram;
use http::header::{ACCEPT, ACCEPT_ENCODING, HOST};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Body;
use hyper::client::conn::{http1, http2};
use tokio::sync::mpsc;

use super::super::{ProtocolConnector, ProtocolError};
use super::framer::{
    MAX_RETAINED_SSE_BYTES, MAX_RETAINED_SSE_EVENTS, MAX_SSE_EVENT_BYTES, SseEvent, SseFramer,
};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, WorkerMetricsBuffer, collect_from_channel, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::transport::pool::{TokioExecutor, TokioIo};
use crate::transport::{HandshakeTimings, TimeoutPhase};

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
    run_sse_stream_observed_inner(connector, config, vu_id, observer, false).await
}

#[cfg(feature = "llm")]
pub(crate) async fn run_sse_stream_observed_with_loopback(
    connector: &ProtocolConnector,
    config: &SseConfig,
    vu_id: u64,
    observer: &mut (dyn SseObserver + Send),
    require_loopback: bool,
) -> Result<SseStreamSummary, ProtocolError> {
    run_sse_stream_observed_inner(connector, config, vu_id, observer, require_loopback).await
}

async fn run_sse_stream_observed_inner(
    connector: &ProtocolConnector,
    config: &SseConfig,
    vu_id: u64,
    observer: &mut (dyn SseObserver + Send),
    require_loopback: bool,
) -> Result<SseStreamSummary, ProtocolError> {
    #[cfg(feature = "llm")]
    let dial = if require_loopback {
        connector
            .dial_pinned_loopback(&config.uri, ("http", "https"), vu_id, true)
            .await?
    } else {
        connector
            .dial_pinned(&config.uri, ("http", "https"), vu_id, true)
            .await?
    };
    #[cfg(not(feature = "llm"))]
    let dial = {
        let _ = require_loopback;
        connector
            .dial_pinned(&config.uri, ("http", "https"), vu_id, true)
            .await?
    };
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
