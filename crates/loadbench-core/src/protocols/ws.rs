//! WebSocket client & connection-scaling runner via `tokio-tungstenite` (`rustls` / `ring`)
//! with ping/pong keepalives and frame RTT recorded in `Histogram<u32>` / `Histogram<u64>`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream::FuturesUnordered;
use futures_util::{SinkExt, StreamExt};
use hdrhistogram::Histogram;
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use super::{PinnedStream, ProtocolConnector, ProtocolError};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, WorkerMetricsBuffer, collect_from_channel,
    merge_u32_into_u64, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::transport::{HandshakeTimings, TimeoutPhase};

/// Configuration for a WebSocket connection-scaling scenario.
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub uri: Uri,
    pub headers: HeaderMap,
    pub connections: usize,
    pub frames_per_connection: usize,
    pub payload: Bytes,
    pub ping_interval: Option<Duration>,
    pub send_interval: Option<Duration>,
    pub scenario: String,
    pub step: String,
}

impl WsConfig {
    /// Create a default WebSocket scenario config targeting `uri`.
    #[must_use]
    pub fn new(uri: Uri) -> Self {
        Self {
            uri,
            headers: HeaderMap::new(),
            connections: 1,
            frames_per_connection: 1,
            payload: Bytes::from_static(b"ping-frame"),
            ping_interval: Some(Duration::from_secs(15)),
            send_interval: None,
            scenario: "ws".to_owned(),
            step: "ws".to_owned(),
        }
    }
}

/// An SSRF-pinned WebSocket connection with per-frame and ping/pong RTT tracking.
pub struct WsConnection {
    stream: WebSocketStream<PinnedStream>,
    upgrade_headers: HeaderMap,
    in_flight_frames: VecDeque<Instant>,
    in_flight_pings: VecDeque<Instant>,
    frame_rtt_shard: LatencyShard,
    ping_rtt_shard: LatencyShard,
    frames_sent: u64,
    frames_received: u64,
    pings_sent: u64,
    pongs_received: u64,
    _in_flight_permit: Option<OwnedSemaphorePermit>,
}

impl WsConnection {
    /// Dial `uri` through `connector` (SSRF-pinned, `EffectivePolicy`-enforced) and
    /// complete the WebSocket upgrade handshake.
    pub async fn connect(
        connector: &ProtocolConnector,
        uri: &Uri,
        headers: &HeaderMap,
        vu_id: u64,
    ) -> Result<(Self, HandshakeTimings), ProtocolError> {
        let dial = connector
            .dial_pinned(uri, ("ws", "wss"), vu_id, true)
            .await?;

        let mut request = uri
            .to_string()
            .into_client_request()
            .map_err(|e| ProtocolError::WebSocket(e.to_string()))?;
        for (name, val) in headers {
            if let (Ok(k), Ok(v)) = (
                HeaderName::from_bytes(name.as_str().as_bytes()),
                HeaderValue::from_bytes(val.as_bytes()),
            ) {
                request.headers_mut().insert(k, v);
            }
        }

        let timeout = connector.timeouts().request;
        let ws_start = Instant::now();
        let (stream, resp) = tokio::time::timeout(
            timeout,
            tokio_tungstenite::client_async(request, dial.stream),
        )
        .await
        .map_err(|_| ProtocolError::Timeout {
            phase: TimeoutPhase::Request,
            elapsed: ws_start.elapsed().min(timeout),
        })?
        .map_err(|e| match e {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                let status = resp.status().as_u16();
                let (parts, body) = resp.into_parts();
                let body_snippet = body.filter(|b| !b.is_empty()).map(|bytes| {
                    let max = bytes.len().min(4096);
                    String::from_utf8_lossy(&bytes[..max]).into_owned()
                });
                ProtocolError::WsUpgradeHttp {
                    status,
                    headers: Box::new(parts.headers),
                    body_snippet,
                    message: format!("HTTP {status}"),
                }
            }
            other => ProtocolError::WebSocket(other.to_string()),
        })?;
        let upgrade_headers = resp.into_parts().0.headers;

        Ok((
            Self {
                stream,
                upgrade_headers,
                in_flight_frames: VecDeque::new(),
                in_flight_pings: VecDeque::new(),
                frame_rtt_shard: LatencyShard::new()?,
                ping_rtt_shard: LatencyShard::new()?,
                frames_sent: 0,
                frames_received: 0,
                pings_sent: 0,
                pongs_received: 0,
                _in_flight_permit: dial._in_flight_permit,
            },
            dial.handshake,
        ))
    }

    /// Access the HTTP response headers returned with the `101 Switching Protocols` upgrade.
    #[must_use]
    pub const fn upgrade_headers(&self) -> &HeaderMap {
        &self.upgrade_headers
    }

    /// Send a WebSocket text frame and enqueue its dispatch timestamp for RTT measurement.
    pub async fn send_text(&mut self, text: impl Into<String>) -> Result<(), ProtocolError> {
        let text = text.into();
        self.in_flight_frames.push_back(Instant::now());
        self.stream
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| ProtocolError::WebSocket(e.to_string()))?;
        self.frames_sent += 1;
        Ok(())
    }

    /// Send a WebSocket binary frame and enqueue its dispatch timestamp for RTT measurement.
    pub async fn send_binary(&mut self, data: Bytes) -> Result<(), ProtocolError> {
        self.in_flight_frames.push_back(Instant::now());
        self.stream
            .send(Message::Binary(data))
            .await
            .map_err(|e| ProtocolError::WebSocket(e.to_string()))?;
        self.frames_sent += 1;
        Ok(())
    }

    /// Send a WebSocket `Ping` keepalive frame and enqueue its dispatch timestamp for RTT measurement.
    pub async fn send_ping(&mut self, payload: Bytes) -> Result<(), ProtocolError> {
        self.in_flight_pings.push_back(Instant::now());
        self.stream
            .send(Message::Ping(payload))
            .await
            .map_err(|e| ProtocolError::WebSocket(e.to_string()))?;
        self.pings_sent += 1;
        Ok(())
    }

    /// Receive the next WebSocket frame, recording frame RTT or ping/pong RTT into `Histogram<u32>`.
    /// Automatically replies to incoming `Ping` frames with `Pong`.
    pub async fn recv_frame(&mut self) -> Result<Option<Message>, ProtocolError> {
        match self.stream.next().await {
            Some(Ok(msg)) => {
                let now = Instant::now();
                match &msg {
                    Message::Text(_) | Message::Binary(_) => {
                        self.frames_received += 1;
                        if let Some(sent_at) = self.in_flight_frames.pop_front() {
                            let rtt_us = u64::try_from(now.duration_since(sent_at).as_micros())
                                .unwrap_or(u64::MAX);
                            self.frame_rtt_shard.record_us(rtt_us);
                        }
                    }
                    Message::Pong(_) => {
                        self.pongs_received += 1;
                        if let Some(sent_at) = self.in_flight_pings.pop_front() {
                            let rtt_us = u64::try_from(now.duration_since(sent_at).as_micros())
                                .unwrap_or(u64::MAX);
                            self.ping_rtt_shard.record_us(rtt_us);
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = self.stream.send(Message::Pong(payload.clone())).await;
                    }
                    Message::Close(_) | Message::Frame(_) => {}
                }
                Ok(Some(msg))
            }
            Some(Err(e)) => Err(ProtocolError::WebSocket(e.to_string())),
            None => Ok(None),
        }
    }

    /// Close the WebSocket connection cleanly.
    pub async fn close(&mut self) -> Result<(), ProtocolError> {
        self.stream
            .close(None)
            .await
            .map_err(|e| ProtocolError::WebSocket(e.to_string()))
    }

    /// Access the per-connection `Histogram<u32>` shard for frame RTT.
    #[must_use]
    pub const fn frame_rtt_shard(&self) -> &LatencyShard {
        &self.frame_rtt_shard
    }

    /// Access the per-connection `Histogram<u32>` shard for ping/pong keepalive RTT.
    #[must_use]
    pub const fn ping_rtt_shard(&self) -> &LatencyShard {
        &self.ping_rtt_shard
    }

    #[must_use]
    pub const fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    #[must_use]
    pub const fn frames_received(&self) -> u64 {
        self.frames_received
    }

    #[must_use]
    pub const fn pings_sent(&self) -> u64 {
        self.pings_sent
    }

    #[must_use]
    pub const fn pongs_received(&self) -> u64 {
        self.pongs_received
    }

    #[must_use]
    pub(crate) fn is_clean_for_reuse(&self) -> bool {
        self.in_flight_frames.is_empty() && self.in_flight_pings.is_empty()
    }

    pub(crate) fn drain_step_ping_rtts(&mut self) -> Vec<Duration> {
        let mut ping_rtts = Vec::new();
        for iv in self.ping_rtt_shard.histogram().iter_recorded() {
            let count = iv.count_at_value();
            let us = iv.value_iterated_to();
            for _ in 0..count {
                ping_rtts.push(Duration::from_micros(us));
            }
        }
        self.ping_rtt_shard.reset();
        self.frame_rtt_shard.reset();
        ping_rtts
    }
}

/// `Sec-WebSocket-Protocol` value of the GraphQL over WebSocket protocol.
pub const GRAPHQL_TRANSPORT_WS: &str = "graphql-transport-ws";

/// Maximum subscription events a [`GraphQlWsOutcome`] retains for checks and extraction.
pub const MAX_RETAINED_SUBSCRIPTION_EVENTS: usize = 1_024;
/// Maximum text bytes of retained subscription events per call.
pub const MAX_RETAINED_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_INTERVAL_SAMPLES: usize = 10_000;

/// One GraphQL subscription over `graphql-transport-ws`.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphQlWsRequest {
    /// Optional `connection_init` payload.
    pub init: Option<serde_json::Value>,
    /// `subscribe` payload (`query`, `variables`, `operationName`).
    pub subscribe: serde_json::Value,
    /// Send `complete` after this many `next` messages.
    pub max_events: Option<usize>,
}

/// Result of one GraphQL subscription.
#[derive(Debug, Clone)]
pub struct GraphQlWsOutcome {
    /// Retained `next` payloads (uniformly unwrapped, bounded by `MAX_RETAINED_SUBSCRIPTION_*`).
    pub events: Vec<serde_json::Value>,
    /// Total `next` messages received.
    pub events_total: usize,
    /// Time from `subscribe` to the first `next`.
    pub ttfe: Option<Duration>,
    /// Inter-event intervals (first `MAX_INTERVAL_SAMPLES`).
    pub inter_event: Vec<Duration>,
    pub duration: Duration,
    /// The server ended the operation with an `error` message.
    pub errored: bool,
    /// Payload of the terminal `error` message, when present and within retention bounds.
    pub error_payload: Option<serde_json::Value>,
}

/// Drive `connection_init` -> `connection_ack` -> `subscribe` -> `next`* -> `complete` on a fresh
/// connection opened with the [`GRAPHQL_TRANSPORT_WS`] subprotocol.
///
/// `timeout` is the observation window: a subscription still open when it elapses is completed
/// by the client and succeeds if at least one event arrived. Without any event it is a timeout.
pub async fn run_graphql_subscription(
    conn: &mut WsConnection,
    request: &GraphQlWsRequest,
    timeout: Duration,
) -> Result<GraphQlWsOutcome, ProtocolError> {
    let started = Instant::now();
    let mut outcome = GraphQlWsOutcome {
        events: Vec::new(),
        events_total: 0,
        ttfe: None,
        inter_event: Vec::new(),
        duration: Duration::ZERO,
        errored: false,
        error_payload: None,
    };
    let driven =
        tokio::time::timeout(timeout, drive_subscription(conn, request, &mut outcome)).await;
    match driven {
        Ok(result) => result?,
        Err(_) if outcome.events_total > 0 => {
            let complete = serde_json::json!({ "id": SUBSCRIPTION_ID, "type": "complete" });
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                conn.send_text(complete.to_string()),
            )
            .await;
        }
        Err(_) => {
            return Err(ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: timeout,
            });
        }
    }
    outcome.duration = started.elapsed();
    Ok(outcome)
}

const SUBSCRIPTION_ID: &str = "1";

async fn drive_subscription(
    conn: &mut WsConnection,
    request: &GraphQlWsRequest,
    outcome: &mut GraphQlWsOutcome,
) -> Result<(), ProtocolError> {
    use serde_json::{Value, json};

    const ID: &str = SUBSCRIPTION_ID;
    let mut init = json!({ "type": "connection_init" });
    if let Some(payload) = &request.init {
        init["payload"] = payload.clone();
    }
    conn.send_text(init.to_string()).await?;

    let mut subscribed_at: Option<Instant> = None;
    let mut retained_bytes = 0usize;
    let mut last_event: Option<Instant> = None;
    loop {
        let text = match conn.recv_frame().await? {
            Some(Message::Text(text)) => text,
            Some(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => continue,
            Some(Message::Binary(_)) => {
                return Err(ProtocolError::WebSocket(
                    "unexpected binary frame in graphql-transport-ws".to_string(),
                ));
            }
            Some(Message::Close(frame)) => {
                let detail = frame.map_or_else(String::new, |f| {
                    format!(" ({}: {})", u16::from(f.code), f.reason)
                });
                return Err(ProtocolError::WebSocket(format!(
                    "server closed the graphql-transport-ws connection{detail}"
                )));
            }
            None => {
                return Err(ProtocolError::WebSocket(
                    "connection ended before the subscription completed".to_string(),
                ));
            }
        };
        let arrival = Instant::now();
        let msg: Value = serde_json::from_str(&text).map_err(|_| {
            ProtocolError::WebSocket("graphql-transport-ws message is not JSON".to_string())
        })?;
        let is_ours = msg.get("id").and_then(Value::as_str) == Some(ID);
        match msg.get("type").and_then(Value::as_str) {
            Some("connection_ack") if subscribed_at.is_none() => {
                let subscribe = json!({
                    "id": ID, "type": "subscribe", "payload": request.subscribe
                });
                subscribed_at = Some(Instant::now());
                conn.send_text(subscribe.to_string()).await?;
            }
            Some("ping") => {
                conn.send_text(json!({ "type": "pong" }).to_string())
                    .await?
            }
            Some("pong") => {}
            Some("next") if is_ours => {
                let Some(since) = subscribed_at else {
                    return Err(ProtocolError::WebSocket(
                        "'next' received before 'connection_ack'".to_string(),
                    ));
                };
                outcome.events_total += 1;
                match last_event.replace(arrival) {
                    None => outcome.ttfe = Some(arrival.saturating_duration_since(since)),
                    Some(prev) if outcome.inter_event.len() < MAX_INTERVAL_SAMPLES => {
                        outcome
                            .inter_event
                            .push(arrival.saturating_duration_since(prev));
                    }
                    Some(_) => {}
                }
                if outcome.events.len() < MAX_RETAINED_SUBSCRIPTION_EVENTS
                    && retained_bytes + text.len() <= MAX_RETAINED_SUBSCRIPTION_BYTES
                {
                    retained_bytes += text.len();
                    outcome
                        .events
                        .push(msg.get("payload").cloned().unwrap_or(Value::Null));
                }
                if request
                    .max_events
                    .is_some_and(|max| outcome.events_total >= max)
                {
                    conn.send_text(json!({ "id": ID, "type": "complete" }).to_string())
                        .await?;
                    break;
                }
            }
            Some("error") if is_ours => {
                outcome.errored = true;
                if text.len() <= MAX_RETAINED_SUBSCRIPTION_BYTES {
                    outcome.error_payload =
                        Some(msg.get("payload").cloned().unwrap_or(Value::Null));
                }
                break;
            }
            Some("complete") if is_ours => break,
            other => {
                return Err(ProtocolError::WebSocket(format!(
                    "unexpected graphql-transport-ws message type {other:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Aggregated results from [`run_ws_scenario`].
#[derive(Debug)]
pub struct WsRunSummary {
    pub connections_established: usize,
    pub connections_failed: usize,
    pub frames_sent: u64,
    pub frames_received: u64,
    pub pings_sent: u64,
    pub pongs_received: u64,
    pub policy_throttled_total: u64,
    pub frame_rtt_u64: Histogram<u64>,
    pub ping_rtt_u64: Histogram<u64>,
    pub aggregator: HistogramAggregator,
}

struct WorkerResult {
    established: bool,
    throttled: bool,
    frames_sent: u64,
    frames_received: u64,
    pings_sent: u64,
    pongs_received: u64,
    frame_rtt_shard: LatencyShard,
    ping_rtt_shard: LatencyShard,
}

/// Execute a WebSocket connection-scaling scenario across `config.connections` concurrent VUs,
/// recording frame RTT and ping/pong keepalive RTT in `Histogram<u32>` shards and aggregating
/// into `Histogram<u64>` run totals.
pub async fn run_ws_scenario(
    connector: &ProtocolConnector,
    config: &WsConfig,
) -> Result<WsRunSummary, ProtocolError> {
    let channel_cap = config.connections.max(1) * 2;
    let (tx, rx) = mpsc::channel(channel_cap);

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

    let mut futs = FuturesUnordered::new();
    for vu_id in 0..config.connections {
        let tx = tx.clone();
        let metric_key = metric_key.clone();
        futs.push(run_single_ws_vu(
            connector,
            config,
            vu_id as u64,
            stamp,
            metric_key,
            tx,
        ));
    }
    drop(tx);

    let mut connections_established = 0usize;
    let mut connections_failed = 0usize;
    let mut frames_sent = 0u64;
    let mut frames_received = 0u64;
    let mut pings_sent = 0u64;
    let mut pongs_received = 0u64;
    let mut policy_throttled_total = 0u64;
    let mut frame_rtt_u64 = new_u64_aggregate()?;
    let mut ping_rtt_u64 = new_u64_aggregate()?;

    while let Some(res) = futs.next().await {
        let worker = res?;
        if worker.established {
            connections_established += 1;
        } else {
            connections_failed += 1;
        }
        if worker.throttled {
            policy_throttled_total += 1;
        }
        frames_sent = frames_sent.saturating_add(worker.frames_sent);
        frames_received = frames_received.saturating_add(worker.frames_received);
        pings_sent = pings_sent.saturating_add(worker.pings_sent);
        pongs_received = pongs_received.saturating_add(worker.pongs_received);
        merge_u32_into_u64(&mut frame_rtt_u64, worker.frame_rtt_shard.histogram())?;
        merge_u32_into_u64(&mut ping_rtt_u64, worker.ping_rtt_shard.histogram())?;
    }

    let aggregator = collect_from_channel(rx).await?;

    Ok(WsRunSummary {
        connections_established,
        connections_failed,
        frames_sent,
        frames_received,
        pings_sent,
        pongs_received,
        policy_throttled_total,
        frame_rtt_u64,
        ping_rtt_u64,
        aggregator,
    })
}

async fn run_single_ws_vu(
    connector: &ProtocolConnector,
    config: &WsConfig,
    vu_id: u64,
    stamp: PhaseStamp,
    metric_key: MetricKey,
    tx: mpsc::Sender<crate::metrics::histogram::MetricsFlushPayload>,
) -> Result<WorkerResult, ProtocolError> {
    let mut worker_buf = WorkerMetricsBuffer::new();
    let (mut conn, _) =
        match WsConnection::connect(connector, &config.uri, &config.headers, vu_id).await {
            Ok(c) => c,
            Err(ProtocolError::PolicyThrottled(_)) => {
                worker_buf.record_counters(
                    stamp,
                    CounterDelta {
                        http_reqs_total: 0,
                        retries_total: 0,
                        http_req_failed: 0,
                        policy_throttled_total: 1,
                    },
                );
                let _ = worker_buf.flush_to(&tx).await;
                return Ok(WorkerResult {
                    established: false,
                    throttled: true,
                    frames_sent: 0,
                    frames_received: 0,
                    pings_sent: 0,
                    pongs_received: 0,
                    frame_rtt_shard: LatencyShard::new()?,
                    ping_rtt_shard: LatencyShard::new()?,
                });
            }
            Err(ProtocolError::Ssrf(e)) => return Err(ProtocolError::Ssrf(e)),
            Err(e) => {
                let _ = e;
                worker_buf.record_counters(
                    stamp,
                    CounterDelta {
                        http_reqs_total: 1,
                        retries_total: 0,
                        http_req_failed: 1,
                        policy_throttled_total: 0,
                    },
                );
                let _ = worker_buf.flush_to(&tx).await;
                return Ok(WorkerResult {
                    established: false,
                    throttled: false,
                    frames_sent: 0,
                    frames_received: 0,
                    pings_sent: 0,
                    pongs_received: 0,
                    frame_rtt_shard: LatencyShard::new()?,
                    ping_rtt_shard: LatencyShard::new()?,
                });
            }
        };

    let mut ping_ticker = config.ping_interval.map(tokio::time::interval);
    if let Some(ticker) = &mut ping_ticker {
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so keepalives fire after `ping_interval`
        // (unless the caller wants an immediate ping, we also send one if frames_per_connection == 0).
        ticker.tick().await;
    }

    let mut sent = 0usize;
    let target_frames = config.frames_per_connection;

    while sent < target_frames {
        if let Some(interval) = config.send_interval {
            tokio::time::sleep(interval).await;
        }
        if let Err(e) = conn.send_binary(config.payload.clone()).await {
            let _ = e;
            break;
        }
        sent += 1;

        // Wait for the echo response while servicing any keepalive ping ticks.
        loop {
            tokio::select! {
                biased;
                _ = async {
                    match &mut ping_ticker {
                        Some(t) => { t.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let _ = conn.send_ping(Bytes::from_static(b"keepalive")).await;
                }
                recv = conn.recv_frame() => {
                    match recv {
                        Ok(Some(Message::Text(_) | Message::Binary(_))) => break,
                        Ok(Some(Message::Pong(_))) => continue,
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    }

    // If ping_interval was configured and no pings were sent yet (e.g. short test),
    // or if frames_per_connection == 0, do not hang; close cleanly.
    let _ = conn.close().await;

    for iter_val in conn.frame_rtt_shard().histogram().iter_recorded() {
        let count = iter_val.count_at_value();
        let val = iter_val.value_iterated_to();
        for _ in 0..count {
            worker_buf.record_latency(stamp, metric_key.clone(), val)?;
        }
    }
    worker_buf.record_counters(
        stamp,
        CounterDelta {
            http_reqs_total: conn.frames_sent(),
            retries_total: 0,
            http_req_failed: 0,
            policy_throttled_total: 0,
        },
    );
    worker_buf.flush_to(&tx).await?;

    Ok(WorkerResult {
        established: true,
        throttled: false,
        frames_sent: conn.frames_sent(),
        frames_received: conn.frames_received(),
        pings_sent: conn.pings_sent(),
        pongs_received: conn.pongs_received(),
        frame_rtt_shard: conn.frame_rtt_shard,
        ping_rtt_shard: conn.ping_rtt_shard,
    })
}
