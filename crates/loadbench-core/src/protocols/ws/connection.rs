use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use tokio::sync::OwnedSemaphorePermit;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use super::super::{PinnedStream, ProtocolConnector, ProtocolError};
use crate::metrics::histogram::LatencyShard;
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
    pub(super) frame_rtt_shard: LatencyShard,
    pub(super) ping_rtt_shard: LatencyShard,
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
