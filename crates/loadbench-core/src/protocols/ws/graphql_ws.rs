use std::time::{Duration, Instant};

use tokio_tungstenite::tungstenite::Message;

use super::super::ProtocolError;
use super::connection::WsConnection;
use crate::transport::TimeoutPhase;

/// `Sec-WebSocket-Protocol` value of the GraphQL over WebSocket protocol.
pub const GRAPHQL_TRANSPORT_WS: &str = "graphql-transport-ws";

/// Maximum subscription events a [`GraphQlWsOutcome`] retains for checks and extraction.
pub const MAX_RETAINED_SUBSCRIPTION_EVENTS: usize = 1_024;
/// Maximum text bytes of retained subscription events per call.
pub const MAX_RETAINED_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_INTERVAL_SAMPLES: usize = 10_000;
const SUBSCRIPTION_ID: &str = "1";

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
