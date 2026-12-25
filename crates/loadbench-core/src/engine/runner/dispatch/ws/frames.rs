//! WebSocket payload helpers and raw frame send/receive loop with keepalive pings.

use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::engine::lifecycle::{LifecycleError, WsFramePayload};
use crate::protocols::{ProtocolError, WsConnection};
use crate::transport::TimeoutPhase;

use crate::engine::runner::schedule_util::wait_for_stop;

use super::dispatch::WsAttemptError;

/// Text form of a WebSocket payload for hooks and error records. `connection_init` is omitted.
pub(super) fn ws_payload_text(payload: &WsFramePayload) -> String {
    match payload {
        WsFramePayload::Text(t) => t.clone(),
        WsFramePayload::Binary(b) => String::from_utf8_lossy(b).into_owned(),
        WsFramePayload::GraphQl(sub) => sub.subscribe.to_string(),
    }
}

/// Apply a hook-mutated body to a WebSocket payload.
pub(super) fn replace_ws_payload(
    payload: &WsFramePayload,
    body: String,
) -> Result<WsFramePayload, LifecycleError> {
    Ok(match payload {
        WsFramePayload::Text(_) => WsFramePayload::Text(body),
        WsFramePayload::Binary(_) => WsFramePayload::Binary(Bytes::from(body)),
        WsFramePayload::GraphQl(sub) => {
            let mut sub = sub.clone();
            sub.subscribe =
                serde_json::from_str(&body).map_err(|e| LifecycleError::InvalidJsonPayload {
                    field: "ws/graphql".to_string(),
                    detail: e.to_string(),
                })?;
            WsFramePayload::GraphQl(sub)
        }
    })
}

async fn tick_opt(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_ws_frames(
    conn: &mut WsConnection,
    payload: &WsFramePayload,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
    request_timeout: Duration,
    sig_rx: &mut watch::Receiver<u8>,
) -> Result<(Vec<Duration>, Option<Bytes>, Option<String>), WsAttemptError> {
    let mut ping_ticker = ping_interval
        .filter(|d| !d.is_zero())
        .map(tokio::time::interval);
    if let Some(ticker) = &mut ping_ticker {
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
    }

    let mut frame_rtts = Vec::with_capacity(frames);
    let mut last_frame_payload: Option<Bytes> = None;
    let mut last_frame_text: Option<String> = None;

    for _ in 0..frames {
        if let Some(interval) = send_interval {
            let send_deadline = tokio::time::Instant::now() + interval;
            let sleep = tokio::time::sleep_until(send_deadline);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_stop(sig_rx) => {
                        return Err(WsAttemptError::Interrupted);
                    }
                    _ = &mut sleep => break,
                    _ = tick_opt(&mut ping_ticker) => {
                        conn.send_ping(Bytes::from_static(b"keepalive"))
                            .await
                            .map_err(WsAttemptError::Protocol)?;
                    }
                    recv = conn.recv_frame() => {
                        match recv.map_err(WsAttemptError::Protocol)? {
                            Some(Message::Close(_)) | None => {
                                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                    "WebSocket closed during send_interval".to_string(),
                                )));
                            }
                            Some(
                                Message::Pong(_)
                                | Message::Ping(_)
                                | Message::Text(_)
                                | Message::Binary(_)
                                | Message::Frame(_),
                            ) => continue,
                        }
                    }
                }
            }
        }

        let frame_start = Instant::now();
        match payload {
            WsFramePayload::Text(t) => {
                conn.send_text(t.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::Binary(b) => {
                conn.send_binary(b.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::GraphQl(_) => {
                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                    "subscriptions are not sent as raw frames".to_string(),
                )));
            }
        }

        let deadline = tokio::time::Instant::from_std(frame_start + request_timeout);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_stop(sig_rx) => {
                    return Err(WsAttemptError::Interrupted);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(WsAttemptError::Protocol(ProtocolError::Timeout {
                        phase: TimeoutPhase::Request,
                        elapsed: frame_start.elapsed().min(request_timeout),
                    }));
                }
                _ = tick_opt(&mut ping_ticker) => {
                    conn.send_ping(Bytes::from_static(b"keepalive"))
                        .await
                        .map_err(WsAttemptError::Protocol)?;
                }
                recv = conn.recv_frame() => {
                    match recv.map_err(WsAttemptError::Protocol)? {
                        Some(Message::Text(txt)) => {
                            frame_rtts.push(frame_start.elapsed());
                            let raw = txt.as_bytes().to_vec();
                            last_frame_payload = Some(Bytes::from(raw));
                            last_frame_text = Some(txt.to_string());
                            break;
                        }
                        Some(Message::Binary(bin)) => {
                            frame_rtts.push(frame_start.elapsed());
                            last_frame_text = std::str::from_utf8(&bin).ok().map(ToOwned::to_owned);
                            last_frame_payload = Some(bin);
                            break;
                        }
                        Some(Message::Pong(_) | Message::Ping(_) | Message::Frame(_)) => continue,
                        Some(Message::Close(_)) | None => {
                            return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                "WebSocket closed before expected frame response".to_string(),
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok((frame_rtts, last_frame_payload, last_frame_text))
}
