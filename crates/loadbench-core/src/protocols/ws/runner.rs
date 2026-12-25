use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use hdrhistogram::Histogram;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::super::{ProtocolConnector, ProtocolError};
use super::connection::{WsConfig, WsConnection};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, WorkerMetricsBuffer, collect_from_channel,
    merge_u32_into_u64, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};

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
