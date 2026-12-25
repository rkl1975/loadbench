use std::sync::Arc;
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use http::{HeaderMap, Uri};
use prost_reflect::DescriptorPool;
use tokio::sync::mpsc;

use super::client::DynamicGrpcClient;
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, MetricsFlushPayload, WorkerMetricsBuffer,
    collect_from_channel, merge_u32_into_u64, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::protocols::{ProtocolConnector, ProtocolError};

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
// allow-public-api: re-exported at loadbench_core::protocols::grpc::run_grpc_scenario and used by grpc_integration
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
