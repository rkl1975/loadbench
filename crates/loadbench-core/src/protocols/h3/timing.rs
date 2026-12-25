use std::time::Duration;

use hdrhistogram::Histogram;
use tokio::sync::mpsc;

use super::super::ProtocolError;
use super::client::{H3Config, H3Response};
use crate::metrics::histogram::{
    HistogramAggregator, LatencyShard, WorkerMetricsBuffer, collect_from_channel,
    merge_u32_into_u64, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};

/// Summary and latency histograms (`Histogram<u32>` shards & `Histogram<u64>` aggregates)
/// for one or more HTTP/3 requests, separating QUIC handshake latency from H3 stream latency.
#[derive(Debug)]
pub struct H3RunSummary {
    pub requests_total: u64,
    pub requests_failed: u64,
    pub handshake_shard: LatencyShard,
    pub stream_shard: LatencyShard,
    pub handshake_u64: Histogram<u64>,
    pub stream_u64: Histogram<u64>,
    pub aggregator: HistogramAggregator,
    pub responses: Vec<H3Response>,
}

/// Incremental recorder separating QUIC handshake latency from H3 stream request latency
/// into `Histogram<u32>` shards and `Histogram<u64>` aggregates.
#[derive(Debug)]
pub struct H3TimingRecorder {
    requests_total: u64,
    requests_failed: u64,
    handshake_shard: LatencyShard,
    stream_shard: LatencyShard,
    worker_buf: WorkerMetricsBuffer,
    stamp: PhaseStamp,
    responses: Vec<H3Response>,
}

impl H3TimingRecorder {
    /// Create a new [`H3TimingRecorder`] with empty `Histogram<u32>` shards.
    pub fn new() -> Result<Self, ProtocolError> {
        Ok(Self {
            requests_total: 0,
            requests_failed: 0,
            handshake_shard: LatencyShard::new()?,
            stream_shard: LatencyShard::new()?,
            worker_buf: WorkerMetricsBuffer::new(),
            stamp: PhaseStamp {
                phase_id: 0,
                record_metrics: true,
            },
            responses: Vec::new(),
        })
    }

    /// Record a completed [`H3Response`] into the QUIC handshake and H3 stream `Histogram<u32>` shards.
    pub fn record_response(
        &mut self,
        config: &H3Config,
        resp: H3Response,
    ) -> Result<(), ProtocolError> {
        self.requests_total = self.requests_total.saturating_add(1);
        let status_class = StatusClass::from_status(Some(resp.status.as_u16()));
        if !resp.status.is_success() {
            self.requests_failed = self.requests_failed.saturating_add(1);
        }

        let hs_us = duration_to_us(resp.quic_handshake_duration);
        let stream_us = duration_to_us(resp.request_duration);
        self.handshake_shard.record_us(hs_us);
        self.stream_shard.record_us(stream_us);

        let hs_key = MetricKey {
            scenario: config.scenario.clone(),
            step: format!("{}:quic_handshake", config.step),
            status_class,
            phase_id: None,
        };
        let stream_key = MetricKey {
            scenario: config.scenario.clone(),
            step: format!("{}:h3_stream", config.step),
            status_class,
            phase_id: None,
        };
        self.worker_buf.record_latency(self.stamp, hs_key, hs_us)?;
        self.worker_buf
            .record_latency(self.stamp, stream_key, stream_us)?;
        self.worker_buf.record_counters(
            self.stamp,
            CounterDelta {
                http_reqs_total: 1,
                retries_total: 0,
                http_req_failed: u64::from(!resp.status.is_success()),
                policy_throttled_total: 0,
            },
        );
        self.responses.push(resp);
        Ok(())
    }

    /// Record a failed HTTP/3 attempt counter.
    #[cfg(test)]
    pub(crate) fn record_failure(&mut self) {
        self.requests_total = self.requests_total.saturating_add(1);
        self.requests_failed = self.requests_failed.saturating_add(1);
        self.worker_buf.record_counters(
            self.stamp,
            CounterDelta {
                http_reqs_total: 1,
                retries_total: 0,
                http_req_failed: 1,
                policy_throttled_total: 0,
            },
        );
    }

    /// Flush `Histogram<u32>` shards into `Histogram<u64>` aggregates and [`HistogramAggregator`].
    pub async fn finish(mut self) -> Result<H3RunSummary, ProtocolError> {
        let mut handshake_u64 = new_u64_aggregate()?;
        let mut stream_u64 = new_u64_aggregate()?;
        merge_u32_into_u64(&mut handshake_u64, self.handshake_shard.histogram())?;
        merge_u32_into_u64(&mut stream_u64, self.stream_shard.histogram())?;

        let (tx, rx) = mpsc::channel(4);
        self.worker_buf.flush_to(&tx).await?;
        drop(tx);
        let aggregator = collect_from_channel(rx).await?;

        Ok(H3RunSummary {
            requests_total: self.requests_total,
            requests_failed: self.requests_failed,
            handshake_shard: self.handshake_shard,
            stream_shard: self.stream_shard,
            handshake_u64,
            stream_u64,
            aggregator,
            responses: self.responses,
        })
    }
}

fn duration_to_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}
