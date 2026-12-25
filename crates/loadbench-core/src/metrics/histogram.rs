//! Lazy per-thread `Histogram<u32>` shards and `Histogram<u64>` run-total aggregates.

mod aggregator;
mod shard;

pub use aggregator::{HistogramAggregator, collect_from_channel, merge_u32_into_u64};
pub use shard::{
    HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HISTOGRAM_SIGFIG, HistogramDelta, HistogramError,
    LatencyShard, MetricsFlushPayload, WorkerMetricsBuffer, new_u32_shard, new_u64_aggregate,
};

#[cfg(test)]
#[path = "histogram_tests.rs"]
mod tests;
