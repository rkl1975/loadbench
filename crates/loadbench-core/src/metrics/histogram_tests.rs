use tokio::sync::mpsc;

use super::*;
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};

fn sample_key(step: &str) -> MetricKey {
    MetricKey {
        scenario: "checkout".to_string(),
        step: step.to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    }
}

#[tokio::test]
async fn lazy_shards_flush_over_bounded_channel_and_reset() {
    let mut worker = WorkerMetricsBuffer::new();
    assert_eq!(worker.allocated_shard_count(), 0);

    let peak = PhaseStamp {
        phase_id: 1,
        record_metrics: true,
    };
    worker
        .record_latency(peak, sample_key("login"), 1_500)
        .expect("record should succeed");
    assert_eq!(worker.allocated_shard_count(), 1);

    let (tx, rx) = mpsc::channel(8);
    let flushed = worker.flush_to(&tx).await.expect("flush should succeed");
    assert!(flushed);
    // Second flush without new samples should be a no-op because shard was reset.
    let flushed_again = worker.flush_to(&tx).await.expect("flush should succeed");
    assert!(!flushed_again);
    drop(tx);

    let agg = collect_from_channel(rx)
        .await
        .expect("collect must succeed");
    assert_eq!(agg.run_total().len(), 1);
    assert!(agg.run_total().value_at_quantile(0.99) >= 1_490);
}

#[tokio::test]
async fn dispatch_phase_stamp_excludes_warmup_even_if_finished_late() {
    let warmup = PhaseStamp {
        phase_id: 0,
        record_metrics: false,
    };
    let measurement = PhaseStamp {
        phase_id: 1,
        record_metrics: true,
    };

    let mut worker = WorkerMetricsBuffer::new();
    // Simulated: request dispatched during warmup, finishes after boundary, still carries `warmup`.
    worker
        .record_latency(warmup, sample_key("0:GET:/healthz"), 250_000)
        .expect("record warmup");
    worker.record_counters(
        warmup,
        CounterDelta {
            http_reqs_total: 1,
            retries_total: 0,
            http_req_failed: 0,
            policy_throttled_total: 0,
        },
    );

    // Request dispatched during measurement phase.
    worker
        .record_latency(measurement, sample_key("0:GET:/healthz"), 10_000)
        .expect("record measurement");
    worker.record_counters(
        measurement,
        CounterDelta {
            http_reqs_total: 1,
            retries_total: 0,
            http_req_failed: 0,
            policy_throttled_total: 0,
        },
    );

    let (tx, rx) = mpsc::channel(4);
    worker.flush_to(&tx).await.expect("flush");
    drop(tx);

    let agg = collect_from_channel(rx).await.expect("collect");
    assert_eq!(agg.run_total().len(), 1);
    assert_eq!(agg.warmup_excluded_samples(), 1);
    // Measurement max must be ~10_000µs, never polluted by the 250_000µs warmup sample.
    assert!(agg.run_total().max() < 20_000);
    assert_eq!(agg.recorded_counters().http_reqs_total, 1);
    assert_eq!(agg.phase_counters(warmup).http_reqs_total, 1);
}

#[test]
fn u32_shards_merge_into_u64_aggregate_without_overflow_past_u32_max() {
    let mut shard1 = new_u32_shard().expect("shard1");
    shard1
        .record_n(5_000, u32::MAX)
        .expect("record u32::MAX samples");

    let mut shard2 = new_u32_shard().expect("shard2");
    shard2
        .record_n(5_000, 1_000_000)
        .expect("record 1M more samples");

    let mut agg = new_u64_aggregate().expect("u64 aggregate");
    merge_u32_into_u64(&mut agg, &shard1).expect("merge shard1");
    merge_u32_into_u64(&mut agg, &shard2).expect("merge shard2");

    let expected_total = u64::from(u32::MAX) + 1_000_000;
    assert_eq!(agg.len(), expected_total);
    assert!(agg.len() > u64::from(u32::MAX));
    assert_eq!(agg.count_at(5_000), expected_total);
}

#[test]
fn overflow_counter_tracks_samples_above_one_hour() {
    let mut shard = LatencyShard::new().expect("shard");
    shard.record_us(HISTOGRAM_MAX_US + 500);
    assert_eq!(shard.overflow_count(), 1);
    assert_eq!(shard.len(), 1);

    let (bytes, overflow) = shard.serialize_and_reset().expect("serialize");
    assert_eq!(overflow, 1);
    assert!(!bytes.is_empty());
    assert!(shard.is_empty());
}

#[test]
fn aggregator_record_sample_and_record_counters_respect_phase_stamp() {
    let mut agg = HistogramAggregator::new().expect("agg");
    let warmup = PhaseStamp {
        phase_id: 0,
        record_metrics: false,
    };
    let steady = PhaseStamp {
        phase_id: 1,
        record_metrics: true,
    };

    agg.record_sample(warmup, sample_key("step_a"), 500)
        .expect("warmup sample");
    agg.record_counters(
        warmup,
        CounterDelta {
            http_reqs_total: 1,
            ..Default::default()
        },
    );

    agg.record_sample(steady, sample_key("step_a"), 2_000)
        .expect("steady sample");
    agg.record_sample(steady, sample_key("step_a"), HISTOGRAM_MAX_US + 10)
        .expect("overflow sample");
    agg.record_counters(
        steady,
        CounterDelta {
            http_reqs_total: 2,
            http_req_failed: 1,
            ..Default::default()
        },
    );

    assert_eq!(agg.warmup_excluded_samples(), 1);
    assert_eq!(agg.overflow_count(), 1);
    assert_eq!(agg.run_total().len(), 2);
    assert_eq!(agg.by_key(&sample_key("step_a")).unwrap().len(), 2);
    assert_eq!(agg.recorded_counters().http_reqs_total, 2);
    assert_eq!(agg.recorded_counters().http_req_failed, 1);
    assert_eq!(agg.phase_counters(warmup).http_reqs_total, 1);
}
