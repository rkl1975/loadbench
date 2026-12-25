use loadbench_core::engine::runner::{LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP};
use loadbench_core::metrics::histogram::new_u32_shard;
use loadbench_core::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use loadbench_core::safety::Redactor;

use super::*;
use crate::pb::{ErrorTailEntry, MetricsDeltaMsg, SeriesMetricsDelta};

#[test]
fn lossless_v2_deflate_merge_and_idempotent_dedup() {
    let mut h1 = new_u32_shard().unwrap();
    h1.record(1_000).unwrap();
    h1.record(2_000).unwrap();
    let bytes1 = encode_histogram_v2_deflate(&h1).unwrap();

    let mut h2 = new_u32_shard().unwrap();
    h2.record(5_000).unwrap();
    let bytes2 = encode_histogram_v2_deflate(&h2).unwrap();

    let mut merger = ClusterMetricsMerger::new().unwrap();
    let msg1 = MetricsDeltaMsg {
        worker_id: "worker-1".to_string(),
        run_id: "run-1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 1000,
        http_reqs: 2,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 200,
        bytes_out: 100,
        hdr_histogram_v2_deflate: bytes1,
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    let msg2 = MetricsDeltaMsg {
        worker_id: "worker-2".to_string(),
        run_id: "run-1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 1000,
        http_reqs: 1,
        http_req_failed: 1,
        policy_throttled_total: 0,
        bytes_in: 100,
        bytes_out: 50,
        hdr_histogram_v2_deflate: bytes2,
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };

    assert_eq!(merger.merge_delta(&msg1).unwrap(), MergeOutcome::Merged);
    assert_eq!(merger.merge_delta(&msg2).unwrap(), MergeOutcome::Merged);
    // Duplicate (worker-1, 1) must be ignored idempotently.
    assert_eq!(
        merger.merge_delta(&msg1).unwrap(),
        MergeOutcome::DuplicateIgnored
    );

    assert_eq!(merger.total_http_reqs(), 3);
    assert_eq!(merger.total_http_req_failed(), 1);
    assert_eq!(merger.merged_bucket_count(), 2);
    assert_eq!(merger.duplicate_bucket_count(), 1);
    assert_eq!(merger.histogram().len(), 3);
    assert!(merger.histogram().max() >= 5_000);
}

#[test]
fn bounded_delta_buffer_evicts_oldest_under_backpressure() {
    let mut buf = BoundedDeltaBuffer::new(3);
    for seq in 1..=5 {
        let outcome = buf.push(MetricsDeltaMsg {
            worker_id: "w1".to_string(),
            run_id: "run-1".to_string(),
            bucket_seq: seq,
            elapsed_ms: seq * 1000,
            http_reqs: 10,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: Vec::new(),
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        });
        assert!(outcome.buffered_len <= 3);
    }
    assert_eq!(buf.len(), 3);
    assert_eq!(buf.dropped_count(), 2);
    let seqs: Vec<u64> = buf.pending().iter().map(|m| m.bucket_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    let acked = buf.ack_up_to(4);
    assert_eq!(acked, 2);
    assert_eq!(buf.len(), 1);
    assert_eq!(buf.pending().front().unwrap().bucket_seq, 5);
}

#[test]
fn series_deltas_merge_without_double_counting_run_total() {
    let mut h_2xx = new_u32_shard().unwrap();
    h_2xx.record(1_000).unwrap();
    h_2xx.record(2_000).unwrap();
    let enc_2xx = encode_histogram_v2_deflate(&h_2xx).unwrap();

    let mut h_5xx = new_u32_shard().unwrap();
    h_5xx.record(8_000).unwrap();
    let enc_5xx = encode_histogram_v2_deflate(&h_5xx).unwrap();

    let mut merger = ClusterMetricsMerger::new().unwrap();

    // Case 1: series_deltas only (hdr_histogram_v2_deflate empty) -> adds to run_total + by_key.
    let msg_series_only = MetricsDeltaMsg {
        worker_id: "w1".to_string(),
        run_id: "r1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 500,
        http_reqs: 3,
        http_req_failed: 1,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: vec![
            SeriesMetricsDelta {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status_class: "2xx".to_string(),
                hdr_histogram_v2_deflate: enc_2xx.clone(),
                overflow_count: 0,
            },
            SeriesMetricsDelta {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status_class: "5xx".to_string(),
                hdr_histogram_v2_deflate: enc_5xx,
                overflow_count: 1,
            },
        ],
        active_vus: 4,
        in_flight_requests: 2,
        retries_total: 1,
        histogram_overflow_total: 1,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    assert_eq!(
        merger.merge_delta(&msg_series_only).unwrap(),
        MergeOutcome::Merged
    );
    assert_eq!(merger.histogram().len(), 3);
    assert_eq!(merger.histogram_aggregator().run_total().len(), 3);
    assert_eq!(merger.active_vus(), 4);
    assert_eq!(merger.in_flight_requests(), 2);

    // Case 2: Both flat histogram and series_deltas present -> must NOT double-count run_total.
    let mut h_flat = new_u32_shard().unwrap();
    h_flat.record(3_000).unwrap();
    let enc_flat = encode_histogram_v2_deflate(&h_flat).unwrap();

    let msg_both = MetricsDeltaMsg {
        worker_id: "w2".to_string(),
        run_id: "r1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 500,
        http_reqs: 1,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: enc_flat.clone(),
        series_deltas: vec![SeriesMetricsDelta {
            scenario: "checkout".to_string(),
            step: "pay".to_string(),
            status_class: "2xx".to_string(),
            hdr_histogram_v2_deflate: enc_flat,
            overflow_count: 0,
        }],
        active_vus: 2,
        in_flight_requests: 1,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    assert_eq!(merger.merge_delta(&msg_both).unwrap(), MergeOutcome::Merged);
    assert_eq!(merger.histogram().len(), 4);
    assert_eq!(merger.histogram_aggregator().run_total().len(), 4);
    assert_eq!(
        merger
            .histogram_aggregator()
            .by_key(&MetricKey {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status_class: StatusClass::Success2xx,
                phase_id: None,
            })
            .unwrap()
            .len(),
        3
    );
    assert_eq!(merger.active_vus(), 6);

    // Corrupt status_class must fail atomically without mutating seen_buckets or counters.
    let msg_bad = MetricsDeltaMsg {
        worker_id: "w3".to_string(),
        run_id: "r1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 500,
        http_reqs: 100,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: vec![SeriesMetricsDelta {
            scenario: "s".to_string(),
            step: "st".to_string(),
            status_class: "bogus".to_string(),
            hdr_histogram_v2_deflate: enc_2xx,
            overflow_count: 0,
        }],
        active_vus: 99,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    assert!(matches!(
        merger.merge_delta(&msg_bad).unwrap_err(),
        MergeError::InvalidStatusClass(_)
    ));
    assert_eq!(merger.total_http_reqs(), 4);
    assert_eq!(merger.active_vus(), 6);

    // Removing w1 clears w1's gauges.
    merger.remove_worker("w1");
    assert_eq!(merger.active_vus(), 2);
    assert_eq!(merger.in_flight_requests(), 1);
}

#[tokio::test]
async fn worker_metrics_delta_extractor_subtracts_incrementally_without_mutating_runner() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
    use loadbench_core::safety::{OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
    use std::sync::Arc;

    let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "get_root"
        get: "/"
"#;
    let spec = validate_str_with_env(
        yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let effective = OperatorPolicy::default().intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        effective,
        None,
        Redactor::new(),
        TransportConfig::default(),
        dns,
        DEFAULT_ERROR_RING_CAPACITY,
    )
    .await
    .unwrap();

    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let key = MetricKey {
        scenario: "s1".to_string(),
        step: "get_root".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    {
        let mut agg = runner.histogram_aggregator().lock().unwrap();
        agg.record_sample(stamp, key.clone(), 1_200).unwrap();
        agg.record_counters(
            stamp,
            CounterDelta {
                http_reqs_total: 1,
                ..Default::default()
            },
        );
    }

    let mut extractor = WorkerMetricsDeltaExtractor::new();
    let d1 = extractor
        .extract_from_runner(&runner, "w1", "r1", 100, false)
        .unwrap()
        .expect("first delta");
    assert_eq!(d1.bucket_seq, 1);
    assert_eq!(d1.http_reqs, 1);
    assert_eq!(d1.series_deltas.len(), 1);
    assert!(!d1.is_final);

    // Record a second sample and extract final delta.
    {
        let mut agg = runner.histogram_aggregator().lock().unwrap();
        agg.record_sample(stamp, key.clone(), 4_500).unwrap();
        agg.record_counters(
            stamp,
            CounterDelta {
                http_reqs_total: 1,
                ..Default::default()
            },
        );
    }
    let d2 = extractor
        .extract_from_runner(&runner, "w1", "r1", 200, true)
        .unwrap()
        .expect("final delta");
    assert_eq!(d2.bucket_seq, 2);
    assert_eq!(d2.http_reqs, 1);
    assert!(d2.is_final);

    // Runner's internal aggregator must remain untouched (still 2 samples).
    assert_eq!(
        runner
            .histogram_aggregator()
            .lock()
            .unwrap()
            .by_key(&key)
            .unwrap()
            .len(),
        2
    );

    let mut merger = ClusterMetricsMerger::new().unwrap();
    merger.merge_delta(&d1).unwrap();
    merger.merge_delta(&d2).unwrap();
    assert_eq!(merger.total_http_reqs(), 2);
    assert_eq!(merger.histogram().len(), 2);
    assert_eq!(merger.finished_worker_count(), 1);
}

#[test]
fn recent_errors_merge_idempotently_scrub_secrets_and_enforce_bounds() {
    let redactor = Redactor::new();
    redactor.add_global_secret("super_secret_token_999");

    let mut merger = ClusterMetricsMerger::new().unwrap();
    assert!(merger.recent_errors().is_empty());

    let long_err = format!("{} super_secret_token_999", "x".repeat(600));
    let msg_w1 = MetricsDeltaMsg {
        worker_id: "w1".to_string(),
        run_id: "r1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        recent_errors: vec![ErrorTailEntry {
            timestamp_unix_ms: 10,
            scenario: "scn super_secret_token_999".to_string(),
            step: "/items?token=secret123&ok=1".to_string(),
            status: Some(502),
            error: long_err,
            worker_id: String::new(),
        }],
        ..Default::default()
    };
    assert_eq!(
        merger
            .merge_delta_with_redactor(&msg_w1, Some(&redactor))
            .unwrap(),
        MergeOutcome::Merged
    );
    // Duplicate bucket must not duplicate recent_errors.
    assert_eq!(
        merger
            .merge_delta_with_redactor(&msg_w1, Some(&redactor))
            .unwrap(),
        MergeOutcome::DuplicateIgnored
    );
    let tail = merger.recent_errors();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].worker_id, "w1");
    assert!(!tail[0].scenario.contains("super_secret_token_999"));
    assert!(tail[0].scenario.contains("[REDACTED]"));
    assert!(!tail[0].step.contains("secret123"));
    assert!(tail[0].step.contains("[REDACTED]"));
    assert_eq!(tail[0].error.chars().count(), LIVE_ERROR_MESSAGE_MAX_CHARS);
    assert!(!tail[0].error.contains("super_secret_token_999"));

    // Push 25 more entries across w2 to verify 20-entry FIFO bound retaining newest 20.
    let batch: Vec<ErrorTailEntry> = (1..=25)
        .map(|i| ErrorTailEntry {
            timestamp_unix_ms: 100 + i,
            scenario: "s".to_string(),
            step: format!("step-{i}"),
            status: Some(500),
            error: format!("err-{i}"),
            worker_id: "w2".to_string(),
        })
        .collect();
    let msg_w2 = MetricsDeltaMsg {
        worker_id: "w2".to_string(),
        run_id: "r1".to_string(),
        bucket_seq: 1,
        elapsed_ms: 200,
        recent_errors: batch,
        ..Default::default()
    };
    assert_eq!(
        merger
            .merge_delta_with_redactor(&msg_w2, Some(&redactor))
            .unwrap(),
        MergeOutcome::Merged
    );
    let bounded = merger.recent_errors();
    assert_eq!(bounded.len(), LIVE_ERROR_TAIL_CAP);
    assert_eq!(bounded[0].step, "step-6");
    assert_eq!(bounded[19].step, "step-25");
    assert_eq!(bounded[19].worker_id, "w2");
}
