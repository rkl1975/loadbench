//! Fuzz the cluster gRPC wire boundary (M10 #161).
//!
//! Decodes arbitrary bytes as every `loadbench.cluster.v1` message a coordinator or worker
//! accepts from its peer, checks prost encode/decode round-trips, feeds decoded metric deltas
//! through `ClusterMetricsMerger::merge_delta`, decoded feeder shards through
//! `shards_from_msgs`, decoded secret updates through `SecretSet::from_proto`, and raw bytes
//! through `merge::decode_histogram_v2_deflate`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use loadbench_cluster::data_sync::SecretSet;
use loadbench_cluster::feeder_shard::shards_from_msgs;
use loadbench_cluster::merge::{ClusterMetricsMerger, decode_histogram_v2_deflate};
use loadbench_cluster::pb;
use prost::Message;

fn roundtrip<M: Message + Default + PartialEq + std::fmt::Debug>(bytes: &[u8]) -> Option<M> {
    let msg = M::decode(bytes).ok()?;
    let encoded = msg.encode_to_vec();
    assert_eq!(encoded.len(), msg.encoded_len(), "encoded_len mismatch");
    let again = M::decode(encoded.as_slice()).expect("re-decode an encoded message");
    assert_eq!(again, msg, "prost round-trip mismatch");
    Some(msg)
}

fn check_metrics_delta(msg: &pb::MetricsDeltaMsg) {
    let mut merger = ClusterMetricsMerger::new().expect("merger");
    let first = merger.merge_delta(msg);
    if first.is_ok() {
        // Idempotent on `(worker_id, bucket_seq)`.
        let second = merger.merge_delta(msg).expect("duplicate merge");
        assert_eq!(
            second,
            loadbench_cluster::merge::MergeOutcome::DuplicateIgnored
        );
        let _ = merger.latency_quantiles_ms();
        let _ = merger.step_latencies();
        let _ = merger.error_rate();
    }
}

fn check_control(cmd: &pb::ControlCommand) {
    match &cmd.payload {
        Some(pb::control_command::Payload::StartRun(start)) => {
            let _ = shards_from_msgs(&start.feeder_shards);
            // Redacting Debug impl must never panic and never print the raw spec.
            let dbg = format!("{start:?}");
            assert!(
                dbg.contains("[REDACTED;"),
                "StartRunCommand Debug must redact spec_yaml"
            );
        }
        Some(pb::control_command::Payload::SecretSet(update)) => {
            let set = SecretSet::from_proto(update);
            let _ = set.secret_values().count();
            let _ = format!("{set:?}");
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    match selector % 12 {
        0 => {
            if let Some(m) = roundtrip::<pb::MetricsDeltaMsg>(body) {
                check_metrics_delta(&m);
            }
        }
        1 => {
            if let Some(c) = roundtrip::<pb::ControlCommand>(body) {
                check_control(&c);
            }
        }
        2 => {
            let _ = roundtrip::<pb::RegisterWorkerRequest>(body);
        }
        3 => {
            let _ = roundtrip::<pb::HeartbeatRequest>(body);
        }
        4 => {
            let _ = roundtrip::<pb::ProtoBundleChunk>(body);
        }
        5 => {
            let _ = roundtrip::<pb::WasmBundleChunk>(body);
        }
        6 => {
            let _ = roundtrip::<pb::FeederBundleChunk>(body);
        }
        7 => {
            let _ = roundtrip::<pb::LeaseUniqueBatchRequest>(body);
            let _ = roundtrip::<pb::AckUniqueBatchRequest>(body);
        }
        8 => {
            let _ = roundtrip::<pb::ClusterLiveEvent>(body);
        }
        9 => {
            let _ = roundtrip::<pb::RegisterWorkerResponse>(body);
            let _ = roundtrip::<pb::MetricsAck>(body);
        }
        10 => {
            if let Some(m) = roundtrip::<pb::FeederShardMsg>(body) {
                let _ = shards_from_msgs(std::slice::from_ref(&m));
            }
        }
        _ => {
            if let Ok(hist) = decode_histogram_v2_deflate(body) {
                let _ = hist.len();
                let _ = hist.value_at_quantile(0.99);
            }
        }
    }
});
