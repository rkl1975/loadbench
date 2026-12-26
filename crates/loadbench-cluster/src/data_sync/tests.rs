use std::path::Path;
use std::time::{Duration, Instant};

use loadbench_core::config::Spec;

use super::*;
use crate::coordinator::WorkerSlice;

#[test]
fn cost_cap_shards_floor_cap_over_workers() {
    assert_eq!(shard_cost_cap_nano(None, 4), None);
    assert_eq!(shard_cost_cap_nano(Some(1_000), 0), None);
    assert_eq!(shard_cost_cap_nano(Some(1_000), 1), Some(1_000));
    assert_eq!(shard_cost_cap_nano(Some(1_000), 3), Some(333));
    assert_eq!(shard_cost_cap_nano(Some(2), 3), Some(0));
    assert_eq!(shard_cost_cap_nano(Some(u64::MAX), 2), Some(u64::MAX / 2));
    // The sum of every shard never exceeds the global cap.
    for cap in [1u64, 7, 999, 1_000_000_007, 5_000_000_000] {
        for w in 1usize..=17 {
            let shard = shard_cost_cap_nano(Some(cap), w).unwrap();
            assert!(u128::from(shard) * w as u128 <= u128::from(cap));
            assert_eq!(shard, cap / w as u64);
        }
    }
}

#[test]
fn chunking_and_reassembly_respects_1mb_limit() {
    let size = 2 * 1024 * 1024 + 345_678;
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

    let bundle = FeederBundle::from_bytes(
        "users",
        "users.csv",
        &payload,
        DEFAULT_MAX_BUNDLE_BYTES,
        false,
    )
    .expect("bundle within 50 MB limit");

    assert_eq!(bundle.chunk_count(), 3);
    for idx in 0..bundle.chunk_count() {
        let chunk = bundle.chunk_at("run-1", idx).expect("chunk in bounds");
        assert!(chunk.data.len() <= MAX_FEEDER_CHUNK_BYTES);
    }

    let proto_chunks = bundle.to_proto_chunks("run-1");
    assert_eq!(proto_chunks.len(), 3);
    assert!(!proto_chunks[0].is_last);
    assert!(!proto_chunks[1].is_last);
    assert!(proto_chunks[2].is_last);

    let mut assembler = FeederBundleAssembler::new();
    for (idx, chunk) in proto_chunks.into_iter().enumerate() {
        let res = assembler.push_chunk(chunk).expect("valid chunk");
        if idx < 2 {
            assert!(res.is_none());
        } else {
            let reassembled = res.expect("final chunk returns full payload");
            assert_eq!(reassembled, payload);
        }
    }
}

#[test]
fn tampered_chunk_fails_sha256_verification() {
    let payload = vec![b'a'; 1024];
    let bundle = FeederBundle::from_bytes(
        "users",
        "users.csv",
        &payload,
        DEFAULT_MAX_BUNDLE_BYTES,
        false,
    )
    .unwrap();
    let mut proto_chunks = bundle.to_proto_chunks("run-1");
    proto_chunks[0].data[0] ^= 0xFF;

    let mut assembler = FeederBundleAssembler::new();
    let err = assembler.push_chunk(proto_chunks.remove(0)).unwrap_err();
    assert!(matches!(err, DataSyncError::BundleChecksumMismatch { .. }));
}

#[test]
fn local_bundle_over_50mb_rejected_with_exit_3() {
    let over_limit = vec![0u8; (DEFAULT_MAX_BUNDLE_BYTES as usize) + 1];
    let err = FeederBundle::from_bytes(
        "huge",
        "huge.csv",
        &over_limit,
        DEFAULT_MAX_BUNDLE_BYTES,
        false,
    )
    .unwrap_err();
    assert!(matches!(err, DataSyncError::BundleTooLarge { .. }));
    assert_eq!(err.exit_code(), 3);

    // Shared/object storage bypasses local bundle size rejection.
    let allowed = FeederBundle::from_bytes(
        "huge",
        "huge.csv",
        &over_limit,
        DEFAULT_MAX_BUNDLE_BYTES,
        true,
    );
    assert!(allowed.is_ok());

    // Remote object_store URIs are not rejected by local bundle pre-flight.
    assert_eq!(
        validate_local_bundle_size(
            Path::new("s3://bucket/huge.csv"),
            DEFAULT_MAX_BUNDLE_BYTES,
            false
        )
        .unwrap(),
        0
    );
}

#[test]
fn secret_set_propagates_to_worker_arc_swap_taint_set() {
    let store = WorkerSecretStore::default();
    let s1 = SecretSet::new(
        1,
        vec![
            SecretEntry {
                name: "api_token".to_string(),
                value: "tok_alpha_secret_123".to_string(),
                is_secret: true,
            },
            SecretEntry {
                name: "tenant_id".to_string(),
                value: "tenant-42".to_string(),
                is_secret: false,
            },
        ],
    );
    assert!(store.apply_secret_set(s1.clone()));
    assert_eq!(store.current_secret_set().version, 1);
    assert!(store.current_taints().contains("tok_alpha_secret_123"));
    assert!(!store.current_taints().contains("tenant-42"));
    assert!(store.redactor().is_globally_tainted("tok_alpha_secret_123"));
    assert_eq!(
        store.redactor().scrub_str("auth=tok_alpha_secret_123"),
        "auth=[REDACTED]"
    );
    assert_eq!(
        store.shared_vars().load().get("api_token"),
        Some("tok_alpha_secret_123")
    );

    // Debug representation must redact secret values.
    let dbg = format!("{:?}", s1.entries[0]);
    assert!(!dbg.contains("tok_alpha_secret_123"));
    assert!(dbg.contains("[REDACTED]"));

    // Stale version is ignored.
    assert!(!store.apply_secret_set(s1));

    // Newer version updates arc-swap taint set & redactor.
    let s2 = SecretSet::new(
        2,
        vec![SecretEntry {
            name: "api_token".to_string(),
            value: "tok_beta_secret_456".to_string(),
            is_secret: true,
        }],
    );
    assert!(store.apply_secret_set(s2));
    assert_eq!(store.current_secret_set().version, 2);
    assert!(store.current_taints().contains("tok_beta_secret_456"));
    assert!(store.redactor().is_globally_tainted("tok_beta_secret_456"));
}

#[test]
fn per_vu_global_vu_offset_assignment_is_disjoint() {
    let slices = vec![
        WorkerSlice {
            worker_id: "worker-b".to_string(),
            rate_per_sec: 100,
            vus: 3,
            max_in_flight: Some(10),
            max_rps: Some(100),
            connections: Some(3),
        },
        WorkerSlice {
            worker_id: "worker-a".to_string(),
            rate_per_sec: 100,
            vus: 4,
            max_in_flight: Some(10),
            max_rps: Some(100),
            connections: Some(4),
        },
        WorkerSlice {
            worker_id: "worker-c".to_string(),
            rate_per_sec: 100,
            vus: 3,
            max_in_flight: Some(10),
            max_rps: Some(100),
            connections: Some(3),
        },
    ];

    let offsets = assign_global_vu_offsets(&slices);
    assert_eq!(offsets.get("worker-a"), Some(&0));
    assert_eq!(offsets.get("worker-b"), Some(&4));
    assert_eq!(offsets.get("worker-c"), Some(&7));
}

#[test]
fn unique_dynamic_batch_leasing_quarantines_crashed_mid_batch_without_duplication() {
    let now = Instant::now();
    let mut leaser = UniqueBatchLeaser::new("users", 20, 5, Duration::from_secs(5));

    // Worker 1 leases two batches: [0, 5) and [5, 10).
    let b1 = leaser.lease_batch("w1", None, now).unwrap();
    let b2 = leaser.lease_batch("w1", None, now).unwrap();
    assert_eq!((b1.start_row, b1.end_row), (0, 5));
    assert_eq!((b2.start_row, b2.end_row), (5, 10));

    // Worker 1 starts batch 1 and consumes 3 rows [0, 3), then crashes before finishing.
    assert!(leaser.ack_progress("w1", b1.lease_id, 3, false, now));

    // Lease expires at now + 5s.
    let later = now + Duration::from_secs(6);
    let report = leaser.expire_stale_leases(later);

    // [0, 3) was already consumed (never duplicated); [3, 5) is quarantined; [5, 10) is re-leased.
    assert_eq!(report.quarantined_ranges.len(), 1);
    assert_eq!(report.quarantined_ranges[0].start_row, 3);
    assert_eq!(report.quarantined_ranges[0].end_row, 5);
    assert_eq!(
        report.re_leased_ranges,
        vec![RowRange {
            start_row: 5,
            end_row: 10
        }]
    );

    // Worker 2 leases all remaining available batches: [5, 10), [10, 15), [15, 20).
    let mut w2_rows = Vec::new();
    while let Some(lease) = leaser.lease_batch("w2", None, later) {
        for r in lease.start_row..lease.end_row {
            w2_rows.push(r);
        }
        assert!(leaser.ack_progress(
            "w2",
            lease.lease_id,
            lease.end_row - lease.start_row,
            true,
            later
        ));
    }
    assert_eq!(
        w2_rows,
        vec![5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
    );
    assert!(leaser.is_exhausted());
}

#[test]
fn unique_leaser_rejects_ack_from_non_owner() {
    let now = Instant::now();
    let mut leaser = UniqueBatchLeaser::new("users", 10, 5, Duration::from_secs(5));
    let b = leaser.lease_batch("w1", None, now).unwrap();
    assert_eq!(leaser.lease_owner(b.lease_id), Some("w1"));
    // w2 can neither complete nor extend w1's batch.
    assert!(!leaser.ack_progress("w2", b.lease_id, 5, true, now));
    assert_eq!(leaser.active_lease_count(), 1);
    let report = leaser.expire_stale_leases(now + Duration::from_secs(6));
    assert_eq!(report.expired_lease_ids, vec![b.lease_id]);
    // The owner's ack works.
    let b2 = leaser.lease_batch("w1", None, now).unwrap();
    assert!(leaser.ack_progress("w1", b2.lease_id, 5, true, now));
    assert_eq!(leaser.lease_owner(b2.lease_id), None);
}

#[test]
fn proto_bundle_inline_and_chunked_stream_assembly_with_sha256_verification() {
    // Inline <= 1 MiB
    let small = vec![42u8; 4_096];
    let inline_bundle =
        ProtoBundleData::from_bytes("echo", &small, DEFAULT_MAX_BUNDLE_BYTES).unwrap();
    let pb_inline = inline_bundle.to_proto_bundle();
    assert!(!pb_inline.streamed);
    assert_eq!(pb_inline.descriptor_set_bytes, small);
    assert_eq!(verify_inline_proto_bundle(&pb_inline).unwrap(), small);

    // Tampered inline SHA-256 fails verification
    let mut tampered_inline = pb_inline.clone();
    tampered_inline.descriptor_set_bytes[0] ^= 0xFF;
    assert!(matches!(
        verify_inline_proto_bundle(&tampered_inline).unwrap_err(),
        DataSyncError::BundleChecksumMismatch { .. }
    ));

    // Streamed > 1 MiB
    let large_len = 2 * MAX_FEEDER_CHUNK_BYTES + 17_000;
    let large: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
    let streamed_bundle =
        ProtoBundleData::from_bytes("large", &large, DEFAULT_MAX_BUNDLE_BYTES).unwrap();
    let pb_streamed = streamed_bundle.to_proto_bundle();
    assert!(pb_streamed.streamed);
    assert!(pb_streamed.descriptor_set_bytes.is_empty());

    let chunks = streamed_bundle.to_proto_chunks("run-proto");
    assert_eq!(chunks.len(), 3);
    let mut assembler = ProtoBundleAssembler::new();
    for (idx, ch) in chunks.into_iter().enumerate() {
        let res = assembler.push_chunk(ch).unwrap();
        if idx < 2 {
            assert!(res.is_none());
        } else {
            assert_eq!(res.unwrap(), large);
        }
    }

    // Over max_bundle_bytes fails with exit code 3
    let too_big = ProtoBundleData::from_bytes("big", &large, 1024).unwrap_err();
    assert!(matches!(too_big, DataSyncError::BundleTooLarge { .. }));
    assert_eq!(too_big.exit_code(), 3);
}

#[test]
fn prepare_worker_spec_strips_lifecycle_telemetry_and_inlines_hooks() {
    let dir = std::env::temp_dir().join(format!("lb_worker_spec_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let top_hook = dir.join("top_before.rhai");
    let step_hook = dir.join("step_after.rhai");
    std::fs::write(&top_hook, "fn before_request(req) { req }").unwrap();
    std::fs::write(&step_hook, "fn after_response(resp) { resp }").unwrap();

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
setup:
  - post: "/login"
teardown:
  - post: "/logout"
auth:
  refresh_interval: "60s"
  step:
    post: "/refresh"
telemetry:
  region: "us-east-1"
  prometheus_remote_write:
    endpoint: "https://prom.example.com/write"
    headers:
      Authorization: "Bearer super-secret-prom-token"
  metrics_server:
    bind: "127.0.0.1:9090"
    auth_token: "scrape-secret"
hooks:
  before_request:
    path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "2s"
scenarios:
  - name: "s1"
    steps:
      - get: "/items"
        hooks:
          after_response:
            path: "{}"
"#,
        top_hook.display(),
        step_hook.display()
    );
    let doc = loadbench_core::config::validate_str(&yaml).unwrap();
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    let worker_spec = prepare_worker_spec(&spec).unwrap();

    // Remove original .rhai files to prove worker_spec no longer depends on local FS.
    let _ = std::fs::remove_dir_all(&dir);

    assert!(worker_spec.setup.is_empty());
    assert!(worker_spec.teardown.is_empty());
    assert!(worker_spec.auth.is_none());
    assert!(worker_spec.telemetry.is_none());

    let top_src = worker_spec.hooks.unwrap().before_request.unwrap();
    assert_eq!(
        top_src.script.as_deref(),
        Some("fn before_request(req) { req }")
    );
    assert!(top_src.path.is_none());

    let step_src = worker_spec.scenarios[0].steps[0]
        .hooks
        .as_ref()
        .unwrap()
        .after_response
        .as_ref()
        .unwrap();
    assert_eq!(
        step_src.script.as_deref(),
        Some("fn after_response(resp) { resp }")
    );
    assert!(step_src.path.is_none());
}

#[test]
fn worker_secret_store_redacts_secrets_in_debug_output() {
    let store = WorkerSecretStore::default();
    let entry_secret = format!("{}_{}", "api-tok", "synthetic-entry-secret-001");
    let taint_secret = format!("{}_{}", "taint-tok", "synthetic-taint-secret-002");
    let set = SecretSet::new(
        1,
        vec![
            SecretEntry {
                name: "auth_token".into(),
                value: entry_secret.clone(),
                is_secret: true,
            },
            SecretEntry {
                name: "public_region".into(),
                value: "us-west-2".into(),
                is_secret: false,
            },
        ],
    )
    .with_taint_secrets(vec![taint_secret.clone()]);
    assert!(store.apply_secret_set(set));

    let dbg = format!("{store:?}");
    assert!(!dbg.contains(&entry_secret), "{dbg}");
    assert!(!dbg.contains(&taint_secret), "{dbg}");
    assert!(dbg.contains("taint_values: \"<redacted>\""), "{dbg}");
    assert!(dbg.contains("shared_vars: \"<redacted>\""), "{dbg}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(dbg.contains("us-west-2"), "{dbg}");
}

#[test]
fn feeder_bundle_assembler_rejects_metadata_inconsistencies_and_trailing_chunks() {
    let payload = vec![b'x'; MAX_FEEDER_CHUNK_BYTES + 17];
    let bundle = FeederBundle::from_bytes(
        "users",
        "users.csv",
        &payload,
        DEFAULT_MAX_BUNDLE_BYTES,
        false,
    )
    .unwrap();
    assert_eq!(bundle.chunk_count(), 2);
    let c0 = bundle.chunk_at("run-a", 0).unwrap();
    let c1 = bundle.chunk_at("run-a", 1).unwrap();
    assert!(!c0.is_last);
    assert!(c1.is_last);

    let mut ok_asm = FeederBundleAssembler::with_expected(
        DEFAULT_MAX_BUNDLE_BYTES,
        "run-a",
        "users",
        bundle.total_bytes,
        &bundle.sha256_hex,
    )
    .unwrap();
    assert!(ok_asm.push_chunk(c0.clone()).unwrap().is_none());
    assert_eq!(ok_asm.push_chunk(c1.clone()).unwrap().unwrap(), payload);
    assert!(ok_asm.push_chunk(c1.clone()).is_err());

    let mut bad_run = c1.clone();
    bad_run.run_id = "run-b".into();
    let mut asm = FeederBundleAssembler::new();
    assert!(asm.push_chunk(c0.clone()).unwrap().is_none());
    assert!(asm.push_chunk(bad_run).is_err());

    let mut bad_feeder = c1.clone();
    bad_feeder.feeder_name = "other".into();
    let mut asm = FeederBundleAssembler::new();
    assert!(asm.push_chunk(c0.clone()).unwrap().is_none());
    assert!(asm.push_chunk(bad_feeder).is_err());

    let mut bad_file = c1.clone();
    bad_file.file_name = "other.csv".into();
    let mut asm = FeederBundleAssembler::new();
    assert!(asm.push_chunk(c0.clone()).unwrap().is_none());
    assert!(asm.push_chunk(bad_file).is_err());

    let mut bad_total_chunks = c1.clone();
    bad_total_chunks.total_chunks = 3;
    let mut asm = FeederBundleAssembler::new();
    assert!(asm.push_chunk(c0.clone()).unwrap().is_none());
    assert!(asm.push_chunk(bad_total_chunks).is_err());

    let mut bad_is_last = c0.clone();
    bad_is_last.is_last = true;
    assert!(
        FeederBundleAssembler::new()
            .push_chunk(bad_is_last)
            .is_err()
    );

    let mut bad_sha = c0.clone();
    bad_sha.bundle_sha256 = bundle.sha256_hex.to_ascii_uppercase();
    assert!(FeederBundleAssembler::new().push_chunk(bad_sha).is_err());

    let mut empty_sha = c0.clone();
    empty_sha.bundle_sha256.clear();
    assert!(FeederBundleAssembler::new().push_chunk(empty_sha).is_err());

    assert!(matches!(
        FeederBundleAssembler::with_expected(
            10,
            "run-a",
            "users",
            bundle.total_bytes,
            &bundle.sha256_hex,
        ),
        Err(DataSyncError::BundleTooLarge { .. })
    ));
    let mut over_cap = c0.clone();
    over_cap.total_bytes = 200;
    let mut capped_asm =
        FeederBundleAssembler::with_expected(100, "run-a", "users", 100, &bundle.sha256_hex)
            .unwrap();
    assert!(matches!(
        capped_asm.push_chunk(over_cap),
        Err(DataSyncError::BundleTooLarge { .. })
    ));

    let mut bad_order = c1.clone();
    bad_order.chunk_index = 1;
    assert!(matches!(
        FeederBundleAssembler::new().push_chunk(bad_order),
        Err(DataSyncError::UnexpectedChunkIndex {
            expected: 0,
            actual: 1
        })
    ));

    let mut short_last = c1;
    short_last.data.pop();
    let mut asm = FeederBundleAssembler::new();
    assert!(asm.push_chunk(c0.clone()).unwrap().is_none());
    assert!(matches!(
        asm.push_chunk(short_last),
        Err(DataSyncError::IncompleteBundle { .. })
    ));

    // Reject zero-byte non-final chunks and total_chunks > total_bytes flood attempts.
    let mut empty_non_last = c0.clone();
    empty_non_last.data.clear();
    assert!(
        FeederBundleAssembler::new()
            .push_chunk(empty_non_last)
            .is_err()
    );

    let mut inflated_chunks = c0;
    inflated_chunks.total_bytes = 1;
    inflated_chunks.total_chunks = u64::MAX;
    assert!(
        FeederBundleAssembler::new()
            .push_chunk(inflated_chunks)
            .is_err()
    );

    // Empty payload requires total_chunks == 1.
    let empty_bundle = FeederBundle::from_bytes("e", "e.csv", b"", 1024, false).unwrap();
    let mut bad_empty = empty_bundle.chunk_at("run-e", 0).unwrap();
    bad_empty.total_chunks = 2;
    bad_empty.is_last = false;
    assert!(FeederBundleAssembler::new().push_chunk(bad_empty).is_err());
}
