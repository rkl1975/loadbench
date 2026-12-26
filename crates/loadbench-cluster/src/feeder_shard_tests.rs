use std::collections::BTreeMap;
use std::sync::Arc;

use loadbench_core::config::{FeederConfig, FeederMode, Spec};
use loadbench_core::safety::Redactor;

use super::*;
use crate::coordinator::WorkerSlice;
use crate::pb;

fn slice(id: &str, vus: u64) -> WorkerSlice {
    WorkerSlice {
        worker_id: id.to_string(),
        rate_per_sec: 0,
        vus,
        max_in_flight: None,
        max_rps: None,
        connections: None,
    }
}

#[test]
fn plan_orders_workers_by_id_and_round_trips() {
    let offsets: Arc<[u64]> = (0..10u64).map(|i| i * 10).collect::<Vec<_>>().into();
    let sources = vec![FeederShardSource {
        feeder_name: "users".into(),
        mode: FeederMode::Unique,
        offsets,
        file_len: 100,
    }];
    let slices = vec![slice("w-c", 1), slice("w-a", 1), slice("w-b", 1)];
    let plans = plan_feeder_shards(&sources, &slices, 7).unwrap();
    let a = shards_from_msgs(&plans["w-a"]).unwrap()["users"];
    let b = shards_from_msgs(&plans["w-b"]).unwrap()["users"];
    let c = shards_from_msgs(&plans["w-c"]).unwrap()["users"];
    assert_eq!((a.worker_index, a.row_start, a.row_end), (0, 0, 4));
    assert_eq!((b.worker_index, b.row_start, b.row_end), (1, 4, 7));
    assert_eq!((c.worker_index, c.row_start, c.row_end), (2, 7, 10));
    assert_eq!((a.byte_start, a.byte_end), (0, 40));
    assert_eq!((c.byte_start, c.byte_end), (70, 100));
}

#[test]
fn per_vu_plan_uses_sorted_vu_split() {
    let offsets: Arc<[u64]> = (0..6u64).map(|i| i * 2).collect::<Vec<_>>().into();
    let sources = vec![FeederShardSource {
        feeder_name: "f".into(),
        mode: FeederMode::PerVu,
        offsets,
        file_len: 12,
    }];
    let slices = vec![slice("b", 4), slice("a", 2)];
    let plans = plan_feeder_shards(&sources, &slices, 0).unwrap();
    let a = shards_from_msgs(&plans["a"]).unwrap()["f"];
    let b = shards_from_msgs(&plans["b"]).unwrap()["f"];
    assert_eq!((a.vu_start, a.row_start, a.row_end), (0, 0, 2));
    assert_eq!((b.vu_start, b.row_start, b.row_end), (2, 2, 6));
}

#[test]
fn shards_from_msgs_rejects_bad_input() {
    let ok = pb::FeederShardMsg {
        feeder_name: "f".into(),
        worker_index: 0,
        worker_count: 1,
        mode: "unique".into(),
        row_start: 0,
        row_end: 1,
        byte_start: 0,
        byte_end: 4,
        total_rows: 1,
        file_len: 4,
        vu_start: 0,
        seed: 1,
    };
    assert!(shards_from_msgs(std::slice::from_ref(&ok)).is_ok());
    let mut bad = ok.clone();
    bad.mode = "shared".into();
    assert!(shards_from_msgs(&[bad]).is_err());
    let mut bad = ok.clone();
    bad.worker_index = 1;
    assert!(shards_from_msgs(&[bad]).is_err());
    let mut bad = ok.clone();
    bad.byte_end = 5;
    assert!(shards_from_msgs(&[bad]).is_err());
    assert!(shards_from_msgs(&[ok.clone(), ok]).is_err());
}

#[test]
fn credentials_file_travels_as_secret_entry_and_is_preloaded_on_worker() {
    use loadbench_core::config::FeederObjectStoreConfig;
    use loadbench_core::engine::secret_files::SecretFileSource;
    const CONTENTS: &str = r#"{"type":"service_account","private_key":"test-key-not-real"}"#;
    let mut spec: Spec = serde_json::from_value(serde_json::json!({
        "version": "1",
        "kind": "http",
        "target": "http://127.0.0.1:1",
        "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
        "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
    }))
    .unwrap();
    spec.feeders.insert(
        "users".into(),
        FeederConfig {
            path: "gs://bkt/users.csv".into(),
            mode: FeederMode::Shared,
            on_exhausted: loadbench_core::config::OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some({
                let mut os = FeederObjectStoreConfig::default();
                os.credentials_file = Some("/coord/secret/sa.json".into());
                os
            }),
        },
    );
    let coord_files = SecretFileSource::preloaded(BTreeMap::from([(
        "/coord/secret/sa.json".to_string(),
        CONTENTS.as_bytes().to_vec(),
    )]));
    let entries = strip_feeder_credentials_files(&mut spec, &coord_files).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].name,
        "feeders/users/object_store/credentials_file"
    );
    assert!(entries[0].is_secret);
    assert_eq!(entries[0].value, CONTENTS);
    let wire = serde_json::to_string(&spec).unwrap();
    assert!(!wire.contains("/coord/secret/sa.json"), "{wire}");
    assert!(!wire.contains("test-key-not-real"), "{wire}");

    // Worker: contents become a pre-loaded file under the synthetic key, and are tainted.
    let mut worker_spec: Spec = serde_json::from_str(&wire).unwrap();
    let redactor = Redactor::new();
    let files = inject_feeder_object_store_secrets(&mut worker_spec, &entries, &redactor).unwrap();
    let key = feeder_credentials_file_key("users");
    assert_eq!(
        worker_spec.feeders["users"]
            .object_store
            .as_ref()
            .unwrap()
            .credentials_file
            .as_deref(),
        Some(key.as_str())
    );
    let source = SecretFileSource::preloaded(files);
    assert_eq!(&source.read(&key).unwrap()[..], CONTENTS.as_bytes());
    assert!(source.read("/coord/secret/sa.json").is_err());
    assert!(redactor.is_globally_tainted(CONTENTS));

    // Unreadable file -> error naming the feeder, never contents.
    let mut spec2: Spec = serde_json::from_str(&wire).unwrap();
    spec2
        .feeders
        .get_mut("users")
        .unwrap()
        .object_store
        .as_mut()
        .unwrap()
        .credentials_file = Some("/missing.json".into());
    let err =
        strip_feeder_credentials_files(&mut spec2, &SecretFileSource::preloaded(BTreeMap::new()))
            .unwrap_err()
            .to_string();
    assert!(err.contains("feeder 'users'"), "{err}");
}

#[test]
fn per_vu_plan_uses_max_in_flight_for_arrival_rate_and_rejects_zero_slots() {
    let offsets: Arc<[u64]> = (0..6u64).map(|i| i * 2).collect::<Vec<_>>().into();
    let sources = vec![FeederShardSource {
        feeder_name: "f".into(),
        mode: FeederMode::PerVu,
        offsets,
        file_len: 12,
    }];
    let arrival_slices = vec![
        WorkerSlice {
            worker_id: "w-b".to_string(),
            rate_per_sec: 10,
            vus: 0,
            max_in_flight: Some(4),
            max_rps: Some(10),
            connections: None,
        },
        WorkerSlice {
            worker_id: "w-a".to_string(),
            rate_per_sec: 10,
            vus: 0,
            max_in_flight: Some(2),
            max_rps: Some(10),
            connections: None,
        },
    ];
    let plans = plan_feeder_shards(&sources, &arrival_slices, 0).unwrap();
    let a = shards_from_msgs(&plans["w-a"]).unwrap()["f"];
    let b = shards_from_msgs(&plans["w-b"]).unwrap()["f"];
    assert_eq!((a.vu_start, a.row_start, a.row_end), (0, 0, 2));
    assert_eq!((b.vu_start, b.row_start, b.row_end), (2, 2, 6));

    let zero_slices = vec![slice("w-a", 0), slice("w-b", 0)];
    let err = plan_feeder_shards(&sources, &zero_slices, 0).unwrap_err();
    assert!(
        err.to_string()
            .contains("per_vu feeder requires non-zero worker vus or max_in_flight"),
        "{err}"
    );

    // Mixed-phase specs (e.g. constant-vus=1 and arrival-rate max_in_flight=3) use max(vus, max_in_flight).
    let mixed_slices = vec![
        WorkerSlice {
            worker_id: "w-a".to_string(),
            rate_per_sec: 10,
            vus: 1,
            max_in_flight: Some(3),
            max_rps: Some(10),
            connections: None,
        },
        WorkerSlice {
            worker_id: "w-b".to_string(),
            rate_per_sec: 10,
            vus: 1,
            max_in_flight: Some(3),
            max_rps: Some(10),
            connections: None,
        },
    ];
    let mixed_plans = plan_feeder_shards(&sources, &mixed_slices, 0).unwrap();
    let ma = shards_from_msgs(&mixed_plans["w-a"]).unwrap()["f"];
    let mb = shards_from_msgs(&mixed_plans["w-b"]).unwrap()["f"];
    assert_eq!((ma.vu_start, ma.row_start, ma.row_end), (0, 0, 3));
    assert_eq!((mb.vu_start, mb.row_start, mb.row_end), (3, 3, 6));
}

#[cfg(not(feature = "object-store"))]
#[tokio::test]
async fn slim_build_fails_fast_for_remote_zipf_per_vu_and_unique_feeders() {
    use loadbench_core::feeders::ObjectStoreAuthOptions;
    use loadbench_core::safety::SsrfPolicy;

    for mode in [FeederMode::Zipf, FeederMode::PerVu, FeederMode::Unique] {
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "http://127.0.0.1:1",
            "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
            "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
        }))
        .unwrap();
        spec.feeders.insert(
            "users".into(),
            FeederConfig {
                path: "s3://bucket/users.csv".into(),
                mode,
                on_exhausted: loadbench_core::config::OnExhausted::Stop,
                sensitive_columns: Vec::new(),
                object_store: None,
            },
        );
        let err = load_feeder_shard_sources(
            &spec,
            &SsrfPolicy::default(),
            &Redactor::new(),
            &ObjectStoreAuthOptions::default(),
        )
        .await
        .expect_err("remote sharded feeder must fail fast without object-store feature");
        assert!(
            err.to_string().contains("object-store"),
            "{mode:?}: expected object-store error, got {err}"
        );
    }
}

#[test]
fn base_seed_is_deterministic_per_run() {
    assert_eq!(feeder_base_seed("run-1"), feeder_base_seed("run-1"));
    assert_ne!(feeder_base_seed("run-1"), feeder_base_seed("run-2"));
}

#[test]
fn credentials_file_taints_trimmed_value_in_both_helpers() {
    use loadbench_core::config::FeederObjectStoreConfig;
    use loadbench_core::engine::secret_files::SecretFileSource;

    const TRIMMED: &str = "synthetic-trimmed-cred-val";
    const PADDED: &str = "  synthetic-trimmed-cred-val\n";
    let mut spec: Spec = serde_json::from_value(serde_json::json!({
        "version": "1",
        "kind": "http",
        "target": "http://127.0.0.1:1",
        "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
        "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
    }))
    .unwrap();
    let mut os = FeederObjectStoreConfig::default();
    os.credentials_file = Some("sa.json".into());
    spec.feeders.insert(
        "users".into(),
        FeederConfig {
            path: "gs://bucket/users.csv".into(),
            mode: FeederMode::Shared,
            on_exhausted: loadbench_core::config::OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some(os),
        },
    );

    let coord_redactor = Redactor::new();
    let files = SecretFileSource::preloaded(BTreeMap::from([(
        "sa.json".to_string(),
        PADDED.as_bytes().to_vec(),
    )]));
    taint_all_feeder_credentials(&spec, &files, &coord_redactor);
    let scrubbed_coord = coord_redactor.scrub_str(&format!("err={TRIMMED} keep=visible"));
    assert!(!scrubbed_coord.contains(TRIMMED), "{scrubbed_coord}");
    assert!(scrubbed_coord.contains("keep=visible"), "{scrubbed_coord}");

    let worker_redactor = Redactor::new();
    let entries = vec![pb::SecretEntry {
        name: "feeders/users/object_store/credentials_file".to_string(),
        value: PADDED.to_string(),
        is_secret: true,
    }];
    inject_feeder_object_store_secrets(&mut spec, &entries, &worker_redactor).unwrap();
    let scrubbed_worker = worker_redactor.scrub_str(&format!("err={TRIMMED} keep=visible"));
    assert!(!scrubbed_worker.contains(TRIMMED), "{scrubbed_worker}");
    assert!(
        scrubbed_worker.contains("keep=visible"),
        "{scrubbed_worker}"
    );
}
