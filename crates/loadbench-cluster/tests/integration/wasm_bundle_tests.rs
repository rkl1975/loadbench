//! M9 #155: content-addressed WASM hook distribution (`StreamWasmBundle`), worker-side hash /
//! size verification, worker-spec rewriting, and warm-pool reset. Loopback only.

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::data_sync::{
    MAX_WASM_BUNDLE_MODULE_BYTES, WASM_BUNDLE_CHUNK_BYTES, WasmBundle, wasm_sha256_hex,
};
#[cfg(feature = "wasm-hooks")]
use loadbench_cluster::data_sync::{
    parse_wasm_content_ref, prepare_worker_spec_with_wasm, worker_spec_wasm_hashes,
};
use loadbench_cluster::grpc::{
    CoordinatorState, WorkerRuntimeState, fetch_wasm_module_with_session, spawn_coordinator_server,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use tokio::sync::watch;

fn spec_yaml_with_wasm_path(path: &str) -> String {
    format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
hooks:
  before_request:
    wasm_path: "{path}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s"
    steps:
      - get: "/"
        hooks:
          after_response:
            wasm_path: "{path}"
"#
    )
}

#[cfg(feature = "wasm-hooks")]
fn spec_with_wasm_path(path: &str) -> loadbench_core::config::Spec {
    validate_str_with_env(
        &spec_yaml_with_wasm_path(path),
        &ProcessEnv,
        EnvOptions::default(),
    )
    .expect("valid spec")
    .spec
    .expect("materialized")
}

/// Without `wasm-hooks`, a `wasm_path` hook never reaches bundle preparation: validation
/// refuses the spec up front, so a coordinator built without the feature cannot ship one.
#[cfg(not(feature = "wasm-hooks"))]
#[test]
fn wasm_hook_spec_is_rejected_without_wasm_hooks_feature() {
    match validate_str_with_env(
        &spec_yaml_with_wasm_path("/nonexistent/hook.wasm"),
        &ProcessEnv,
        EnvOptions::default(),
    ) {
        Err(loadbench_core::config::ConfigError::UnsupportedFeature { feature, path, .. }) => {
            assert_eq!(feature, "wasm-hooks");
            assert_eq!(path, "/hooks/before_request/wasm_path");
        }
        other => panic!("expected UnsupportedFeature(wasm-hooks), got {other:?}"),
    }
}

#[test]
fn bundle_enforces_cap_and_hash() {
    let mut bundle = WasmBundle::default();
    let module = b"\0asm\x01\0\0\0fake-module-bytes".to_vec();
    let hash = bundle.insert(&module).unwrap();
    assert_eq!(hash, wasm_sha256_hex(&module));
    assert_eq!(bundle.len(), 1);
    assert!(!format!("{bundle:?}").contains("fake-module-bytes"));

    let too_big = vec![0u8; MAX_WASM_BUNDLE_MODULE_BYTES + 1];
    assert!(bundle.insert(&too_big).is_err());
    let mut worker = WasmBundle::default();
    assert!(worker.insert_verified(&hash, &too_big).is_err());

    let err = worker
        .insert_verified(&hash, b"tampered-bytes")
        .expect_err("hash mismatch must be refused");
    assert!(err.to_string().contains("mismatch"), "{err}");
    worker.insert_verified(&hash, &module).unwrap();

    let preloaded = worker.to_preloaded_modules();
    assert_eq!(
        preloaded.get(&format!("sha256:{hash}")).map(|b| b.to_vec()),
        Some(module)
    );

    let big = vec![7u8; WASM_BUNDLE_CHUNK_BYTES * 2 + 5];
    let big_hash = bundle.insert(&big).unwrap();
    let chunks = bundle.to_chunks("r1", &big_hash).unwrap();
    assert_eq!(chunks.len(), 3);
    assert!(chunks[2].is_last && !chunks[0].is_last);
    let joined: Vec<u8> = chunks.iter().flat_map(|c| c.data.clone()).collect();
    assert_eq!(joined, big);
    assert!(bundle.to_chunks("r1", "00").is_none());

    assert_eq!(bundle.clear(), 2);
    assert!(bundle.is_empty());
}

#[cfg(feature = "wasm-hooks")]
#[test]
fn worker_spec_rewrites_wasm_paths_to_content_hashes() {
    let dir = std::env::temp_dir().join(format!("lb-wasm-bundle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hook.wasm");
    let module = b"\0asm\x01\0\0\0module-for-rewrite".to_vec();
    std::fs::write(&path, &module).unwrap();

    let spec = spec_with_wasm_path(&path.display().to_string());
    // A plain path must never reach workers.
    assert!(worker_spec_wasm_hashes(&spec).is_err());

    let (worker_spec, bundle) = prepare_worker_spec_with_wasm(&spec).unwrap();
    let hash = wasm_sha256_hex(&module);
    assert_eq!(bundle.len(), 1, "identical modules are deduplicated");
    let expected = format!("sha256:{hash}");
    assert_eq!(
        worker_spec
            .hooks
            .as_ref()
            .and_then(|h| h.before_request.as_ref())
            .and_then(|s| s.wasm_path.as_deref()),
        Some(expected.as_str())
    );
    assert_eq!(parse_wasm_content_ref(&expected), Some(hash.as_str()));
    let hashes = worker_spec_wasm_hashes(&worker_spec).unwrap();
    assert_eq!(hashes.into_iter().collect::<Vec<_>>(), vec![hash]);

    let oversized = dir.join("big.wasm");
    std::fs::write(&oversized, vec![0u8; MAX_WASM_BUNDLE_MODULE_BYTES + 1]).unwrap();
    assert!(
        prepare_worker_spec_with_wasm(&spec_with_wasm_path(&oversized.display().to_string()))
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stream_wasm_bundle_round_trip_and_unknown_hash() {
    let state = Arc::new(CoordinatorState::new(
        "run-wasm",
        Duration::from_millis(100),
        None,
    ));
    let module = vec![42u8; WASM_BUNDLE_CHUNK_BYTES + 17];
    let mut bundle = WasmBundle::default();
    let hash = bundle.insert(&module).unwrap();
    state.register_wasm_bundle(bundle).await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let (addr, handle) =
        spawn_coordinator_server("127.0.0.1:0".parse().unwrap(), state, None, stop_rx)
            .await
            .unwrap();
    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let bytes = fetch_wasm_module_with_session(&mut client, "w1", "run-wasm", &hash, None)
        .await
        .expect("fetch module");
    assert_eq!(bytes, module);

    let missing = "0".repeat(64);
    assert!(
        fetch_wasm_module_with_session(&mut client, "w1", "run-wasm", &missing, None)
            .await
            .is_err()
    );

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
}

#[tokio::test]
async fn stream_wasm_bundle_supports_4mib_chunked_and_rejects_oversize() {
    assert_eq!(MAX_WASM_BUNDLE_MODULE_BYTES, 4 * 1024 * 1024);

    // > 1 MiB and <= 4 MiB (2 MiB) streams across multiple 256 KiB chunks with SHA-256 verification.
    let two_mib = 2 * 1024 * 1024;
    let mut module = Vec::with_capacity(two_mib);
    module.extend_from_slice(b"\0asm\x01\0\0\0");
    for i in module.len()..two_mib {
        module.push((i % 251) as u8);
    }

    let mut bundle = WasmBundle::default();
    let hash = bundle.insert(&module).expect("2 MiB fits within 4 MiB cap");
    let chunks = bundle.to_chunks("run-wasm-4m", &hash).unwrap();
    assert_eq!(chunks.len(), two_mib / WASM_BUNDLE_CHUNK_BYTES);
    assert!(
        chunks
            .iter()
            .all(|c| c.data.len() <= WASM_BUNDLE_CHUNK_BYTES)
    );

    // > 4 MiB is rejected by WasmBundle::insert and WasmBundle::insert_verified.
    let oversize = vec![0u8; MAX_WASM_BUNDLE_MODULE_BYTES + 1];
    let err = bundle
        .insert(&oversize)
        .expect_err("4 MiB + 1 must fail bundle cap");
    assert!(err.to_string().contains("exceeding"), "{err}");

    let state = Arc::new(CoordinatorState::new(
        "run-wasm-4m",
        Duration::from_millis(100),
        None,
    ));
    state.register_wasm_bundle(bundle).await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let (addr, handle) =
        spawn_coordinator_server("127.0.0.1:0".parse().unwrap(), state, None, stop_rx)
            .await
            .unwrap();
    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let fetched = fetch_wasm_module_with_session(&mut client, "w1", "run-wasm-4m", &hash, None)
        .await
        .expect("2 MiB StreamWasmBundle succeeds");
    assert_eq!(fetched.len(), two_mib);
    assert_eq!(wasm_sha256_hex(&fetched), hash);
    assert_eq!(fetched, module);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
}

#[tokio::test]
async fn worker_reset_clears_wasm_bundle() {
    let state = WorkerRuntimeState::new("w-reset");
    state
        .wasm_bundle
        .lock()
        .unwrap()
        .insert(b"\0asm\x01\0\0\0reset")
        .unwrap();
    let report = state.reset().await;
    assert_eq!(report.wasm_modules_cleared, 1);
    assert!(state.wasm_bundle.lock().unwrap().is_empty());
}
