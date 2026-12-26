//! Cluster worker feature-parity preflight, TOCTOU bind checks, and protocol/LLM/object-store gating tests.

#[cfg(feature = "protocols")]
use crate::common;

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::grpc::{
    CoordinatorState, connect_coordinator_client, spawn_coordinator_server,
};
use loadbench_cluster::{ClusterError, EndpointSecurityConfig};
use tokio::sync::watch;

#[tokio::test]
async fn worker_feature_parity_handshake_aborts_preflight_naming_worker_and_feature() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-parity-test",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // Register a slim worker advertising all optional features = false.
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-slim-01".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: false,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let parse_spec = |yaml: &str| -> Spec {
        let doc = validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    let grpc_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "test.echo.v1.EchoService/Echo"
"#,
    );

    let err = coord_state
        .check_worker_feature_parity(&grpc_spec)
        .await
        .unwrap_err();
    if cfg!(feature = "protocols") {
        let msg = err.to_string();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch {
                    ref worker_id,
                    ref feature,
                    ..
                } if worker_id == "worker-slim-01" && feature == "protocols"
            ),
            "expected FeatureParityMismatch for worker-slim-01/protocols, got: {msg}"
        );
        assert!(msg.contains("worker-slim-01"));
        assert!(msg.contains("protocols"));
    } else {
        assert!(matches!(err, ClusterError::Config(_)));
    }

    // Check remaining 3 features when compiled into coordinator.
    #[cfg(all(feature = "http3", feature = "telemetry", feature = "scripting"))]
    {
        let h3_spec = parse_spec(
            r#"
version: "1"
kind: "http3"
target: "https://127.0.0.1:4433"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let err_h3 = coord_state
            .check_worker_feature_parity(&h3_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_h3,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "http3"
        ));

        let tel_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
telemetry:
  metrics_server:
    bind: "127.0.0.1:9090"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let err_tel = coord_state
            .check_worker_feature_parity(&tel_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_tel,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "telemetry"
        ));

        let script_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request: "fn before_request(req) { req }"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let err_script = coord_state
            .check_worker_feature_parity(&script_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_script,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "scripting"
        ));
    }

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn feature_parity_toctou_rejects_late_slim_worker_after_bind() {
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    let dir = common::temp_certs_dir("toctou_parity");
    let proto_path = dir.join("echo.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package test.echo.v1;
service EchoService { rpc Echo(EchoMsg) returns (EchoMsg); }
message EchoMsg { string message = 1; }
"#,
    )
    .unwrap();
    let yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "test.echo.v1.EchoService/Echo"
"#,
        proto_path.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let coord_state = Arc::new(CoordinatorState::new(
        "run-toctou",
        Duration::from_millis(100),
        None,
    ));
    let (coord_tx, coord_rx) = watch::channel(false);
    let (coord_addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        coord_rx,
    )
    .await
    .unwrap();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{coord_addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // 1. w-full registers with all features and binds parity for the gRPC spec.
    let reg_full = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-full".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_full.accepted);

    coord_state
        .check_and_bind_feature_parity(&spec)
        .await
        .unwrap();

    // 2. Late slim worker missing `protocols` must be rejected by register_worker (accepted: false).
    let reg_late_slim = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-late-slim".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures {
                protocols: false,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reg_late_slim.accepted);
    assert!(reg_late_slim.reason.contains("protocols"));
    assert_eq!(coord_state.worker_count().await, 1);

    // 3. Unregistered worker attempting to open ControlStream directly is rejected.
    let err_ctrl = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-unregistered".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_ctrl.code(), tonic::Code::FailedPrecondition);

    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

#[tokio::test]
async fn pre_v05_workers_are_refused_for_specs_using_v05_fields() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();
    let coord_state = Arc::new(CoordinatorState::new(
        "run-m5-parity",
        Duration::from_millis(100),
        None,
    ));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, _server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    // A v0.4 worker: every Cargo feature, but no `m5_spec` (it predates the field).
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-v04".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let spec = |steps: &str| -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        serde_json::from_value(validate_str(&yaml).unwrap().value).unwrap()
    };
    // Plain v0.4 specs still run on the old worker.
    coord_state
        .check_worker_feature_parity(&spec("      - get: /\n"))
        .await
        .unwrap();
    for steps in [
        "      - get: /\n        checks: [{ graphql_no_errors: true }]\n",
        "      - get: /\n        extract: { s: { header: x-session } }\n",
    ] {
        let err = coord_state
            .check_worker_feature_parity(&spec(steps))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                    if worker_id == "worker-v04" && feature == "m5-spec"
            ),
            "{steps}: {err}"
        );
    }
    let mut mixed = spec("      - get: /\n");
    mixed.kind = loadbench_core::config::SpecKind::Mixed;
    assert!(
        coord_state
            .check_worker_feature_parity(&mixed)
            .await
            .is_err()
    );
}

// The coordinator itself needs the `llm` feature to accept an LLM spec; a slim coordinator
// refuses it earlier with `UnsupportedFeature`, before any worker parity check.
#[cfg(feature = "llm")]
#[tokio::test]
async fn workers_without_llm_are_refused_for_llm_specs() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();
    let coord_state = Arc::new(CoordinatorState::new(
        "run-llm-parity",
        Duration::from_millis(100),
        None,
    ));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, _server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    // Every feature except `llm`.
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-llm".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                m5_spec: true,
                wasm_hooks: false,
                llm: false,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
                strict_feeder_bundles: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let llm_spec: Spec = serde_json::from_value(
        validate_str(
            "version: \"1\"\nkind: llm\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - sse: { path: /v1/chat/completions, json: { model: test-model } }\n",
        )
        .unwrap()
        .value,
    )
    .unwrap();
    let err = coord_state
        .check_worker_feature_parity(&llm_spec)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                if worker_id == "worker-no-llm" && feature == "llm"
        ),
        "{err}"
    );
}

#[cfg(feature = "llm")]
#[tokio::test]
async fn required_spec_features_and_policy_parity_enforce_llm_for_cost_controls() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::{ControlSubscribeRequest, RegisterWorkerRequest};
    use loadbench_core::config::{Spec, required_spec_features, validate_str};
    use loadbench_core::safety::{EffectivePolicy, ModelPricing};

    let parse_spec =
        |yaml: &str| -> Spec { serde_json::from_value(validate_str(yaml).unwrap().value).unwrap() };

    let plain_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );
    let cost_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nsafety:\n  max_estimated_cost_usd: 1.0\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );
    let priced_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\npricing:\n  test-model: { input_per_1m: 1, output_per_1m: 2 }\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );

    assert!(required_spec_features(&plain_spec).is_empty());
    assert!(
        required_spec_features(&cost_spec)
            .iter()
            .any(|(f, _, _)| *f == "llm")
    );
    assert!(
        required_spec_features(&priced_spec)
            .iter()
            .any(|(f, _, _)| *f == "llm")
    );

    let coord_state = Arc::new(CoordinatorState::new(
        "run-policy-parity",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-llm".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                m5_spec: true,
                wasm_hooks: false,
                llm: false,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
                strict_feeder_bundles: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    for spec in [&cost_spec, &priced_spec] {
        let err = coord_state
            .check_worker_feature_parity(spec)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                    if worker_id == "worker-no-llm" && feature == "llm"
            ),
            "{err}"
        );
    }

    coord_state
        .check_worker_feature_parity(&plain_spec)
        .await
        .unwrap();

    let cap_policy = EffectivePolicy {
        max_estimated_cost_usd: Some(1_000),
        ..Default::default()
    };
    let err = coord_state
        .check_worker_feature_parity_with_policy(&plain_spec, &cap_policy)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
            if worker_id == "worker-no-llm" && feature == "llm"
    ));

    let mut pricing_policy = EffectivePolicy::default();
    pricing_policy.pricing.insert(
        "test-model".to_string(),
        ModelPricing {
            input_per_1m: 1_000,
            output_per_1m: 2_000,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    let err = coord_state
        .check_and_bind_feature_parity_with_policy(&plain_spec, &pricing_policy)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
            if worker_id == "worker-no-llm" && feature == "llm"
    ));

    // ControlStream rejects unregistered workers even before any non-empty feature binding.
    let err_unreg = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "never-registered".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_unreg.code(), tonic::Code::FailedPrecondition);

    let _ = shutdown_tx.send(true);
    let _ = server.await;
}

#[cfg(feature = "object-store")]
#[tokio::test]
async fn object_store_feature_parity_rejects_slim_worker_at_preflight_and_bind() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, required_spec_features, validate_str};

    let spec: Spec = serde_json::from_value(
        validate_str(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "s3://bucket/users.csv"
    mode: "shared"
phases:
  - { name: "p", executor: "constant-vus", vus: 1, duration: "1s" }
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#,
        )
        .unwrap()
        .value,
    )
    .unwrap();
    assert!(
        required_spec_features(&spec)
            .iter()
            .any(|(f, _, _)| *f == "object-store")
    );

    let coord_state = Arc::new(CoordinatorState::new(
        "run-obj-parity",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // Slim worker lacking `object_store`.
    let reg_slim = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-obj".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                llm: true,
                m5_spec: true,
                wasm_hooks: true,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
                strict_feeder_bundles: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_slim.accepted);

    let err = coord_state
        .check_worker_feature_parity(&spec)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                if worker_id == "worker-no-obj" && feature == "object-store"
        ),
        "{err}"
    );

    // Late slim worker is also refused after parity is bound with a full worker.
    let coord2 = Arc::new(CoordinatorState::new(
        "run-obj-bind",
        Duration::from_millis(100),
        None,
    ));
    let (tx2, rx2) = watch::channel(false);
    let (addr2, srv2) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord2),
        None,
        rx2,
    )
    .await
    .unwrap();
    let (mut c2, _) = connect_coordinator_client(&EndpointSecurityConfig {
        endpoint: format!("http://{addr2}"),
        ..sec
    })
    .await
    .unwrap();
    let reg_full = c2
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-full".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                llm: true,
                m5_spec: true,
                wasm_hooks: true,
                feeder_sharding: true,
                object_store: true,
                ceiling_presence: true,
                per_phase_sharding: true,
                strict_feeder_bundles: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_full.accepted);
    coord2.check_and_bind_feature_parity(&spec).await.unwrap();

    let reg_late_slim = c2
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-late-no-obj".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures {
                object_store: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reg_late_slim.accepted);
    assert!(
        reg_late_slim.reason.contains("object-store"),
        "{reg_late_slim:?}"
    );

    let _ = shutdown_tx.send(true);
    let _ = server.await;
    let _ = tx2.send(true);
    let _ = srv2.await;
}
