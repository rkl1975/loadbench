use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::grpc::{CoordinatorState, WorkerRuntimeState};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::config::{self, EnvOptions, ProcessEnv, Spec};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use tokio::sync::watch;

use super::super::coordinator::derive_cluster_workload;

#[test]
fn mixed_specs_shard_connections_only_for_grpc_or_ws_steps() {
    let workload = |steps: &str, connections| {
        let yaml = format!(
            "version: \"1\"\nkind: mixed\ntarget: \"https://api.example.com\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 6, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        let doc = config::validate_str(&yaml).unwrap();
        let spec: Spec = serde_json::from_value(doc.value).unwrap();
        derive_cluster_workload(
            &spec,
            &OperatorPolicy::default().intersect(&spec.safety),
            connections,
        )
        .4
    };
    assert_eq!(workload("      - get: \"/\"\n", Some(2)), None);
    assert_eq!(workload("      - ws: {}\n", Some(2)), Some(2));
    assert_eq!(workload("      - grpc: { method: a.B/C }\n", None), Some(6));
}

#[test]
fn derive_cluster_workload_arrival_rate_computes_non_zero_max_in_flight() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "const_arr"
    executor: "constant-arrival-rate"
    rate: 12
    duration: "1s"
  - name: "ramp_arr"
    executor: "ramping-arrival-rate"
    start_rate: 5
    end_rate: 25
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let doc = config::validate_str(yaml).unwrap();
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    let effective = OperatorPolicy::default().intersect(&spec.safety);
    let (rate, vus, max_in_flight, max_rps, _, _) =
        derive_cluster_workload(&spec, &effective, None);
    assert_eq!(rate, 25);
    assert_eq!(vus, 0);
    assert_eq!(max_in_flight, Some(64));
    assert_eq!(max_rps, None);
}

#[test]
fn derive_cluster_workload_preserves_none_zero_and_positive_ceilings() {
    let parse_spec = |yaml: &str| -> Spec {
        let doc = config::validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    // 1. Plain constant-vus with no ceilings produces None for both max_in_flight and max_rps.
    let vu_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let uncapped = OperatorPolicy::default().intersect(&vu_spec.safety);
    let (rate, vus, mif, mrps, conns, _) = derive_cluster_workload(&vu_spec, &uncapped, None);
    assert_eq!((rate, vus, mif, mrps, conns), (0, 4, None, None, None));

    // 2. Policy/CLI Some(0) ceilings on constant-vus preserve Some(0).
    let zero_policy = OperatorPolicy {
        max_in_flight: Some(0),
        max_rps: Some(0),
        ..OperatorPolicy::default()
    }
    .intersect(&vu_spec.safety);
    let (_, _, mif_zero, mrps_zero, _, _) = derive_cluster_workload(&vu_spec, &zero_policy, None);
    assert_eq!(mif_zero, Some(0));
    assert_eq!(mrps_zero, Some(0));

    // 3. Policy Some(n) caps constant-vus demand cleanly.
    let capped_policy = OperatorPolicy {
        max_in_flight: Some(2),
        max_rps: Some(50),
        ..OperatorPolicy::default()
    }
    .intersect(&vu_spec.safety);
    let (_, _, mif_cap, mrps_cap, _, _) = derive_cluster_workload(&vu_spec, &capped_policy, None);
    assert_eq!(mif_cap, Some(2));
    assert_eq!(mrps_cap, Some(50));

    // 4. Phase-level explicit max_in_flight: 0 on VU or arrival-rate phase preserves Some(0).
    let phase_zero_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_phase_zero = OperatorPolicy::default().intersect(&phase_zero_spec.safety);
    let (_, _, mif_pz, mrps_pz, _, _) =
        derive_cluster_workload(&phase_zero_spec, &eff_phase_zero, None);
    assert_eq!(mif_pz, Some(0));
    assert_eq!(mrps_pz, None);

    // 5. Arrival-rate spec clamped by policy Some(0) and Some(10).
    let arr_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_arr_zero = OperatorPolicy {
        max_in_flight: Some(0),
        max_rps: Some(0),
        ..OperatorPolicy::default()
    }
    .intersect(&arr_spec.safety);
    let (_, _, arr_mif0, arr_rps0, _, _) = derive_cluster_workload(&arr_spec, &eff_arr_zero, None);
    assert_eq!(arr_mif0, Some(0));
    assert_eq!(arr_rps0, Some(0));

    let eff_arr_10 = OperatorPolicy {
        max_in_flight: Some(10),
        max_rps: Some(15),
        ..OperatorPolicy::default()
    }
    .intersect(&arr_spec.safety);
    let (_, _, arr_mif10, arr_rps15, _, _) = derive_cluster_workload(&arr_spec, &eff_arr_10, None);
    assert_eq!(arr_mif10, Some(10));
    assert_eq!(arr_rps15, Some(15));
}

#[test]
fn derive_cluster_workload_multiphase_preserves_uncapped_vu_demand_and_phase_zero_cap() {
    use loadbench_cluster::grpc::apply_slice_to_worker_spec;

    let parse_spec = |yaml: &str| -> Spec {
        let doc = config::validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    // 1. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 0).
    let vu_mixed = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let uncapped = OperatorPolicy::default().intersect(&vu_mixed.safety);
    let (rate, vus, mif, mrps, conns, dur) = derive_cluster_workload(&vu_mixed, &uncapped, None);
    assert_eq!(
        (rate, vus, mif, mrps, conns, dur),
        (0, 10, Some(10), None, None, 2000)
    );

    let mut worker_vu_mixed = vu_mixed.clone();
    apply_slice_to_worker_spec(&mut worker_vu_mixed, 0, 5, Some(5), None);
    assert_eq!(worker_vu_mixed.phases[0].vus, Some(5));
    assert_eq!(worker_vu_mixed.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_vu_mixed.phases[1].vus, Some(2));
    assert_eq!(worker_vu_mixed.phases[1].max_in_flight, Some(0));

    // 2. Uncapped constant-vus (10) + constant-arrival-rate (rate: 5, max_in_flight: 0).
    let vu_plus_arr_zero = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_arr_zero = OperatorPolicy::default().intersect(&vu_plus_arr_zero.safety);
    let (rate2, vus2, mif2, mrps2, conns2, dur2) =
        derive_cluster_workload(&vu_plus_arr_zero, &eff_arr_zero, None);
    assert_eq!(
        (rate2, vus2, mif2, mrps2, conns2, dur2),
        (5, 10, Some(10), None, None, 2000)
    );

    let mut worker_vu_arr = vu_plus_arr_zero.clone();
    apply_slice_to_worker_spec(&mut worker_vu_arr, 3, 5, Some(5), None);
    assert_eq!(worker_vu_arr.phases[0].vus, Some(5));
    assert_eq!(worker_vu_arr.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_vu_arr.phases[1].rate, Some(3));
    assert_eq!(worker_vu_arr.phases[1].max_in_flight, Some(0));

    // 3. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 2).
    let vu_plus_capped_vu = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "capped_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 2
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_capped = OperatorPolicy::default().intersect(&vu_plus_capped_vu.safety);
    let (_, vus3, mif3, _, _, _) = derive_cluster_workload(&vu_plus_capped_vu, &eff_capped, None);
    assert_eq!((vus3, mif3), (10, Some(10)));

    let mut worker_capped = vu_plus_capped_vu;
    apply_slice_to_worker_spec(&mut worker_capped, 0, 5, Some(5), None);
    assert_eq!(worker_capped.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_capped.phases[1].max_in_flight, Some(2));
}

#[test]
fn derive_cluster_workload_multiphase_e2e_dispatch_and_worker_execution() {
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{
        connect_coordinator_client, run_worker_session, spawn_coordinator_server,
    };
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "active_vu"
    executor: "constant-vus"
    vus: 4
    duration: "150ms"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        );
        let spec = config::validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let effective = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        })
        .intersect(&spec.safety);
        let (rate_per_sec, vus, max_in_flight, max_rps, connections, total_duration_ms) =
            derive_cluster_workload(&spec, &effective, None);
        assert_eq!(rate_per_sec, 5);
        assert_eq!(vus, 4);
        assert_eq!(max_in_flight, Some(4));
        assert_eq!(max_rps, None);

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-cli-multiphase-e2e",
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
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        let w_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_w_tx, w_rx) = watch::channel(false);
        let w_sec = sec.clone();
        let w_st = Arc::clone(&w_state);
        let w_handle = tokio::spawn(async move {
            run_worker_session(&w_sec, "w1".to_string(), ceiling, w_st, w_rx).await
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        let require_ceiling_presence = max_in_flight.is_some() || max_rps.is_some();
        assert!(require_ceiling_presence);
        coord_state
            .check_and_bind_feature_parity_with_workload(
                &spec,
                &effective,
                require_ceiling_presence,
            )
            .await
            .unwrap();

        // Late-joining worker missing ceiling_presence must be rejected at register_worker
        // and control_stream once bound.
        let (mut legacy_client, _) = connect_coordinator_client(&sec).await.unwrap();
        let reg = legacy_client
            .register_worker(RegisterWorkerRequest {
                worker_id: "legacy-late".to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures {
                    ceiling_presence: false,
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!reg.accepted);
        assert!(reg.reason.contains("ceiling-presence"), "{}", reg.reason);
        let ctrl_err = legacy_client
            .control_stream(ControlSubscribeRequest {
                worker_id: "legacy-late".to_string(),
                join_token: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(ctrl_err.code(), tonic::Code::FailedPrecondition);

        let (delivered, _) = coord_state
            .try_broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-cli-multiphase-e2e".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec,
                vus,
                max_in_flight: max_in_flight.unwrap_or(0),
                max_rps: max_rps.unwrap_or(0),
                max_in_flight_limit: max_in_flight,
                max_rps_limit: max_rps,
                duration_ms: total_duration_ms,
                spec_yaml,
                connections,
                ..StartRunCommand::default()
            })
            .await
            .unwrap();
        assert_eq!(delivered, 1);

        tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "active VU phase must execute HTTP requests when another phase has max_in_flight=0"
        );
        assert!(coord_state.total_http_reqs() >= 1);
        assert_eq!(w_state.effective_max_in_flight.load(Ordering::SeqCst), 4);

        let _ = coord_state
            .broadcast_stop("run-cli-multiphase-e2e", "done")
            .await;
        drop(legacy_client);
        let _ = tokio::time::timeout(Duration::from_secs(2), w_handle).await;
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        srv_handle.abort();
    });
}
