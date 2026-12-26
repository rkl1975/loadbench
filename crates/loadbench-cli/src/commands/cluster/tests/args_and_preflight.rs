use std::path::PathBuf;
use std::process::ExitCode;

use super::super::{CoordinatorArgs, WorkerArgs, execute_coordinator, execute_worker};
use super::base_coordinator_args;

#[test]
fn coordinator_max_cost_usd_parses_to_exact_nano_usd_and_rejects_invalid_values() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: CoordinatorArgs,
    }

    let cli = Cli::try_parse_from(["coordinator", "--max-cost-usd", "0.5"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, Some(500_000_000));
    let cli = Cli::try_parse_from(["coordinator"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, None);
    for bad in ["0", "-2", "NaN", "inf", "abc"] {
        assert!(
            Cli::try_parse_from(["coordinator", "--max-cost-usd", bad]).is_err(),
            "--max-cost-usd {bad} must be rejected"
        );
    }
}

#[test]
fn cli_coordinator_and_worker_invalid_tls_ca_exit_3() {
    let mut c_args = base_coordinator_args("127.0.0.1:0".parse().unwrap(), None);
    c_args.tls_ca = Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem"));
    assert_eq!(execute_coordinator(&c_args), ExitCode::from(3));

    let w_args = WorkerArgs {
        connect: "http://127.0.0.1:50051".to_string(),
        ca: None,
        cert: None,
        key: None,
        token: None,
        ca_pin: None,
        max_runs: None,
        worker_id: Some("w1".to_string()),
        allow_insecure_http: true,
        policy: None,
        max_rps: None,
        max_in_flight: None,
        allow_hosts: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        tls_ca: Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem")),
        operator_strict_assets: false,
        max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
    };
    assert_eq!(execute_worker(&w_args), ExitCode::from(3));
}

#[cfg(feature = "telemetry")]
#[test]
fn cli_coordinator_telemetry_ssrf_and_non_loopback_metrics_exit_3() {
    let dir = std::env::temp_dir().join(format!("lb_cli_coord_tel_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let ssrf_spec = dir.join("ssrf_tel.yaml");
    std::fs::write(
        &ssrf_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "http://127.0.0.1:9999/api/v1/write"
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
    )
    .unwrap();
    let args_ssrf = base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(ssrf_spec));
    assert_eq!(execute_coordinator(&args_ssrf), ExitCode::from(3));

    let non_loopback_spec = dir.join("non_loopback_ms.yaml");
    std::fs::write(
        &non_loopback_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "0.0.0.0:9090"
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
    )
    .unwrap();
    let args_nl = base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(non_loopback_spec));
    assert_eq!(execute_coordinator(&args_nl), ExitCode::from(3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "protocols")]
#[test]
fn cli_coordinator_feature_parity_mismatch_exits_3() {
    use std::time::Duration;

    use loadbench_cluster::EndpointSecurityConfig;
    use loadbench_cluster::grpc::{ConnectRetryConfig, connect_coordinator_client_with_retry};
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };

    let dir = std::env::temp_dir().join(format!("lb_cli_coord_parity_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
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

    let spec_path = dir.join("grpc.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50055"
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
        ),
    )
    .unwrap();

    // Pick a free ephemeral port for the coordinator CLI invocation.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let mut args = base_coordinator_args(addr, Some(spec_path));
    args.allow_loopback = true;

    let worker_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let sec = EndpointSecurityConfig {
                endpoint: format!("http://{addr}"),
                token: None,
                allow_insecure_http: true,
                ca_cert_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                ca_pin_sha256: None,
            };
            let retry_cfg = ConnectRetryConfig {
                max_attempts: 40,
                initial_backoff: Duration::from_millis(25),
                max_backoff: Duration::from_millis(100),
                max_elapsed: Duration::from_secs(5),
                connect_timeout: Duration::from_secs(1),
            };
            let (mut client, _) = connect_coordinator_client_with_retry(&sec, retry_cfg)
                .await
                .unwrap();
            client
                .register_worker(RegisterWorkerRequest {
                    worker_id: "slim-worker-cli".to_string(),
                    join_token: String::new(),
                    max_rps_cap: 0,
                    max_in_flight_cap: 0,
                    client_time_unix_ms: 1,
                    features: Some(PbCompiledFeatures {
                        protocols: false,
                        http3: false,
                        telemetry: false,
                        scripting: false,
                        object_store: false,
                        ..Default::default()
                    }),
                })
                .await
                .unwrap();
            let mut stream = client
                .control_stream(ControlSubscribeRequest {
                    worker_id: "slim-worker-cli".to_string(),
                    join_token: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            let _ = tokio::time::timeout(Duration::from_secs(3), stream.message()).await;
        });
    });

    let code = execute_coordinator(&args);
    let _ = worker_thread.join();
    assert_eq!(code, ExitCode::from(3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_coordinator_arrival_rate_per_vu_zero_max_in_flight_exits_3() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h7_zero_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let csv_path = dir.join("users.csv");
    std::fs::write(&csv_path, "id\n1\n2\n3\n").unwrap();
    let spec_path = dir.join("arr_zero.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/{{{{users.id}}}}"
"#,
            csv_path.display()
        ),
    )
    .unwrap();

    // Bind a port first; upfront validation must fail with exit 3 before binding.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let args = base_coordinator_args(occupied_addr, Some(spec_path));
    assert_eq!(execute_coordinator(&args), ExitCode::from(3));

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "wasm-hooks")]
#[test]
fn cli_coordinator_invalid_wasm_hook_exits_3_without_binding_socket() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h8_wasm_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Case 1: missing .wasm file
    let missing_spec = dir.join("missing_wasm.yaml");
    std::fs::write(
        &missing_spec,
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "/nonexistent/loadbench_missing_hook.wasm"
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
    )
    .unwrap();

    // Keep the target socket bound: coordinator must exit 3 before attempting bind.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let args_missing = base_coordinator_args(occupied_addr, Some(missing_spec));
    assert_eq!(execute_coordinator(&args_missing), ExitCode::from(3));

    // Case 2: invalid / non-module .wasm bytes
    let bad_wasm = dir.join("bad.wasm");
    std::fs::write(&bad_wasm, b"not-a-valid-wasm-binary").unwrap();
    let bad_spec = dir.join("bad_wasm.yaml");
    std::fs::write(
        &bad_spec,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "{}"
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
            bad_wasm.display()
        ),
    )
    .unwrap();
    let args_bad = base_coordinator_args(occupied_addr, Some(bad_spec));
    assert_eq!(execute_coordinator(&args_bad), ExitCode::from(3));

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_coordinator_unreadable_auth_secret_files_exit_3_before_binding() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h1_h4_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    // H4: unreadable web_identity_token_file fails fast with exit 3 before binding.
    let web_id_spec = dir.join("web_id.yaml");
    std::fs::write(
        &web_id_spec,
        r#"
version: "1"
kind: "http"
target: "https://s3.us-east-1.amazonaws.com"
auth:
  aws_sigv4:
    service: "s3"
    region: "us-east-1"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/test"
    web_identity_token_file: "/nonexistent/loadbench_web_id_token"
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
    )
    .unwrap();
    assert_eq!(
        execute_coordinator(&base_coordinator_args(occupied_addr, Some(web_id_spec))),
        ExitCode::from(3)
    );

    // H1: unreadable mtls_client_rotation files fail fast with exit 3 before binding.
    let mtls_spec = dir.join("mtls.yaml");
    std::fs::write(
        &mtls_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
auth:
  mtls_client_rotation:
    client_cert: "/nonexistent/loadbench_client.crt"
    client_key: "/nonexistent/loadbench_client.key"
    refresh_interval: "1s"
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
    )
    .unwrap();
    assert_eq!(
        execute_coordinator(&base_coordinator_args(occupied_addr, Some(mtls_spec))),
        ExitCode::from(3)
    );

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_operator_cli_flags_validate_before_binding() {
    let dir = std::env::temp_dir().join(format!("lb_cli_strict_{}", loadbench_cluster::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    // --operator-asset-ref without --operator-asset-root fails with exit 3 before binding.
    let mut no_root = base_coordinator_args(occupied_addr, None);
    no_root.operator_asset_refs = vec!["data=configmap".to_string()];
    assert_eq!(execute_coordinator(&no_root), ExitCode::from(3));

    // Duplicate --operator-asset-ref fails with exit 3 before binding.
    let mut dup_ref = base_coordinator_args(occupied_addr, None);
    dup_ref.operator_asset_root = Some(dir.clone());
    dup_ref.operator_asset_refs = vec!["data=configmap".to_string(), "data=secret".to_string()];
    assert_eq!(execute_coordinator(&dup_ref), ExitCode::from(3));

    // Invalid ref name / kind fails with exit 3 before binding.
    let mut bad_ref = base_coordinator_args(occupied_addr, None);
    bad_ref.operator_asset_root = Some(dir.clone());
    bad_ref.operator_asset_refs = vec!["..data=configmap".to_string()];
    assert_eq!(execute_coordinator(&bad_ref), ExitCode::from(3));

    // Spec referencing an undeclared assetRef fails with exit 3 before binding.
    let spec_path = dir.join("strict.yaml");
    std::fs::write(
        &spec_path,
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "data/users.csv"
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
    )
    .unwrap();
    let mut strict_args = base_coordinator_args(occupied_addr, Some(spec_path));
    strict_args.operator_strict_assets = true;
    strict_args.operator_asset_root = Some(dir.join("nonexistent-root"));
    assert_eq!(execute_coordinator(&strict_args), ExitCode::from(3));

    // Verify WorkerArgs accepts --operator-strict-assets and --max-bundle-bytes.
    use clap::Parser;
    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        args: crate::commands::cluster::WorkerArgs,
    }
    let parsed = Wrapper::try_parse_from([
        "worker",
        "--connect",
        "https://127.0.0.1:50051",
        "--operator-strict-assets",
        "--max-bundle-bytes",
        "65536",
    ])
    .expect("worker flags parse");
    assert!(parsed.args.operator_strict_assets);
    assert_eq!(parsed.args.max_bundle_bytes, 65536);

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cluster_args_redact_tokens_in_debug_and_help_documents_join_token_env() {
    use clap::Parser;

    let join_secret = "synthetic-cluster-join-tok";
    let ui_secret = "synthetic-coord-ui-tok";
    let mut coord = base_coordinator_args("127.0.0.1:50051".parse().unwrap(), None);
    coord.token = Some(join_secret.to_string());
    coord.ui.ui_bearer_token = Some(ui_secret.to_string());

    let ui = coord.ui.clone();
    let worker = WorkerArgs {
        connect: "https://127.0.0.1:50051".to_string(),
        ca: None,
        cert: None,
        key: None,
        token: Some(join_secret.to_string()),
        ca_pin: None,
        max_runs: None,
        worker_id: Some("w-dbg".to_string()),
        allow_insecure_http: false,
        policy: None,
        max_rps: None,
        max_in_flight: None,
        allow_hosts: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        tls_ca: None,
        operator_strict_assets: false,
        max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
    };

    for out in [
        format!("{coord:?}"),
        format!("{coord:#?}"),
        format!("{ui:?}"),
        format!("{ui:#?}"),
        format!("{worker:?}"),
        format!("{worker:#?}"),
    ] {
        assert!(!out.contains(join_secret), "{out}");
        assert!(!out.contains(ui_secret), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
    }
    assert!(format!("{worker:?}").contains("w-dbg"));
    assert!(format!("{coord:?}").contains("cli-test-run"));

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: CoordinatorArgs,
    }
    let help = <Cli as clap::CommandFactory>::command()
        .render_help()
        .to_string();
    assert!(help.contains("LOADBENCH_JOIN_TOKEN"), "{help}");
}
