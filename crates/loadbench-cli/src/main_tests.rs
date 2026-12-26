#[cfg(feature = "cluster")]
use super::*;

#[cfg(feature = "cluster")]
#[test]
fn cli_worker_plaintext_token_exits_3() {
    let args = WorkerArgs {
        connect: "http://127.0.0.1:50051".to_string(),
        ca: None,
        cert: None,
        key: None,
        token: Some("secret".to_string()),
        ca_pin: None,
        max_runs: None,
        worker_id: Some("w1".to_string()),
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
    assert_eq!(execute_worker(&args), ExitCode::from(3));
}
