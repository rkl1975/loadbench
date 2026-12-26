use super::*;

#[test]
fn secret_entries_are_redacted_in_debug_output() {
    let taint_secret = format!("{}_{}", "synthetic-taint", "secret-987654");
    let cmd = StartRunCommand {
        spec_yaml: r#"{"secret":"do-not-print-spec-yaml"}"#.into(),
        max_in_flight_limit: Some(0),
        max_rps_limit: Some(42),
        feeder_secrets: vec![
            SecretEntry {
                name: "feeders/users/object_store/credentials/secret_access_key".into(),
                value: "test-secret-not-real".into(),
                is_secret: true,
            },
            SecretEntry {
                name: "region".into(),
                value: "us-east-1".into(),
                is_secret: false,
            },
        ],
        feeder_bundles: vec![FeederBundleMeta {
            feeder_name: "users".into(),
            format: "csv".into(),
            total_bytes: 42,
            bundle_sha256: "a".repeat(64),
            diagnostic_label: "data/users.csv".into(),
        }],
        ..StartRunCommand::default()
    };
    let dbg = format!("{cmd:?}");
    assert!(!dbg.contains("test-secret-not-real"), "{dbg}");
    assert!(!dbg.contains("do-not-print-spec-yaml"), "{dbg}");
    assert!(dbg.contains("feeder_bundles"), "{dbg}");
    assert!(dbg.contains("data/users.csv"), "{dbg}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(
        dbg.contains(&format!("[REDACTED; {} bytes]", cmd.spec_yaml.len())),
        "{dbg}"
    );
    assert!(dbg.contains("max_in_flight_limit: Some(0)"), "{dbg}");
    assert!(dbg.contains("max_rps_limit: Some(42)"), "{dbg}");
    assert!(dbg.contains("us-east-1"), "{dbg}");

    let update = SecretSetUpdate {
        version: 7,
        entries: cmd.feeder_secrets.clone(),
        taint_secrets: vec![taint_secret.clone()],
    };
    let update_dbg = format!("{update:?}");
    assert!(!update_dbg.contains("test-secret-not-real"), "{update_dbg}");
    assert!(!update_dbg.contains(&taint_secret), "{update_dbg}");
    assert!(update_dbg.contains("[REDACTED]"), "{update_dbg}");
    assert!(
        update_dbg.contains("taint_secrets: \"<redacted>\""),
        "{update_dbg}"
    );
}

#[test]
fn auth_protobuf_messages_redact_tokens_in_debug_output() {
    let join_token = format!("{}_{}", "join-tok", "synthetic-alpha-001");
    let session_token = format!("{}_{}", "sess-tok", "synthetic-beta-002");

    let reg_req = RegisterWorkerRequest {
        worker_id: "worker-1".into(),
        join_token: join_token.clone(),
        max_rps_cap: 100,
        max_in_flight_cap: 50,
        client_time_unix_ms: 1_700_000_000_000,
        features: None,
    };
    let reg_req_dbg = format!("{reg_req:?}");
    assert!(!reg_req_dbg.contains(&join_token), "{reg_req_dbg}");
    assert!(
        reg_req_dbg.contains("join_token: \"<redacted>\""),
        "{reg_req_dbg}"
    );
    assert!(reg_req_dbg.contains("worker-1"), "{reg_req_dbg}");

    let reg_resp = RegisterWorkerResponse {
        accepted: true,
        reason: "ok".into(),
        run_id: "run-42".into(),
        heartbeat_interval_ms: 5_000,
        lease_timeout_ms: 15_000,
        server_time_unix_ms: 1_700_000_000_001,
        worker_session_token: session_token.clone(),
    };
    let reg_resp_dbg = format!("{reg_resp:?}");
    assert!(!reg_resp_dbg.contains(&session_token), "{reg_resp_dbg}");
    assert!(
        reg_resp_dbg.contains("worker_session_token: \"<redacted>\""),
        "{reg_resp_dbg}"
    );
    assert!(reg_resp_dbg.contains("run-42"), "{reg_resp_dbg}");

    let ctrl_req = ControlSubscribeRequest {
        worker_id: "worker-1".into(),
        join_token: join_token.clone(),
    };
    let ctrl_req_dbg = format!("{ctrl_req:?}");
    assert!(!ctrl_req_dbg.contains(&join_token), "{ctrl_req_dbg}");
    assert!(
        ctrl_req_dbg.contains("join_token: \"<redacted>\""),
        "{ctrl_req_dbg}"
    );
    assert!(ctrl_req_dbg.contains("worker-1"), "{ctrl_req_dbg}");
}
