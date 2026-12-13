#![cfg(feature = "telemetry")]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use loadbench_core::safety::{CidrPermissions, OperatorPolicy};
use loadbench_mcp::{McpSandbox, McpSandboxConfig, RunRegistry, SandboxEnv, dispatch_tool};
use serde_json::Value;
use tokio::net::TcpListener;

use common::{parse_tool_json, to_obj, unique_temp_dir};

#[cfg(feature = "telemetry")]
mod telemetry_sandbox_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn metrics_server_is_disabled_by_default_and_telemetry_ssrf_enforces_operator_policy() {
        let workspace = unique_temp_dir("telemetry_ssrf");

        // Spawn mock HTTP target AND mock collector on loopback
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(http_body_util::Full::new(bytes::Bytes::from("ok")))
                                .unwrap(),
                        )
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });

        let collector_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&collector_hits);
        let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = collector_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });

        // 1. Default allow_metrics_server: false rejects telemetry.metrics_server (even {})
        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "SECRET_TOKEN".to_string(),
            "super-secret-telemetry-tok".to_string(),
        );
        let env_allow: BTreeSet<String> = env_vars.keys().cloned().collect();

        let default_sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                env_allow: env_allow.clone(),
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow.clone(), env_vars.clone()),
        )
        .unwrap();
        let registry = RunRegistry::new();

        let metrics_server_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
telemetry:
  metrics_server: {}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
        for allow_unresolved_env in [false, true] {
            let res = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": metrics_server_yaml,
                        "allow_unresolved_env": allow_unresolved_env
                    })),
                    &default_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(res["valid"], false);
            assert!(
                res["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("metrics_server is disabled"),
                "expected MetricsServerDisabled, got {res}"
            );
        }
        let err = dispatch_tool(
            "run_test",
            to_obj(serde_json::json!({ "spec_yaml": metrics_server_yaml })),
            &default_sandbox,
            &registry,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("metrics_server is disabled"));

        // 2. allow_metrics_server: true permits metrics_server
        let ms_allowed_sandbox = McpSandbox::new(McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            allow_metrics_server: true,
            ..Default::default()
        })
        .unwrap();
        let ms_res = parse_tool_json(
            dispatch_tool(
                "validate_spec",
                to_obj(serde_json::json!({ "spec_yaml": metrics_server_yaml })),
                &ms_allowed_sandbox,
                &registry,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            ms_res["valid"], true,
            "expected metrics_server allowed: {ms_res}"
        );

        // 3. Telemetry SSRF (Swarm Note N1):
        //    - Default operator policy blocks 127.0.0.1, 169.254.169.254, 10.0.0.1 EVEN IF listed in spec.safety.allow_hosts
        //    - Operator policy with allow_hosts also blocks disallowed hostnames (evil.example.com) EVEN IF listed in spec.safety.allow_hosts
        //    - Redacts ${SECRET_TOKEN} from rejected collector URL errors
        let restricted_host_sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                operator_policy: OperatorPolicy {
                    allow_hosts: Some(vec!["trusted-collector.example.com".to_string()]),
                    ..Default::default()
                },
                env_allow: env_allow.clone(),
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow, env_vars),
        )
        .unwrap();

        for (sb, bad_endpoint) in [
            (
                &default_sandbox,
                "http://127.0.0.1:9091/api/v1/write?tok=${SECRET_TOKEN}",
            ),
            (
                &default_sandbox,
                "http://169.254.169.254/latest/meta-data?tok=${SECRET_TOKEN}",
            ),
            (
                &default_sandbox,
                "http://10.0.0.1:4318/v1/metrics?tok=${SECRET_TOKEN}",
            ),
            (
                &restricted_host_sandbox,
                "https://evil.example.com/ingest?tok=${SECRET_TOKEN}",
            ),
        ] {
            for section in ["prometheus_remote_write", "otlp"] {
                let bad_tel_yaml = format!(
                    r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
safety:
  allow_hosts:
    - "staging.example.com"
    - "127.0.0.1"
    - "169.254.169.254"
    - "10.0.0.1"
    - "evil.example.com"
telemetry:
  {section}:
    endpoint: "{bad_endpoint}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
                );
                let res = parse_tool_json(
                    dispatch_tool(
                        "validate_spec",
                        to_obj(serde_json::json!({ "spec_yaml": bad_tel_yaml })),
                        sb,
                        &registry,
                    )
                    .await
                    .unwrap(),
                );
                assert_eq!(
                    res["valid"], false,
                    "expected telemetry SSRF rejection for {section} {bad_endpoint}"
                );
                let err_str = res["error"].as_str().unwrap_or_default();
                assert!(
                    err_str.contains("SSRF"),
                    "expected SSRF error for {bad_endpoint}, got {res}"
                );
                assert!(
                    !err_str.contains("super-secret-telemetry-tok"),
                    "secret leaked in validate_spec error: {err_str}"
                );

                let run_err = dispatch_tool(
                    "run_test",
                    to_obj(serde_json::json!({ "spec_yaml": bad_tel_yaml })),
                    sb,
                    &registry,
                )
                .await
                .unwrap_err();
                assert!(
                    !run_err.message.contains("super-secret-telemetry-tok"),
                    "secret leaked in run_test error: {}",
                    run_err.message
                );
            }
        }

        // 4. OperatorPolicy permits collector host ("collector.internal.example") even when NOT in
        //    spec.safety.allow_hosts (which only lists "staging.example.com"), and does NOT widen
        //    effective_policy.allow_hosts.
        let split_host_sandbox = McpSandbox::new(McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            operator_policy: OperatorPolicy {
                allow_hosts: Some(vec![
                    "staging.example.com".to_string(),
                    "collector.internal.example".to_string(),
                ]),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let split_host_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
safety:
  allow_hosts:
    - "staging.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://collector.internal.example/api/v1/write"
  otlp:
    endpoint: "https://collector.internal.example/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#;
        let split_res = parse_tool_json(
            dispatch_tool(
                "validate_spec",
                to_obj(serde_json::json!({ "spec_yaml": split_host_yaml })),
                &split_host_sandbox,
                &registry,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            split_res["valid"], true,
            "collector host in operator_policy must pass without being in spec.safety.allow_hosts: {split_res}"
        );
        assert_eq!(
            split_res["effective_policy"]["allow_hosts"],
            serde_json::json!(["staging.example.com"])
        );

        // 5. E2E telemetry export in run_test when collector is permitted by operator_policy
        let tel_policy = OperatorPolicy {
            allow_hosts: Some(vec!["127.0.0.1".to_string()]),
            max_rps: Some(50),
            max_in_flight: Some(4),
            max_hook_operations: None,
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![target_addr.port(), collector_addr.port()],
                ..Default::default()
            },
            max_duration: None,
            ..Default::default()
        };
        let collector_sandbox = McpSandbox::new(McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            operator_policy: tel_policy,
            ..Default::default()
        })
        .unwrap();

        let e2e_tel_yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
safety:
  allow_hosts:
    - "127.0.0.1"
telemetry:
  prometheus_remote_write:
    endpoint: "http://{collector_addr}/api/v1/write"
    interval: "50ms"
  otlp:
    endpoint: "http://{collector_addr}/v1/metrics"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
        );
        let val_res = parse_tool_json(
            dispatch_tool(
                "validate_spec",
                to_obj(serde_json::json!({ "spec_yaml": e2e_tel_yaml })),
                &collector_sandbox,
                &registry,
            )
            .await
            .unwrap(),
        );
        assert_eq!(
            val_res["valid"], true,
            "collector host in operator_policy must pass: {val_res}"
        );

        let start = parse_tool_json(
            dispatch_tool(
                "run_test",
                to_obj(serde_json::json!({ "spec_yaml": e2e_tel_yaml })),
                &collector_sandbox,
                &registry,
            )
            .await
            .unwrap(),
        );
        let run_id = start["run_id"].as_str().unwrap().to_string();
        let mut completed = Value::Null;
        for _ in 0..60 {
            let r = parse_tool_json(
                dispatch_tool(
                    "get_results",
                    to_obj(serde_json::json!({ "run_id": run_id })),
                    &collector_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            if r["status"] == "completed" || r["status"] == "failed" {
                completed = r;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            completed["status"], "completed",
            "telemetry run failed: {completed}"
        );
        assert!(
            collector_hits.load(Ordering::Relaxed) >= 2,
            "expected remote_write + otlp exports to reach mock collector"
        );
    }

    #[tokio::test]
    async fn allow_unresolved_env_telemetry_endpoints_enforce_host_and_port_ssrf_consistently() {
        let workspace = unique_temp_dir("telemetry_unresolved");
        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "SECRET_TOKEN".to_string(),
            "unresolved-test-secret-xyz".to_string(),
        );
        let env_allow: BTreeSet<String> = env_vars.keys().cloned().collect();

        let default_sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                env_allow: env_allow.clone(),
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow.clone(), env_vars.clone()),
        )
        .unwrap();
        let allow_host_sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                operator_policy: OperatorPolicy {
                    allow_hosts: Some(vec!["trusted-collector.example.com".to_string()]),
                    ..Default::default()
                },
                env_allow: env_allow.clone(),
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow, env_vars),
        )
        .unwrap();
        let registry = RunRegistry::new();

        // 1. Both concrete typed fields (`rate: 5`, `validated.spec.is_some()`) and unresolved
        //    typed fields (`rate: "${RPS}"`, `validated.spec.is_none()`) must accept unresolved
        //    telemetry endpoint host/port placeholders when allow_unresolved_env == true,
        //    and reject them when allow_unresolved_env == false or in run_test.
        for rate_expr in ["5", "\"${RPS}\""] {
            let parameterized_yaml = format!(
                r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://${{PROM_HOST}}:${{PROM_PORT}}/api/v1/write"
  otlp:
    endpoint: "https://${{OTLP_HOST}}/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: {rate_expr}
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
            );

            let res_allowed = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": parameterized_yaml,
                        "allow_unresolved_env": true
                    })),
                    &default_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(
                res_allowed["valid"], true,
                "expected validate_spec(allow_unresolved_env=true) to accept parameterized endpoints (rate={rate_expr}): {res_allowed}"
            );

            let res_allowed_with_host_policy = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": parameterized_yaml,
                        "allow_unresolved_env": true
                    })),
                    &allow_host_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(
                res_allowed_with_host_policy["valid"], true,
                "expected validate_spec(allow_unresolved_env=true) with operator_policy.allow_hosts to accept parameterized endpoints (rate={rate_expr}): {res_allowed_with_host_policy}"
            );

            let res_strict = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": parameterized_yaml,
                        "allow_unresolved_env": false
                    })),
                    &default_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(
                res_strict["valid"], false,
                "expected validate_spec(allow_unresolved_env=false) to reject parameterized endpoints (rate={rate_expr})"
            );

            let run_err = dispatch_tool(
                "run_test",
                to_obj(serde_json::json!({ "spec_yaml": parameterized_yaml })),
                &default_sandbox,
                &registry,
            )
            .await
            .unwrap_err();
            assert!(
                !run_err.message.is_empty(),
                "expected run_test to reject unresolved endpoints"
            );
        }

        // 2. Literal SSRF host with unresolved port placeholder (`:${UNSET_PORT}`) must be
        //    rejected under allow_unresolved_env == true for BOTH concrete `vus: 1` AND
        //    unresolved `vus: "${UNSET_VUS}"`, as well as allow_unresolved_env == false.
        for vus_expr in ["1", "\"${UNSET_VUS}\""] {
            for (sb, section, bad_endpoint) in [
                (
                    &default_sandbox,
                    "otlp",
                    "http://169.254.169.254:${UNSET_PORT}/metrics",
                ),
                (
                    &default_sandbox,
                    "prometheus_remote_write",
                    "http://169.254.169.254:${UNSET_PORT}/metrics",
                ),
                (
                    &default_sandbox,
                    "otlp",
                    "http://[::1]:${UNSET_PORT}/metrics",
                ),
                (
                    &default_sandbox,
                    "otlp",
                    "http://user:${SECRET_TOKEN}@169.254.169.254:${UNSET_PORT}/metrics",
                ),
                (
                    &allow_host_sandbox,
                    "otlp",
                    "https://evil.example.com:${UNSET_PORT}/v1/metrics",
                ),
            ] {
                let ssrf_yaml = format!(
                    r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
safety:
  allow_hosts:
    - "staging.example.com"
    - "169.254.169.254"
    - "::1"
    - "evil.example.com"
telemetry:
  {section}:
    endpoint: "{bad_endpoint}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: {vus_expr}
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
                );
                for allow_unresolved in [true, false] {
                    let res = parse_tool_json(
                        dispatch_tool(
                            "validate_spec",
                            to_obj(serde_json::json!({
                                "spec_yaml": ssrf_yaml,
                                "allow_unresolved_env": allow_unresolved
                            })),
                            sb,
                            &registry,
                        )
                        .await
                        .unwrap(),
                    );
                    assert_eq!(
                        res["valid"], false,
                        "expected SSRF rejection for {section} {bad_endpoint} (vus={vus_expr}, allow_unresolved={allow_unresolved}): {res}"
                    );
                    let err_str = res["error"].as_str().unwrap_or_default();
                    assert!(
                        !err_str.contains("unresolved-test-secret-xyz"),
                        "secret leaked in error: {err_str}"
                    );
                }
            }

            // Trusted host with unresolved port is accepted under allow_unresolved_env == true
            let trusted_yaml = format!(
                r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://trusted-collector.example.com:${{PROM_PORT}}/api/v1/write"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: {vus_expr}
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
            );
            let res = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": trusted_yaml,
                        "allow_unresolved_env": true
                    })),
                    &allow_host_sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(
                res["valid"], true,
                "expected trusted host with unresolved port to pass (vus={vus_expr}): {res}"
            );
        }
    }

    #[tokio::test]
    async fn allow_unresolved_env_telemetry_rejects_whatwg_backslash_ssrf_vectors() {
        let workspace = unique_temp_dir("telemetry_backslash_ssrf");
        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "PASS".to_string(),
            "backslash-secret-password-999".to_string(),
        );
        let env_allow: BTreeSet<String> = env_vars.keys().cloned().collect();

        let default_sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                env_allow: env_allow.clone(),
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow, env_vars),
        )
        .unwrap();
        let registry = RunRegistry::new();

        for vus_expr in ["1", "\"${UNSET_VUS}\""] {
            for (section, bad_endpoint) in [
                ("otlp", r"http://169.254.169.254\${X}/metrics"),
                ("otlp", r"http://169.254.169.254\@${X}/metrics"),
                ("otlp", r"http://169.254.169.254\user:${PASS}@${X}/metrics"),
                ("otlp", r"http:\\169.254.169.254:${UNSET_PORT}/metrics"),
                ("otlp", r"http:\169.254.169.254:${UNSET_PORT}/metrics"),
                (
                    "prometheus_remote_write",
                    r"http://169.254.169.254\${X}/metrics",
                ),
                (
                    "prometheus_remote_write",
                    r"http:\\169.254.169.254:${UNSET_PORT}/metrics",
                ),
                ("otlp", r"foo?next=http://169.254.169.254&x=${UNSET}"),
            ] {
                let spec_yaml = format!(
                    r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
safety:
  allow_hosts:
    - "staging.example.com"
    - "169.254.169.254"
telemetry:
  {section}:
    endpoint: '{bad_endpoint}'
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: {vus_expr}
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
                );
                for allow_unresolved in [true, false] {
                    let res = parse_tool_json(
                        dispatch_tool(
                            "validate_spec",
                            to_obj(serde_json::json!({
                                "spec_yaml": spec_yaml,
                                "allow_unresolved_env": allow_unresolved
                            })),
                            &default_sandbox,
                            &registry,
                        )
                        .await
                        .unwrap(),
                    );
                    assert_eq!(
                        res["valid"], false,
                        "expected SSRF/invalid URL rejection for {section} '{bad_endpoint}' (vus={vus_expr}, allow_unresolved={allow_unresolved}): {res}"
                    );
                    let err_str = res["error"].as_str().unwrap_or_default();
                    assert!(
                        !err_str.contains("backslash-secret-password-999"),
                        "secret leaked in error: {err_str}"
                    );
                }
            }

            // Parameterized OTLP host/port (both forward-slash and WHATWG backslash) must pass
            // under allow_unresolved_env=true and fail under allow_unresolved_env=false.
            for ok_endpoint in [
                "https://${OTLP_HOST}/v1/metrics",
                "https://${OTLP_HOST}:${OTLP_PORT}/v1/metrics",
                r"http:\\${OTLP_HOST}:${OTLP_PORT}/metrics",
            ] {
                let spec_yaml = format!(
                    r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
telemetry:
  otlp:
    endpoint: '{ok_endpoint}'
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: {vus_expr}
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
                );
                let res_true = parse_tool_json(
                    dispatch_tool(
                        "validate_spec",
                        to_obj(serde_json::json!({
                            "spec_yaml": spec_yaml,
                            "allow_unresolved_env": true
                        })),
                        &default_sandbox,
                        &registry,
                    )
                    .await
                    .unwrap(),
                );
                assert_eq!(
                    res_true["valid"], true,
                    "expected unresolved host endpoint '{ok_endpoint}' to pass with allow_unresolved_env=true (vus={vus_expr}): {res_true}"
                );
                let res_false = parse_tool_json(
                    dispatch_tool(
                        "validate_spec",
                        to_obj(serde_json::json!({
                            "spec_yaml": spec_yaml,
                            "allow_unresolved_env": false
                        })),
                        &default_sandbox,
                        &registry,
                    )
                    .await
                    .unwrap(),
                );
                assert_eq!(
                    res_false["valid"], false,
                    "expected unresolved host endpoint '{ok_endpoint}' to fail with allow_unresolved_env=false (vus={vus_expr}): {res_false}"
                );
            }
        }
    }
}
