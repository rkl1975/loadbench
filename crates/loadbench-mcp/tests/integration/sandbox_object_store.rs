use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use loadbench_core::safety::{CidrPermissions, OperatorPolicy};
use loadbench_mcp::{McpSandbox, McpSandboxConfig, RunRegistry, SandboxEnv, dispatch_tool};
use tokio::net::TcpListener;

use common::{parse_tool_json, to_obj, unique_temp_dir};

#[tokio::test]
async fn ambient_aws_credentials_are_isolated_unless_env_allowlisted() {
    let workspace = unique_temp_dir("env");
    let mut ambient = BTreeMap::new();
    ambient.insert(
        "AWS_SECRET_ACCESS_KEY".to_string(),
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
    );
    ambient.insert("ALLOWED_API_KEY".to_string(), "tok-123".to_string());

    let mut allow = BTreeSet::new();
    allow.insert("ALLOWED_API_KEY".to_string());

    let env = SandboxEnv::from_map(allow.clone(), ambient);
    let sandbox = McpSandbox::with_env(
        McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            env_allow: allow,
            ..Default::default()
        },
        env,
    )
    .unwrap();
    let registry = RunRegistry::new();

    // Spec referencing ambient AWS_SECRET_ACCESS_KEY must fail validation
    let aws_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        headers:
          Authorization: "Bearer ${AWS_SECRET_ACCESS_KEY}"
"#;
    let res = dispatch_tool(
        "validate_spec",
        to_obj(serde_json::json!({ "spec_yaml": aws_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let parsed = parse_tool_json(res);
    assert_eq!(parsed["valid"], false);

    // run_test must also reject it
    let err = dispatch_tool(
        "run_test",
        to_obj(serde_json::json!({ "spec_yaml": aws_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("sandbox"));

    // Spec referencing allowlisted ALLOWED_API_KEY succeeds
    let allowed_yaml = aws_yaml.replace("AWS_SECRET_ACCESS_KEY", "ALLOWED_API_KEY");
    let res = dispatch_tool(
        "validate_spec",
        to_obj(serde_json::json!({ "spec_yaml": allowed_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let parsed = parse_tool_json(res);
    assert_eq!(parsed["valid"], true, "expected valid spec, got {parsed}");
}

#[tokio::test]
async fn m8_aws_credentials_isolated_from_unallowlisted_env_in_run_test_and_find_limit() {
    use std::sync::{Arc, Mutex};

    let auth_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let auth_headers_srv = Arc::clone(&auth_headers);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let auth_headers_conn = Arc::clone(&auth_headers_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth_headers_req = Arc::clone(&auth_headers_conn);
                    async move {
                        if let Some(val) = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                        {
                            auth_headers_req.lock().unwrap().push(val.to_string());
                        }
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")))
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

    // Also verify SandboxEnv::from_process does not expose ambient variables unless allowlisted.
    if std::env::var_os("PATH").is_some() {
        assert_eq!(
            SandboxEnv::from_process(BTreeSet::new()).env_lookup()("PATH"),
            None
        );
        assert!(
            SandboxEnv::from_process(BTreeSet::from(["PATH".to_string()])).env_lookup()("PATH")
                .is_some()
        );
    }

    let workspace = unique_temp_dir("m8_aws_env");
    let mut ambient = BTreeMap::new();
    ambient.insert(
        "AWS_ACCESS_KEY_ID".to_string(),
        "AKIDTESTISOLATION001".to_string(),
    );
    ambient.insert(
        "AWS_SECRET_ACCESS_KEY".to_string(),
        "test-isolation-secret-not-real-001".to_string(),
    );
    ambient.insert("ALLOWED_DUMMY".to_string(), "ok".to_string());

    let policy = OperatorPolicy {
        allow_hosts: Some(vec!["127.0.0.1".to_string()]),
        max_rps: Some(50),
        max_in_flight: Some(4),
        max_duration: Some(5),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..Default::default()
        },
        ..Default::default()
    };

    let spec_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
auth:
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    credentials: "env"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        checks:
          - status: 200
"#
    );

    // 1. Un-allowlisted AWS_* vars must NOT be observed by run_test or find_limit.
    let unallowed = BTreeSet::from(["ALLOWED_DUMMY".to_string()]);
    let sandbox_isolated = McpSandbox::with_env(
        McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            operator_policy: policy.clone(),
            env_allow: unallowed.clone(),
            allow_object_store: true,
            ..Default::default()
        },
        SandboxEnv::from_map(unallowed, ambient.clone()),
    )
    .unwrap();
    assert_eq!(sandbox_isolated.env_lookup()("AWS_ACCESS_KEY_ID"), None);
    assert_eq!(sandbox_isolated.env_lookup()("AWS_SECRET_ACCESS_KEY"), None);

    let reg_isolated = RunRegistry::new();
    let err = dispatch_tool(
        "run_test",
        to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
        &sandbox_isolated,
        &reg_isolated,
    )
    .await
    .expect_err("run_test must not observe un-allowlisted AWS_ACCESS_KEY_ID");
    assert!(
        err.message.contains("runner init failed"),
        "unexpected error: {err:?}"
    );

    let err = dispatch_tool(
        "find_limit",
        to_obj(serde_json::json!({
            "spec_yaml": spec_yaml,
            "start_rate": 5,
            "max_rate": 10,
            "step_duration": "100ms",
            "warmup": "20ms",
            "cooldown": "20ms",
            "max_probes": 1
        })),
        &sandbox_isolated,
        &reg_isolated,
    )
    .await
    .expect_err("find_limit must not observe un-allowlisted AWS_ACCESS_KEY_ID");
    assert!(
        err.message.contains("find_limit probe") || err.message.contains("AWS_ACCESS_KEY_ID"),
        "unexpected error: {err:?}"
    );

    #[cfg(feature = "object-store")]
    {
        let s3_env_yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
feeders:
  users:
    path: "s3://test-bucket/users.csv"
    object_store:
      endpoint_url: "http://{addr}"
      region: "us-east-1"
      path_style: true
      credentials:
        source: "env"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        );
        let validated = sandbox_isolated
            .validate_spec_yaml(&s3_env_yaml, false)
            .expect("schema valid");
        let err = sandbox_isolated
            .open_jailed_feeders(&validated.validated.spec.unwrap())
            .await
            .err()
            .expect("open_jailed_feeders must not observe un-allowlisted AWS_ACCESS_KEY_ID");
        assert!(
            err.to_string().contains("AWS_ACCESS_KEY_ID")
                || err.to_string().contains("object-store"),
            "unexpected feeder error: {err}"
        );
    }

    // 2. Allowlisted AWS_* vars ARE observed by both run_test and find_limit.
    let allowed = BTreeSet::from([
        "AWS_ACCESS_KEY_ID".to_string(),
        "AWS_SECRET_ACCESS_KEY".to_string(),
    ]);
    let sandbox_allowed = McpSandbox::with_env(
        McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            operator_policy: policy,
            env_allow: allowed.clone(),
            ..Default::default()
        },
        SandboxEnv::from_map(allowed, ambient),
    )
    .unwrap();
    let reg_allowed = RunRegistry::new();

    let start_res = parse_tool_json(
        dispatch_tool(
            "run_test",
            to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
            &sandbox_allowed,
            &reg_allowed,
        )
        .await
        .expect("run_test should succeed with allowlisted AWS env"),
    );
    let run_id = start_res["run_id"].as_str().unwrap().to_string();
    for _ in 0..40 {
        let r = parse_tool_json(
            dispatch_tool(
                "get_results",
                to_obj(serde_json::json!({ "run_id": run_id })),
                &sandbox_allowed,
                &reg_allowed,
            )
            .await
            .unwrap(),
        );
        if r["status"] == "completed" || r["status"] == "failed" {
            assert_eq!(r["status"], "completed", "{r}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let expected_credential = format!("Credential={}/", ["AKID", "TESTISOLATION001"].concat());
    assert!(
        auth_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.contains(&expected_credential)),
        "expected SigV4 header signed with allowlisted AWS key in run_test: {:?}",
        *auth_headers.lock().unwrap()
    );

    auth_headers.lock().unwrap().clear();
    let limit_res = parse_tool_json(
        dispatch_tool(
            "find_limit",
            to_obj(serde_json::json!({
                "spec_yaml": spec_yaml,
                "start_rate": 5,
                "max_rate": 10,
                "step_duration": "100ms",
                "warmup": "20ms",
                "cooldown": "20ms",
                "max_probes": 1
            })),
            &sandbox_allowed,
            &reg_allowed,
        )
        .await
        .expect("find_limit should succeed with allowlisted AWS env"),
    );
    assert!(limit_res["capacity"].is_object(), "{limit_res}");
    assert!(
        auth_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.contains(&expected_credential)),
        "expected SigV4 header signed with allowlisted AWS key in find_limit: {:?}",
        *auth_headers.lock().unwrap()
    );
}

#[cfg(feature = "object-store")]
#[tokio::test]
async fn h6_object_store_remote_feeder_mcp_run_test_and_validate_spec() {
    use std::sync::{Arc, Mutex};

    const CSV_BODY: &[u8] = b"uid,role\n42,admin\n";
    let requested_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let requested_paths_srv = Arc::clone(&requested_paths);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let req_paths_conn = Arc::clone(&requested_paths_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let req_paths_req = Arc::clone(&req_paths_conn);
                    async move {
                        let path = req.uri().path().to_string();
                        req_paths_req.lock().unwrap().push(path.clone());
                        if path.ends_with(".idx") {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if path == "/feeder/users.csv" {
                            if req.method() == hyper::Method::HEAD {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(
                                        http::header::CONTENT_LENGTH,
                                        CSV_BODY.len().to_string(),
                                    )
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap());
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_LENGTH, CSV_BODY.len().to_string())
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    CSV_BODY,
                                )))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")))
                            .unwrap())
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

    let base = unique_temp_dir("h6_mcp_tool");
    let workspace = base.join("ws");
    let outside = base.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("sa.json"), b"{}").unwrap();

    let policy = OperatorPolicy {
        allow_hosts: Some(vec!["127.0.0.1".to_string()]),
        max_rps: Some(50),
        max_in_flight: Some(4),
        max_duration: Some(5),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..Default::default()
        },
        ..Default::default()
    };

    let spec_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
feeders:
  users:
    path: "http://{addr}/feeder/users.csv"
    mode: "unique"
    on_exhausted: "stop"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/users/{{{{users.uid}}}}"
        checks:
          - status: 200
"#
    );

    // 1. allow_object_store = false rejects both validate_spec and run_test with "object_store".
    let sb_off = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        operator_policy: policy.clone(),
        allow_object_store: false,
        ..Default::default()
    })
    .unwrap();
    let reg = RunRegistry::new();
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
            &sb_off,
            &reg,
        )
        .await
        .unwrap(),
    );
    assert_eq!(res["valid"], false);
    assert!(
        res["error"]
            .as_str()
            .unwrap_or_default()
            .contains("object_store"),
        "{res}"
    );
    let err = dispatch_tool(
        "run_test",
        to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
        &sb_off,
        &reg,
    )
    .await
    .expect_err("run_test must reject remote feeder when allow_object_store=false");
    assert!(err.message.contains("object_store"), "{err:?}");

    // 2. allow_object_store = true allows validate_spec and run_test with the remote feeder.
    let sb_on = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        operator_policy: policy,
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap();
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
            &sb_on,
            &reg,
        )
        .await
        .unwrap(),
    );
    assert_eq!(res["valid"], true, "{res}");

    let start_res = parse_tool_json(
        dispatch_tool(
            "run_test",
            to_obj(serde_json::json!({ "spec_yaml": spec_yaml })),
            &sb_on,
            &reg,
        )
        .await
        .expect("run_test should open remote feeder when allow_object_store=true"),
    );
    let run_id = start_res["run_id"].as_str().unwrap().to_string();
    for _ in 0..40 {
        let r = parse_tool_json(
            dispatch_tool(
                "get_results",
                to_obj(serde_json::json!({ "run_id": run_id })),
                &sb_on,
                &reg,
            )
            .await
            .unwrap(),
        );
        if r["status"] == "completed" || r["status"] == "failed" {
            assert_eq!(r["status"], "completed", "{r}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        requested_paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/users/42"),
        "expected feeder row '42' to be sent: {:?}",
        *requested_paths.lock().unwrap()
    );

    // 3. credentials_file traversal is still rejected by validate_spec when allow_object_store=true.
    let cred_traversal_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
feeders:
  users:
    path: "gs://bucket/users.csv"
    object_store:
      endpoint_url: "http://{addr}"
      credentials_file: "../outside/sa.json"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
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
            to_obj(serde_json::json!({ "spec_yaml": cred_traversal_yaml })),
            &sb_on,
            &reg,
        )
        .await
        .unwrap(),
    );
    assert_eq!(res["valid"], false, "{res}");
    assert!(
        res["error"]
            .as_str()
            .unwrap_or_default()
            .contains("sandbox path violation"),
        "expected traversal rejection: {res}"
    );
}
