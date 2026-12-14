use crate::common;

use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "scripting")]
use hyper::body::Incoming;
#[cfg(feature = "scripting")]
use hyper::service::service_fn;
#[cfg(feature = "scripting")]
use hyper::{Request, Response, StatusCode};
#[cfg(feature = "scripting")]
use hyper_util::rt::TokioIo;
#[cfg(feature = "scripting")]
use loadbench_core::safety::CidrPermissions;
use loadbench_core::safety::OperatorPolicy;
use loadbench_mcp::{McpSandbox, McpSandboxConfig, RunRegistry, SandboxEnv, dispatch_tool};
#[cfg(feature = "scripting")]
use tokio::net::TcpListener;

use common::{parse_tool_json, to_obj, unique_temp_dir};

#[tokio::test]
async fn rhai_setup_teardown_and_object_store_are_disabled_by_default() {
    let workspace = unique_temp_dir("caps");
    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.to_path_buf(),
        ..Default::default()
    })
    .unwrap();
    let registry = RunRegistry::new();

    // 1. Rhai hook rejected
    let rhai_yaml = r#"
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
        before_request: "request.headers[\"X-Test\"] = \"1\";"
"#;
    let res = dispatch_tool(
        "validate_spec",
        to_obj(serde_json::json!({ "spec_yaml": rhai_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let parsed = parse_tool_json(res);
    assert_eq!(parsed["valid"], false);
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or_default()
            .contains("rhai"),
        "expected rhai rejection, got {parsed}"
    );

    // 2. setup/teardown rejected by default
    let setup_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
setup:
  - post: "/seed"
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
    let res = dispatch_tool(
        "validate_spec",
        to_obj(serde_json::json!({ "spec_yaml": setup_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let parsed = parse_tool_json(res);
    assert_eq!(parsed["valid"], false);
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or_default()
            .contains("setup and teardown"),
        "expected setup/teardown rejection, got {parsed}"
    );

    // 3. Remote object_store URI rejected by default
    let s3_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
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
    let res = dispatch_tool(
        "validate_spec",
        to_obj(serde_json::json!({ "spec_yaml": s3_yaml })),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let parsed = parse_tool_json(res);
    assert_eq!(parsed["valid"], false);
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or_default()
            .contains("object_store"),
        "expected object_store rejection, got {parsed}"
    );
}

#[tokio::test]
async fn allow_unresolved_env_enforces_setup_teardown_feeders_post_env_paths_and_safety_policy() {
    let workspace = unique_temp_dir("unresolved_caps");
    std::fs::write(workspace.join("valid.csv"), "id\n1\n").unwrap();

    let mut env_vars = BTreeMap::new();
    env_vars.insert("EVIL_PATH".to_string(), "../../etc/passwd".to_string());
    let mut env_allow = BTreeSet::new();
    env_allow.insert("EVIL_PATH".to_string());

    let sandbox = McpSandbox::with_env(
        McpSandboxConfig {
            workspace_root: workspace.to_path_buf(),
            env_allow: env_allow.clone(),
            ..Default::default()
        },
        SandboxEnv::from_map(env_allow, env_vars),
    )
    .unwrap();
    let registry = RunRegistry::new();

    // 1. Unresolved env var forces validated.spec == None, yet setup must still be rejected.
    let setup_unresolved_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
setup:
  - post: "/seed"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RPS}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({
                "spec_yaml": setup_unresolved_yaml,
                "allow_unresolved_env": true
            })),
            &sandbox,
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
            .contains("setup and teardown"),
        "expected setup/teardown rejection, got {res}"
    );

    // 2. Unresolved env var forces validated.spec == None, yet feeder traversal must be rejected.
    let feeder_traversal_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
feeders:
  users:
    path: "../../etc/passwd"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RPS}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({
                "spec_yaml": feeder_traversal_yaml,
                "allow_unresolved_env": true
            })),
            &sandbox,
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
            .contains("sandbox path violation"),
        "expected path traversal rejection, got {res}"
    );

    // 3. Unresolved env var forces validated.spec == None, yet remote feeder URI must be rejected.
    let feeder_s3_yaml = feeder_traversal_yaml.replace("../../etc/passwd", "s3://bucket/users.csv");
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({
                "spec_yaml": feeder_s3_yaml,
                "allow_unresolved_env": true
            })),
            &sandbox,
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
            .contains("object_store"),
        "expected object_store rejection, got {res}"
    );

    // 4. Post-env resolution of JAILED_PATH_KEYS must catch allowlisted env traversal
    // without needing any pre-env placeholder file on disk.
    let post_env_path_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RPS}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - post: "/upload"
        json:
          file_path: "${EVIL_PATH}"
"#;
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({
                "spec_yaml": post_env_path_yaml,
                "allow_unresolved_env": true
            })),
            &sandbox,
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
            .contains("sandbox path violation"),
        "expected post-env path traversal rejection, got {res}"
    );

    // 5. Valid unresolved spec still reflects spec.safety constraints in effective_policy.
    let safety_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
safety:
  allow_hosts:
    - "staging.example.com"
  max_rps: 42
  max_in_flight: 7
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RPS}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({
                "spec_yaml": safety_yaml,
                "allow_unresolved_env": true
            })),
            &sandbox,
            &registry,
        )
        .await
        .unwrap(),
    );
    assert_eq!(res["valid"], true, "expected valid spec, got {res}");
    assert_eq!(
        res["effective_policy"]["allow_hosts"],
        serde_json::json!(["staging.example.com"])
    );
    assert_eq!(res["effective_policy"]["max_rps"], 42);
    assert_eq!(res["effective_policy"]["max_in_flight"], 7);
}

#[tokio::test]
async fn rhai_disabled_rejects_top_and_step_hooks_pre_and_post_env_and_runner_with_allow_scripting_false()
 {
    let workspace = unique_temp_dir("rhai_reject");
    std::fs::write(workspace.join("hook.rhai"), "fn run() {}").unwrap();

    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.to_path_buf(),
        ..Default::default()
    })
    .unwrap();
    let registry = RunRegistry::new();

    let cases = [
        // Top-level hooks (inline)
        r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
hooks:
  before_request: "req.set_header(\"X-Test\", \"1\");"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        // Top-level hooks (path)
        r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
hooks:
  after_response:
    path: "hook.rhai"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        // Step-level hooks
        r#"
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
        hooks:
          before_request: "req.set_header(\"X-Step\", \"1\");"
"#,
        // Step-level after_response / rhai keys
        r#"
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
        after_response: "resp.status"
"#,
        r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
rhai:
  script: "1 + 1"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    ];

    for yaml in cases {
        for allow_unresolved_env in [false, true] {
            let res = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": yaml,
                        "allow_unresolved_env": allow_unresolved_env
                    })),
                    &sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(res["valid"], false, "expected rejection for:\n{yaml}");
            assert!(
                res["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("rhai scripting hooks are rejected"),
                "expected RhaiDisabled error, got {res}"
            );
        }

        let err = dispatch_tool(
            "run_test",
            to_obj(serde_json::json!({ "spec_yaml": yaml })),
            &sandbox,
            &registry,
        )
        .await
        .unwrap_err();
        assert!(
            err.message.contains("rhai scripting hooks are rejected"),
            "expected RhaiDisabled in run_test, got {}",
            err.message
        );
    }

    // Verify extract.*.path is NOT blocked by JAILED_PATH_KEYS (Swarm Note N2)
    let extract_yaml = r#"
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
      - get: "/login"
        extract:
          token:
            path: "$.auth.token"
            secret: true
"#;
    let res = parse_tool_json(
        dispatch_tool(
            "validate_spec",
            to_obj(serde_json::json!({ "spec_yaml": extract_yaml })),
            &sandbox,
            &registry,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        res["valid"], true,
        "extract.*.path must not be jailed: {res}"
    );

    // Direct ScenarioRunner::with_allow_scripting(false) defense-in-depth check
    {
        use loadbench_core::config::{self, EnvOptions, ProcessEnv};
        use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
        use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
        use loadbench_core::safety::Redactor;
        use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
        use std::sync::Arc;

        let plain_yaml = r#"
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
"#;
        let spec = config::validate_str_with_env(plain_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let effective = OperatorPolicy::default().intersect(&spec.safety);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = ScenarioRunner::new_with_feeders_and_options(
            spec,
            effective,
            None,
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
            Vec::new(),
            RunnerOptions::default().with_allow_scripting(false),
        )
        .await
        .unwrap()
        .with_allow_scripting(false);
        assert!(runner.dry_run().await.is_ok());
    }
}

#[cfg(feature = "scripting")]
mod scripting_sandbox_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::Value;

    #[tokio::test]
    async fn hooks_path_is_context_scoped_jailed_and_executes_without_std_fs() {
        let base = unique_temp_dir("rhai_jail");
        let workspace = base.join("workspace");
        let outside = base.join("outside");
        std::fs::create_dir_all(workspace.join("hooks")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::write(
            workspace.join("hooks/before.rhai"),
            r#"req.set_header("X-Jailed-Hook", "from-cap-std");"#,
        )
        .unwrap();
        std::fs::write(
            workspace.join("hooks/after.rhai"),
            r#"let _s = resp.status;"#,
        )
        .unwrap();
        std::fs::write(
            outside.join("secret.rhai"),
            r#"req.set_header("X-Escape", "1");"#,
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.rhai"), workspace.join("escape.rhai"))
            .unwrap();

        let cwd = std::env::current_dir().unwrap();
        assert_ne!(cwd, workspace);
        assert!(!cwd.join("hooks/before.rhai").exists());

        let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_headers);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_clone);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            if let Some(val) = req.headers().get("x-jailed-hook")
                                && let Ok(s) = val.to_str()
                            {
                                seen.lock().unwrap().push(s.to_string());
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(http_body_util::Full::new(bytes::Bytes::from("ok")))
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

        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "EVIL_RHAI".to_string(),
            "../outside/secret.rhai".to_string(),
        );
        env_vars.insert("GOOD_RHAI".to_string(), "hooks/before.rhai".to_string());
        let env_allow: BTreeSet<String> = env_vars.keys().cloned().collect();

        let policy = OperatorPolicy {
            allow_hosts: Some(vec!["127.0.0.1".to_string()]),
            max_rps: Some(50),
            max_in_flight: Some(4),
            max_hook_operations: Some(5_000),
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![addr.port()],
                ..Default::default()
            },
            max_duration: None,
            ..Default::default()
        };
        let sandbox = McpSandbox::with_env(
            McpSandboxConfig {
                workspace_root: workspace.to_path_buf(),
                operator_policy: policy,
                env_allow: env_allow.clone(),
                allow_rhai: true,
                ..Default::default()
            },
            SandboxEnv::from_map(env_allow, env_vars),
        )
        .unwrap();
        let registry = RunRegistry::new();

        // 1. Rejection of traversal, absolute, s3://, and post-env ${EVIL_RHAI}
        for bad_path in [
            "../outside/secret.rhai",
            "/etc/passwd",
            "s3://bucket/hook.rhai",
            "${EVIL_RHAI}",
        ] {
            let bad_yaml = format!(
                r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request:
    path: "{bad_path}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
            );
            let res = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({
                        "spec_yaml": bad_yaml,
                        "allow_unresolved_env": true
                    })),
                    &sandbox,
                    &registry,
                )
                .await
                .unwrap(),
            );
            assert_eq!(res["valid"], false, "expected rejection for {bad_path}");
        }

        #[cfg(unix)]
        {
            let esc_yaml = format!(
                r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        hooks:
          before_request:
            path: "escape.rhai"
"#
            );
            let res = parse_tool_json(
                dispatch_tool(
                    "validate_spec",
                    to_obj(serde_json::json!({ "spec_yaml": esc_yaml })),
                    &sandbox,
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
                    .contains("cap-std"),
                "expected cap-std rejection, got {res}"
            );
        }

        // 2. E2E execution of hooks.*.path + extract.*.path non-regression when CWD != workspace_root
        let good_yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request:
    path: "${{GOOD_RHAI}}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        hooks:
          after_response:
            path: "hooks/after.rhai"
"#
        );
        let start = parse_tool_json(
            dispatch_tool(
                "run_test",
                to_obj(serde_json::json!({ "spec_yaml": good_yaml })),
                &sandbox,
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
                    &sandbox,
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
            "hook run failed: {completed}"
        );
        assert!(
            seen_headers
                .lock()
                .unwrap()
                .iter()
                .any(|v| v == "from-cap-std"),
            "expected X-Jailed-Hook header from jailed .rhai script"
        );
    }

    #[tokio::test]
    async fn runner_options_with_allow_scripting_false_rejects_hooked_spec() {
        use loadbench_core::config::{self, EnvOptions, ProcessEnv};
        use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
        use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
        use loadbench_core::safety::Redactor;
        use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};

        let hooked_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
hooks:
  before_request: "req.set_header(\"X-Blocked\", \"1\");"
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
        let spec = config::validate_str_with_env(hooked_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let effective = OperatorPolicy::default().intersect(&spec.safety);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let res = ScenarioRunner::new_with_feeders_and_options(
            spec,
            effective,
            None,
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
            Vec::new(),
            RunnerOptions::default().with_allow_scripting(false),
        )
        .await;
        assert!(
            res.is_err(),
            "ScenarioRunner with allow_scripting(false) must reject hooked spec"
        );
    }
}
