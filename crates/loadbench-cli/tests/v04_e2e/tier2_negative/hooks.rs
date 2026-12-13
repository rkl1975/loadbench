use super::super::harness::*;

// ============================================================================
// Tier 2 — Area 8: Sandboxed Rhai Hooks & BranchAction (5 tests)
// ============================================================================

#[cfg(feature = "scripting")]
#[test]
fn t2_a8_01_rhai_syntax_error_and_unknown_jump_target() {
    let tmp = TempDir::new("t2_a8_01");

    let syntax_err = tmp.write_file(
        "bad_syntax.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: "fn before_request(req { broken"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r1 = run_cli(
        &["run", "--dry-run", syntax_err.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    // Note for #94 / Phase B: `--dry-run` validates static string literal `jump_to("...")` targets
    // against `scenario.steps` names (`v04-master-spec.md` §3.6); dynamic jump targets fail at runtime.
    let bad_jump = tmp.write_file(
        "bad_jump.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  after_response:
    script: |
      fn after_response(resp) {
        resp.jump_to("nonexistent_step")
      }
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "s1_step"
        get: "/"
"#,
    );
    let r2 = run_cli(&["run", "--dry-run", bad_jump.to_str().unwrap()], &[], None);
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_02_operations_limit_exceeded_and_policy_clamping() {
    let tmp = TempDir::new("t2_a8_02");
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let policy_path = tmp.write_file(
        "op_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
max_hook_operations: 200
"#,
    );
    let report_path = tmp.path().join("ops_limit.json");
    let spec_path = tmp.write_file(
        "ops_limit.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  max_operations: 5000
  before_request:
    script: |
      fn before_request(req) {{
        let sum = 0;
        for i in 0..1000 {{
          sum += i;
        }}
        req
      }}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;

    assert_ne!(res.code, Some(0), "expected failure on ops limit exceeded");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    let errs_str = report["errors"].to_string();
    assert!(
        errs_str.contains("200")
            && (errs_str.contains("operations") || errs_str.contains("Operations")),
        "expected clamped OperationsLimitExceeded (limit: 200) in errors: {errs_str}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_03_jump_to_step_infinite_loop_capped_at_64() {
    let tmp = TempDir::new("t2_a8_03");
    let (http_addr, cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let report_path = tmp.path().join("jump_cap.json");
    let spec_path = tmp.write_file(
        "jump_loop.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  after_response:
    script: |
      fn after_response(resp) {{
        resp.jump_to("step_1")
      }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "8s"
scenarios:
  - name: "s1"
    steps:
      - name: "step_1"
        get: "/loop"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--output-json".into(),
                report_path.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("JumpToStep infinite loop bounded and finished promptly");

    let hits = cap.lock().await.len();
    assert_eq!(
        res.code,
        Some(1),
        "expected threshold failure exit 1 after exceeding 64 jump cap (hits={hits}): stderr={}",
        res.stderr
    );
    // Each iteration performs 1 initial execution + 64 jumps = 65 requests before aborting iteration
    assert!(
        hits >= 65,
        "expected at least 65 step executions before 64-jump cap aborted iteration, got {hits}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    let errors = report["errors"].as_array().unwrap();
    assert!(!errors.is_empty());
    assert!(
        errors.iter().any(|e| e.to_string().contains("64")),
        "expected 64-jump cap error in report[errors]: {errors:?}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_04_abort_iteration_and_redactor_scrubbing() {
    let tmp = TempDir::new("t2_a8_04");
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let report_path = tmp.path().join("abort_redact.json");
    let spec_path = tmp.write_file(
        "abort_redact.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  before_request:
    script: |
      fn before_request(req) {{
        req.set_var("api_token", "secret_val_12345");
        req.abort("failed with secret_val_12345")
      }}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;

    assert_ne!(res.code, Some(0));
    let report_raw = std::fs::read_to_string(&report_path).unwrap();
    assert!(
        !report_raw.contains("secret_val_12345") && !res.stderr.contains("secret_val_12345"),
        "tainted secret leaked! report={report_raw}, stderr={}",
        res.stderr
    );
    assert!(
        report_raw.contains("[REDACTED]") || res.stderr.contains("[REDACTED]"),
        "expected [REDACTED] in abort error message: {report_raw}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_05_eval_host_io_blocked_and_mcp_scripting_rejected() {
    let tmp = TempDir::new("t2_a8_05");
    for (name, script) in [
        ("eval.yaml", "fn before_request(req) { eval(\"1+1\"); }"),
        (
            "open_file.yaml",
            "fn before_request(req) { open_file(\"/etc/passwd\"); }",
        ),
    ] {
        let p = tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: |
      {script}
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
            ),
        );
        let r = run_cli_async(
            vec!["run".into(), "--smoke".into(), p.to_str().unwrap().into()],
            vec![],
            None,
        )
        .await;
        assert_ne!(r.code, Some(0), "{name} unexpectedly succeeded");
        if name == "eval.yaml" {
            assert!(
                r.stderr.contains("eval"),
                "{name} expected 'eval' diagnostic in stderr: {}",
                r.stderr
            );
        } else {
            assert!(
                r.stderr.contains("open_file") || r.stdout.contains("open_file"),
                "{name} expected 'open_file' diagnostic in stderr/stdout: stderr={} stdout={}",
                r.stderr,
                r.stdout
            );
        }
    }

    // Opaque-box MCP CLI verification: default `loadbench mcp` (without --allow-rhai) rejects hooks.
    #[cfg(feature = "mcp")]
    {
        let ws_str = tmp.path().to_string_lossy().to_string();
        let hook_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    script: "fn before_request(req) {}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
        tokio::task::spawn_blocking(move || {
            let mut mcp = McpStdioClient::spawn(
                &["--workspace-root", &ws_str, "--allow-loopback"],
                &[],
                None,
            );
            let val = mcp
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": hook_yaml }),
                )
                .expect("validate_spec response");
            assert_eq!(val["valid"], false, "expected MCP to reject hooks: {val}");

            let run_err = mcp
                .call_tool("run_test", serde_json::json!({ "spec_yaml": hook_yaml }))
                .expect_err("MCP run_test must reject scripting hooks");
            let msg = run_err.to_string();
            assert!(
                run_err["code"].as_i64() == Some(-32602)
                    || msg.contains("Rhai")
                    || msg.contains("scripting"),
                "unexpected MCP scripting rejection error: {run_err}"
            );
        })
        .await
        .unwrap();
    }
}
