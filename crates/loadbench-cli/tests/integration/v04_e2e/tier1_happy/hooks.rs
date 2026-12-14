use super::super::harness::*;

// ============================================================================
// Tier 1 — Area 8: Sandboxed Rhai Hooks & BranchAction (5 tests)
// ============================================================================

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_01_before_request_hmac_signing_and_unix_timestamp_ms() {
    use ring::hmac;

    let (http_addr, captured, http_srv) = spawn_mock_http_router(|req| {
        if req.path == "/auth" {
            MockHttpReply::json(200, serde_json::json!({"signing_key": "hmac-key-007"}))
        } else {
            MockHttpReply::json(200, serde_json::json!({"signed": true}))
        }
    })
    .await;

    let tmp = TempDir::new("t1_a8_01");
    let spec_path = tmp.write_file(
        "rhai_hmac.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
setup:
  - post: "/auth"
    extract:
      KEY: {{ path: "$.signing_key", secret: true }}
hooks:
  before_request: |
    fn before_request(req) {{
      let key = req.get_var("KEY");
      let ts = unix_timestamp_ms();
      let msg = `${{ts}}:${{req.body}}`;
      let sig = hmac_sha256_hex(key, msg);
      req.set_header("X-Ts", `${{ts}}`);
      req.set_header("X-Sig", sig);
    }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "signed"
    steps:
      - post: "/orders"
        json: {{ item: "abc" }}
        checks: [{{ status: 200 }}]
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    let order_req = reqs
        .iter()
        .find(|r| r.path == "/orders")
        .expect("expected /orders request");
    let ts_str = order_req.headers.get("x-ts").expect("X-Ts header");
    let sig_hex = order_req.headers.get("x-sig").expect("X-Sig header");
    let ts_ms: i64 = ts_str.parse().expect("epoch ms integer");
    assert!(
        ts_ms > 1_700_000_000_000,
        "unexpected unix_timestamp_ms={ts_ms}"
    );

    let body_str = String::from_utf8_lossy(&order_req.body);
    let expected_msg = format!("{ts_str}:{body_str}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"hmac-key-007");
    let tag = hmac::sign(&key, expected_msg.as_bytes());
    let expected_hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sig_hex, &expected_hex);

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_02_step_level_hooks_override_spec_level_hooks() {
    let (addr, captured, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_02");
    let spec_path = tmp.write_file(
        "hook_override.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request: |
    fn before_request(req) {{ req.set_header("X-Hook", "top"); }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "s1"
        get: "/one"
      - name: "s2"
        get: "/two"
        hooks:
          before_request: |
            fn before_request(req) {{ req.set_header("X-Hook", "step"); }}
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    let r1 = reqs.iter().find(|r| r.path == "/one").unwrap();
    let r2 = reqs.iter().find(|r| r.path == "/two").unwrap();
    assert_eq!(r1.headers.get("x-hook").map(String::as_str), Some("top"));
    assert_eq!(r2.headers.get("x-hook").map(String::as_str), Some("step"));

    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_03_after_response_mutates_vars_and_case_insensitive_header() {
    let (addr, captured, srv) = spawn_mock_http_router(|req| {
        if req.path == "/first" {
            MockHttpReply {
                status: 200,
                reason: "OK".into(),
                headers: vec![("x-custom-id".into(), "id-777".into())],
                body: br#"{"ok":true}"#.to_vec(),
                delay: std::time::Duration::ZERO,
            }
        } else {
            MockHttpReply::json(200, serde_json::json!({"ok": true}))
        }
    })
    .await;

    let tmp = TempDir::new("t1_a8_03");
    let spec_path = tmp.write_file(
        "after_resp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "first"
        get: "/first"
        hooks:
          after_response: |
            fn after_response(resp) {{
              let id = resp.header("X-Custom-Id");
              resp.set_var("next_id", id);
            }}
      - name: "second"
        get: "/items/{{{{next_id}}}}"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    assert!(reqs.iter().any(|r| r.path == "/items/id-777"));
    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_04_branch_action_skip_step_and_jump_to_step() {
    let (addr, captured, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_04");
    let spec_path = tmp.write_file(
        "branch.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "branching"
    steps:
      - name: "step_1"
        get: "/step1"
        hooks:
          after_response: |
            fn after_response(resp) {{
              resp.jump_to("step_3");
            }}
      - name: "step_2"
        get: "/step2"
      - name: "step_3"
        get: "/step3"
      - name: "step_4"
        get: "/step4"
        hooks:
          before_request: |
            fn before_request(req) {{
              req.skip();
            }}
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    assert!(reqs.iter().any(|r| r.path == "/step1"));
    assert!(
        !reqs.iter().any(|r| r.path == "/step2"),
        "step_2 must be skipped by jump_to"
    );
    assert!(
        reqs.iter().any(|r| r.path == "/step3"),
        "step_3 must execute"
    );
    assert!(
        !reqs.iter().any(|r| r.path == "/step4"),
        "step_4 must be skipped by req.skip()"
    );

    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_05_operator_policy_max_hook_operations_allows_within_cap() {
    let (addr, _cap, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_05");
    let policy_path = tmp.write_file(
        "policy.yaml",
        "cidrs:\n  allow_loopback: true\nmax_hook_operations: 500\n",
    );
    let spec_path = tmp.write_file(
        "within_cap.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  max_operations: 400
  before_request: |
    fn before_request(req) {{
      let sum = 0;
      for i in 0..10 {{
        sum += i;
      }}
      req.set_header("X-Sum", `${{sum}}`);
    }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    srv.abort();
}
