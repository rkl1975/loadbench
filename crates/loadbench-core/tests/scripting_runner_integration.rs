#![cfg(feature = "scripting")]

use std::convert::Infallible;
use std::net::SocketAddr;
#[cfg(any(feature = "protocols", feature = "http3"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use loadbench_core::config::{ConfigError, EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::engine::{
    MAX_STEP_JUMPS_PER_ITERATION, RunnerError, RunnerOptions, ScenarioRunner,
};
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, REDACTED, Redactor, SsrfPolicy,
};
use loadbench_core::scripting::{RhaiHookError, hmac_sha256_hex};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::net::TcpListener;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn build_policy(spec: &Spec, max_hook_operations: Option<u64>) -> (EffectivePolicy, SsrfPolicy) {
    let mut operator = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    operator.max_hook_operations = max_hook_operations;
    let effective = operator.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(Vec::new()),
        ..SsrfPolicy::default()
    };
    (effective, ssrf)
}

fn default_transport(request_timeout: Duration) -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: request_timeout,
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    }
}

#[derive(Debug, Clone)]
struct RecordedHttpReq {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

async fn spawn_http_hook_server() -> (
    SocketAddr,
    Arc<Mutex<Vec<RecordedHttpReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let rec_conn = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec_req = Arc::clone(&rec_conn);
                    async move {
                        let method = req.method().as_str().to_owned();
                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_else(|| req.uri().path().to_owned());
                        let path = req.uri().path().to_owned();
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_ascii_lowercase(),
                                    v.to_str().unwrap_or_default().to_owned(),
                                )
                            })
                            .collect::<Vec<_>>();
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        let body = String::from_utf8_lossy(&body_bytes).into_owned();
                        rec_req.lock().unwrap().push(RecordedHttpReq {
                            method,
                            path: path_and_query,
                            headers,
                            body: body.clone(),
                        });

                        let (status, resp_headers, resp_body) = match path.as_str() {
                            "/setup-secret" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"client_secret":"hmac_super_secret_key"}"#.to_string(),
                            ),
                            "/signed" => (
                                StatusCode::OK,
                                vec![("x-hook-tag", "signed-ok")],
                                serde_json::json!({
                                    "ok": true,
                                    "echo": body,
                                })
                                .to_string(),
                            ),
                            "/conflict" => (
                                StatusCode::CONFLICT,
                                vec![("x-conflict-mode", "skip")],
                                r#"{"error":"already_exists","reason":"dup_slot"}"#.to_string(),
                            ),
                            "/branch" => (
                                StatusCode::ACCEPTED,
                                vec![("x-next-hop", "target_step")],
                                r#"{"next":"target_step","token":"resp_hook_val_42"}"#.to_string(),
                            ),
                            "/skipped-middle" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"should_not_hit":true}"#.to_string(),
                            ),
                            "/target" => (
                                StatusCode::OK,
                                vec![],
                                serde_json::json!({
                                    "arrived": true,
                                    "echo": body,
                                })
                                .to_string(),
                            ),
                            "/loop" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"looping":true}"#.to_string(),
                            ),
                            "/abort-me" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"abort":true}"#.to_string(),
                            ),
                            "/echo-fail" => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                vec![("x-secret-echo", "secret_rhai_hdr_84")],
                                r#"{"leaked_var":"secret_rhai_var_42","leaked_hdr":"secret_rhai_hdr_84"}"#
                                    .to_string(),
                            ),
                            "/ok-ephem" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"r":"ephem_resp_secret_999","val":"ok"}"#.to_string(),
                            ),
                            "/extract-precedence" => (
                                StatusCode::OK,
                                vec![],
                                r#"{"shared_var":"from_extract_val"}"#.to_string(),
                            ),
                            _ => (
                                StatusCode::OK,
                                vec![],
                                r#"{"ok":true}"#.to_string(),
                            ),
                        };

                        let mut builder = Response::builder()
                            .status(status)
                            .header("content-type", "application/json");
                        for (k, v) in resp_headers {
                            builder = builder.header(k, v);
                        }
                        Ok::<_, Infallible>(
                            builder.body(Full::new(Bytes::from(resp_body))).unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });

    (addr, recorded, handle)
}

#[tokio::test]
async fn before_request_hmac_signing_file_path_merge_and_case_insensitive_headers() {
    let (addr, recorded, server) = spawn_http_hook_server().await;
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let rhai_path = dir.join(format!("loadbench_hook_after_{pid}.rhai"));
    std::fs::write(
        &rhai_path,
        r#"
if resp.header("X-HOOK-TAG") == "signed-ok" && resp.header("x-hook-tag") == "signed-ok" {
    resp.set_var("hook_seen_tag", resp.header("X-Hook-Tag"));
}
"continue"
"#,
    )
    .unwrap();

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
setup:
  - name: "seed_secret"
    get: "/setup-secret"
    extract:
      client_secret:
        path: "$.client_secret"
        secret: true
hooks:
  max_operations: 5000
  after_response:
    path: "{after_path}"
  before_request:
    script: |
      // Overridden on step "sign"
      "continue"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
thresholds:
  - "http_req_failed == 0"
scenarios:
  - name: "sign_flow"
    steps:
      - name: "sign"
        get: "/unsigned"
        headers:
          X-Existing: "keep-me"
          X-Remove-Me: "drop-me"
        hooks:
          before_request:
            script: |
              let secret = req.get_var("client_secret");
              let ts = unix_timestamp_ms();
              req.method = "POST";
              req.path = "/signed";
              req.body = "payload-" + ts.to_string();
              let existing = req.header("x-existing");
              req.remove_header("x-remove-me");
              let sig = hmac_sha256_hex(secret, ts.to_string() + ":" + req.method + ":" + req.path + ":" + req.body);
              req.set_header("X-Timestamp", ts.to_string());
              req.set_header("X-Existing", existing + "-mutated");
              req.set_header("X-Signature", "stale");
              req.set_header("x-signature", sig);
              req.set_var("api_key_secret", "super_secret_rhai_val_99");
              "continue"
        checks:
          - status: 200
          - jsonpath: "$.ok"
            min_matches: 1
      - name: "follow_up"
        get: "/target?tag={{{{hook_seen_tag}}}}"
        checks:
          - status: 200
"#,
        after_path = rhai_path.display()
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid spec")
        .spec
        .expect("materialized");
    let (effective, ssrf) = build_policy(&spec, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
        RunnerOptions::default(),
    )
    .await
    .expect("build runner");

    let dry = runner.dry_run().await.expect("dry_run");
    assert_eq!(dry.rendered_preview_urls.len(), 2);
    assert!(recorded.lock().unwrap().is_empty());

    let smoke = runner.run_smoke().await.expect("run_smoke");
    assert!(smoke.passed, "smoke failed: {smoke:?}");
    assert_eq!(smoke.steps.len(), 2);

    let res = runner.run_with_details(false).await.expect("run");
    assert!(res.thresholds_passed);
    assert_eq!(res.summary.http_req_failed, 0);

    let reqs = recorded.lock().unwrap().clone();
    let signed_reqs: Vec<_> = reqs.iter().filter(|r| r.path == "/signed").collect();
    assert!(!signed_reqs.is_empty());
    for r in signed_reqs {
        assert_eq!(r.method, "POST");
        assert!(r.body.starts_with("payload-"));
        assert!(
            !r.headers.iter().any(|(k, _)| k == "x-remove-me"),
            "removed header still present: {:?}",
            r.headers
        );
        let sig_headers: Vec<_> = r
            .headers
            .iter()
            .filter(|(k, _)| k == "x-signature")
            .collect();
        assert_eq!(
            sig_headers.len(),
            1,
            "expected deduplicated single x-signature header: {:?}",
            r.headers
        );
        let ts_hdr = r
            .headers
            .iter()
            .find(|(k, _)| k == "x-timestamp")
            .map(|(_, v)| v.as_str())
            .expect("x-timestamp");
        let expected_sig = hmac_sha256_hex(
            "hmac_super_secret_key",
            &format!("{ts_hdr}:POST:/signed:{}", r.body),
        );
        assert_eq!(sig_headers[0].1, expected_sig);
        let existing_hdr: Vec<_> = r
            .headers
            .iter()
            .filter(|(k, _)| k == "x-existing")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(existing_hdr, vec!["keep-me-mutated"]);
    }
    assert!(
        reqs.iter().any(|r| r.path == "/target?tag=signed-ok"),
        "expected follow_up step to receive resp.set_var tag: {reqs:?}"
    );

    let _ = std::fs::remove_file(&rhai_path);
    server.abort();
}

#[tokio::test]
async fn after_response_skip_jump_abort_and_loop_guard() {
    let (addr, recorded, server) = spawn_http_hook_server().await;

    // 1. SkipStep on 409 skips extract & checks cleanly; JumpToStep skips middle step and propagates vars.
    let yaml_branch = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "branch_flow"
    steps:
      - name: "conflict_step"
        post: "/conflict"
        hooks:
          after_response:
            script: |
              if resp.status == 409 && resp.header("X-Conflict-Mode") == "skip" {{
                  resp.skip();
              }} else {{
                  "continue"
              }}
        extract:
          never_present: "$.does_not_exist"
        checks:
          - status: 200
      - name: "branch_decider"
        get: "/branch"
        hooks:
          after_response:
            script: |
              resp.set_var("jumped_val", "from_branch_hook");
              resp.jump_to("target_step");
      - name: "skipped_middle"
        get: "/skipped-middle"
      - name: "target_step"
        post: "/target"
        body: "{{{{jumped_val}}}}"
        checks:
          - status: 200
          - jsonpath: "$.arrived"
            min_matches: 1
"#
    );
    let spec_b = validate_str_with_env(&yaml_branch, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(&spec_b, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_b = ScenarioRunner::new_with_options(
        spec_b,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();

    let smoke_b = runner_b.run_smoke().await.unwrap();
    assert!(smoke_b.passed, "branch smoke failed: {smoke_b:?}");
    let res_b = runner_b.run_with_details(false).await.unwrap();
    assert_eq!(res_b.summary.http_req_failed, 0);
    assert_eq!(res_b.summary.check_failures_total, 0);
    assert_eq!(res_b.summary.extract_failures_total, 0);

    let reqs_b = recorded.lock().unwrap().clone();
    assert!(
        !reqs_b.iter().any(|r| r.path == "/skipped-middle"),
        "JumpToStep must bypass skipped_middle"
    );
    let target_reqs: Vec<_> = reqs_b.iter().filter(|r| r.path == "/target").collect();
    assert!(!target_reqs.is_empty());
    assert!(target_reqs.iter().all(|r| r.body == "from_branch_hook"));

    // 2. AbortIteration records scrubbed reason and exits iteration before step 2.
    recorded.lock().unwrap().clear();
    let yaml_abort = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "abort_flow"
    steps:
      - name: "abort_step"
        get: "/abort-me"
        hooks:
          before_request:
            script: |
              req.set_var("auth_token", "tok_secret_leak_123");
              "continue"
          after_response:
            script: |
              resp.abort("aborting because tok_secret_leak_123 failed");
      - name: "never_reached"
        get: "/skipped-middle"
"#
    );
    let spec_a = validate_str_with_env(&yaml_abort, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_a, ssrf_a) = build_policy(&spec_a, None);
    let dns_a = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let redactor_a = Redactor::new();
    redactor_a.add_env_secrets([("API_SECRET_KEY", "tok_secret_leak_123")]);
    let runner_a = ScenarioRunner::new_with_options(
        spec_a,
        eff_a,
        Some(ssrf_a),
        redactor_a,
        default_transport(Duration::from_secs(2)),
        dns_a,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let res_a = runner_a.run_with_details(false).await.unwrap();
    assert!(res_a.summary.http_req_failed >= 1);
    assert!(!res_a.summary.errors.is_empty());
    let err_msg = &res_a.summary.errors[0].error;
    assert!(
        !err_msg.contains("tok_secret_leak_123"),
        "AbortIteration leaked secret: {err_msg}"
    );
    assert!(err_msg.contains(REDACTED), "expected [REDACTED]: {err_msg}");
    assert!(
        !recorded
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.path == "/skipped-middle"),
        "AbortIteration must exit iteration cleanly before step 2"
    );

    // 3. Infinite jump loop hits MAX_STEP_JUMPS_PER_ITERATION (64) and aborts cleanly.
    recorded.lock().unwrap().clear();
    let yaml_loop = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "loop_flow"
    steps:
      - name: "loop_step"
        get: "/loop"
        hooks:
          after_response:
            script: |
              #{{ action: "jump", step: "loop_step" }}
"#
    );
    let spec_l = validate_str_with_env(&yaml_loop, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_l, ssrf_l) = build_policy(&spec_l, None);
    let dns_l = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_l = ScenarioRunner::new_with_options(
        spec_l,
        eff_l,
        Some(ssrf_l),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_l,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let smoke_l = tokio::time::timeout(Duration::from_secs(5), runner_l.run_smoke())
        .await
        .expect("loop guard must prevent hang in smoke")
        .unwrap();
    assert!(!smoke_l.passed);
    let err_l = smoke_l
        .steps
        .last()
        .and_then(|s| s.error.as_deref())
        .unwrap_or("");
    assert!(
        err_l.contains(&MAX_STEP_JUMPS_PER_ITERATION.to_string()),
        "expected jump limit error, got: {err_l}"
    );

    server.abort();
}

#[tokio::test]
async fn startup_rejects_unknown_static_jump_targets_scrubs_compile_errors_and_handles_runtime_unknown_jump()
 {
    let (addr, _recorded, server) = spawn_http_hook_server().await;

    // 1. Static resp.jump_to("ghost_step") fails at startup (ConfigError::SemanticValidation).
    let yaml_static_bad = format!(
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
  - name: "bad_jump"
    steps:
      - name: "only_step"
        get: "/target"
        hooks:
          before_request:
            script: |
              req.jump_to("ghost_step");
"#
    );
    let spec_sb = validate_str_with_env(&yaml_static_bad, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(&spec_sb, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let err = ScenarioRunner::new_with_options(
        spec_sb,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
        RunnerOptions::default(),
    )
    .await
    .err()
    .expect("unknown static jump target must fail");
    assert!(
        matches!(
            err,
            RunnerError::Config(ConfigError::SemanticValidation { .. })
        ),
        "expected SemanticValidation for unknown static jump target, got: {err:?}"
    );

    // 2. Rhai compile error containing a registered secret is scrubbed before returning RunnerError::Scripting.
    let yaml_compile_err = format!(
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
  - name: "bad_compile"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          before_request:
            script: |
              fn f(compile_secret_token_999, compile_secret_token_999) {{}}
"#
    );
    let spec_ce = validate_str_with_env(&yaml_compile_err, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff2, ssrf2) = build_policy(&spec_ce, None);
    let dns2 = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let redactor2 = Redactor::new();
    redactor2.add_env_secrets([("COMPILE_SECRET_TOKEN", "compile_secret_token_999")]);
    let err2 = ScenarioRunner::new_with_options(
        spec_ce,
        eff2,
        Some(ssrf2),
        redactor2,
        default_transport(Duration::from_secs(2)),
        dns2,
        16,
        RunnerOptions::default(),
    )
    .await
    .err()
    .expect("compile error must fail");
    let msg2 = err2.to_string();
    assert!(
        matches!(err2, RunnerError::Scripting(RhaiHookError::Compile(_))),
        "expected RunnerError::Scripting(Compile), got: {err2:?}"
    );
    assert!(
        !msg2.contains("compile_secret_token_999"),
        "compile diagnostic leaked secret: {msg2}"
    );
    assert!(msg2.contains(REDACTED), "expected [REDACTED]: {msg2}");

    // 3. Dynamic runtime unknown jump ("dyn_" + "missing_step") aborts iteration cleanly and records error.
    let yaml_dyn_bad = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "dyn_bad_jump"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          after_response:
            script: |
              let prefix = "dyn_";
              resp.jump_to(prefix + "missing_step");
"#
    );
    let spec_db = validate_str_with_env(&yaml_dyn_bad, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff3, ssrf3) = build_policy(&spec_db, None);
    let dns3 = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_db = ScenarioRunner::new_with_options(
        spec_db,
        eff3,
        Some(ssrf3),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns3,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let res_db = runner_db.run_with_details(false).await.unwrap();
    assert!(!res_db.summary.errors.is_empty());
    assert!(
        res_db.summary.errors[0].error.contains("dyn_missing_step"),
        "unexpected error: {:?}",
        res_db.summary.errors[0]
    );

    server.abort();
}

#[tokio::test]
async fn with_allow_scripting_false_rejects_hooked_specs_but_allows_hookless_specs() {
    let (addr, _recorded, server) = spawn_http_hook_server().await;

    let hooked_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request:
    script: |
      "continue"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s1"
    steps:
      - name: "step1"
        get: "/target"
"#
    );
    let hooked_spec = validate_str_with_env(&hooked_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();

    // 1. RunnerOptions::default().with_allow_scripting(false) rejects at startup.
    let (eff, ssrf) = build_policy(&hooked_spec, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let err = ScenarioRunner::new_with_options(
        hooked_spec.clone(),
        eff.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        Arc::clone(&dns),
        16,
        RunnerOptions::default().with_allow_scripting(false),
    )
    .await
    .err()
    .expect("scripting disabled must reject hooked spec");
    assert!(
        matches!(
            err,
            RunnerError::Scripting(RhaiHookError::McpSandboxRejected)
        ),
        "expected McpSandboxRejected at startup, got: {err:?}"
    );

    // 2. ScenarioRunner::with_allow_scripting(false) rejects dry_run, run_smoke, and run.
    let runner = ScenarioRunner::new(
        hooked_spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        Arc::clone(&dns),
        16,
    )
    .await
    .unwrap()
    .with_allow_scripting(false);
    assert!(matches!(
        runner.dry_run().await,
        Err(RunnerError::Scripting(RhaiHookError::McpSandboxRejected))
    ));
    assert!(matches!(
        runner.run_smoke().await,
        Err(RunnerError::Scripting(RhaiHookError::McpSandboxRejected))
    ));
    assert!(matches!(
        runner.run(false).await,
        Err(RunnerError::Scripting(RhaiHookError::McpSandboxRejected))
    ));

    // 3. Hookless spec succeeds cleanly even with with_allow_scripting(false).
    let hookless_yaml = format!(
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
      - name: "step1"
        get: "/target"
"#
    );
    let hookless_spec = validate_str_with_env(&hookless_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_hl, ssrf_hl) = build_policy(&hookless_spec, None);
    let hookless_runner = ScenarioRunner::new_with_options(
        hookless_spec,
        eff_hl,
        Some(ssrf_hl),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
        RunnerOptions::default().with_allow_scripting(false),
    )
    .await
    .unwrap()
    .with_allow_scripting(false);
    hookless_runner.dry_run().await.expect("hookless dry_run");
    assert!(
        hookless_runner
            .run_smoke()
            .await
            .expect("hookless smoke")
            .passed
    );
    let details = hookless_runner
        .run_with_details(false)
        .await
        .expect("hookless run");
    assert_eq!(details.summary.http_req_failed, 0);

    server.abort();
}

#[tokio::test]
async fn operator_policy_max_hook_operations_clamping_zero_rejection_and_taint_scrubbing() {
    let (addr, _recorded, server) = spawn_http_hook_server().await;

    // 1. OperatorPolicy::from_yaml_str rejects max_hook_operations: 0.
    let err_zero_yaml = OperatorPolicy::from_yaml_str("max_hook_operations: 0\n").unwrap_err();
    assert!(
        err_zero_yaml.to_string().contains("max_hook_operations"),
        "unexpected error: {err_zero_yaml}"
    );

    // 2. Startup rejects EffectivePolicy with max_hook_operations: Some(0).
    let benign_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request:
    script: |
      "continue"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s1"
    steps:
      - name: "step1"
        get: "/target"
"#
    );
    let benign_spec = validate_str_with_env(&benign_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_zero, ssrf_zero) = build_policy(&benign_spec, Some(0));
    let dns_zero = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let err_zero = ScenarioRunner::new_with_options(
        benign_spec,
        eff_zero,
        Some(ssrf_zero),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_zero,
        16,
        RunnerOptions::default(),
    )
    .await
    .err()
    .expect("max_hook_operations == 0 must fail");
    assert!(
        matches!(
            err_zero,
            RunnerError::Config(ConfigError::SemanticValidation { .. })
        ),
        "expected SemanticValidation for max_hook_operations == 0, got: {err_zero:?}"
    );

    // 3. OperatorPolicy::max_hook_operations = Some(40) clamps spec max_operations = 50000 -> 40,
    //    terminating tight loop cleanly with OperationsLimitExceeded (no panic).
    let loop_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  max_operations: 50000
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "s1"
    steps:
      - name: "spin"
        get: "/target"
        hooks:
          before_request:
            script: |
              let i = 0;
              while true {{
                  i += 1;
              }}
              "continue"
"#
    );
    let loop_spec = validate_str_with_env(&loop_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_cap, ssrf_cap) = build_policy(&loop_spec, Some(40));
    let dns_cap = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_cap = ScenarioRunner::new_with_options(
        loop_spec,
        eff_cap,
        Some(ssrf_cap),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_cap,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let smoke_cap = runner_cap.run_smoke().await.unwrap();
    assert!(!smoke_cap.passed);
    let smoke_err = smoke_cap.steps[0].error.as_deref().unwrap_or("");
    assert!(
        smoke_err.contains("40") || smoke_err.to_lowercase().contains("operation"),
        "expected clamped OperationsLimitExceeded mentioning 40, got: {smoke_err}"
    );

    // 4. EphemeralTaintGuard scrubs values written by Rhai req.set_var + req.set_header from errors & snippets.
    let taint_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "taint_flow"
    steps:
      - name: "echo_fail"
        get: "/echo-fail"
        hooks:
          before_request:
            script: |
              req.set_var("my_api_key", "secret_rhai_var_42");
              req.set_header("X-Api-Key", "secret_rhai_hdr_84");
              "continue"
        checks:
          - status: 200
"#
    );
    let taint_spec = validate_str_with_env(&taint_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_t, ssrf_t) = build_policy(&taint_spec, None);
    let dns_t = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner_t = ScenarioRunner::new_with_options(
        taint_spec,
        eff_t,
        Some(ssrf_t),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_t,
        16,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let smoke_t = runner_t.run_smoke().await.unwrap();
    assert!(!smoke_t.passed);
    let smoke_snip = smoke_t.steps[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !smoke_snip.contains("secret_rhai_var_42") && !smoke_snip.contains("secret_rhai_hdr_84"),
        "smoke leaked Rhai-set secrets: {smoke_snip}"
    );
    assert!(
        smoke_snip.contains(REDACTED),
        "expected [REDACTED] in smoke snippet: {smoke_snip}, step: {:?}",
        smoke_t.steps[0]
    );

    let details_t = runner_t.run_with_details(false).await.unwrap();
    assert!(!details_t.summary.errors.is_empty());
    let ring_snip = details_t.summary.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !ring_snip.contains("secret_rhai_var_42") && !ring_snip.contains("secret_rhai_hdr_84"),
        "ErrorRingBuffer leaked Rhai-set secrets: {ring_snip}"
    );
    assert!(
        ring_snip.contains(REDACTED),
        "expected [REDACTED] in ErrorRingBuffer snippet: {ring_snip}"
    );

    server.abort();
}

#[tokio::test]
async fn ephemeral_taint_scrubs_secrets_across_hook_runtime_errors_invalid_branch_and_bearer_vars()
{
    let (addr, recorded, server) = spawn_http_hook_server().await;

    let build_runner = |yaml: String, max_hook_ops: Option<u64>| async move {
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf) = build_policy(&spec, max_hook_ops);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        ScenarioRunner::new_with_options(
            spec,
            eff,
            Some(ssrf),
            Redactor::new(),
            default_transport(Duration::from_secs(2)),
            dns,
            16,
            RunnerOptions::default(),
        )
        .await
        .unwrap()
    };

    // Bug 1a: before_request set_var + set_header + throw -> scrubbed in SmokeStepTrace & ErrorRingBuffer.
    let yaml_bug1_throw = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug1_throw"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          before_request:
            script: |
              req.set_var("api_token", "ephem_var_secret_777");
              req.set_header("Authorization", "Bearer ephem_hdr_secret_888");
              throw "boom var=" + req.get_var("api_token") + " hdr=" + req.header("Authorization");
"#
    );
    let runner_b1t = build_runner(yaml_bug1_throw, None).await;
    let smoke_b1t = runner_b1t.run_smoke().await.unwrap();
    assert!(!smoke_b1t.passed);
    let smoke_err_b1t = smoke_b1t.steps[0].error.as_deref().unwrap_or("");
    assert!(
        !smoke_err_b1t.contains("ephem_var_secret_777")
            && !smoke_err_b1t.contains("ephem_hdr_secret_888"),
        "Bug 1 smoke leaked secret: {smoke_err_b1t}"
    );
    assert!(smoke_err_b1t.contains(REDACTED));
    let res_b1t = runner_b1t.run_with_details(false).await.unwrap();
    assert!(!res_b1t.summary.errors.is_empty());
    let ring_err_b1t = &res_b1t.summary.errors[0].error;
    assert!(
        !ring_err_b1t.contains("ephem_var_secret_777")
            && !ring_err_b1t.contains("ephem_hdr_secret_888"),
        "Bug 1 ErrorRingBuffer leaked secret: {ring_err_b1t}"
    );
    assert!(ring_err_b1t.contains(REDACTED));

    // Bug 1b: before_request set_var + set_header + OperationsLimitExceeded -> cleanly errors without panic or leak.
    let yaml_bug1_ops = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug1_ops"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          before_request:
            script: |
              req.set_var("api_token", "ephem_ops_secret_333");
              req.set_header("Authorization", "Bearer ephem_ops_hdr_444");
              let i = 0;
              while true {{
                  i += 1;
              }}
"#
    );
    let runner_b1o = build_runner(yaml_bug1_ops, Some(40)).await;
    let smoke_b1o = runner_b1o.run_smoke().await.unwrap();
    assert!(!smoke_b1o.passed);
    let smoke_err_b1o = smoke_b1o.steps[0].error.as_deref().unwrap_or("");
    assert!(smoke_err_b1o.contains("40"));
    assert!(
        !smoke_err_b1o.contains("ephem_ops_secret_333")
            && !smoke_err_b1o.contains("ephem_ops_hdr_444")
    );
    let res_b1o = runner_b1o.run_with_details(false).await.unwrap();
    assert!(!res_b1o.summary.errors.is_empty());
    assert!(res_b1o.summary.errors[0].error.contains("40"));

    // Bug 2: before_request set_var + invalid branch return -> scrubbed in SmokeStepTrace & ErrorRingBuffer.
    let yaml_bug2 = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug2_branch"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          before_request:
            script: |
              req.set_var("api_token", "ephem_branch_secret_555");
              return "bad_branch_" + req.get_var("api_token");
"#
    );
    let runner_b2 = build_runner(yaml_bug2, None).await;
    let smoke_b2 = runner_b2.run_smoke().await.unwrap();
    assert!(!smoke_b2.passed);
    let smoke_err_b2 = smoke_b2.steps[0].error.as_deref().unwrap_or("");
    assert!(
        !smoke_err_b2.contains("ephem_branch_secret_555"),
        "Bug 2 smoke leaked secret: {smoke_err_b2}"
    );
    assert!(smoke_err_b2.contains(REDACTED));
    let res_b2 = runner_b2.run_with_details(false).await.unwrap();
    assert!(!res_b2.summary.errors.is_empty());
    let ring_err_b2 = &res_b2.summary.errors[0].error;
    assert!(
        !ring_err_b2.contains("ephem_branch_secret_555"),
        "Bug 2 ErrorRingBuffer leaked secret: {ring_err_b2}"
    );
    assert!(ring_err_b2.contains(REDACTED));

    // Bug 3a: after_response resp.set_var + throw -> scrubbed in error & response_body_snippet.
    let yaml_bug3_throw = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug3_throw"
    steps:
      - name: "s1"
        get: "/ok-ephem"
        hooks:
          after_response:
            script: |
              resp.set_var("session_secret", "ephem_resp_secret_999");
              throw "boom " + resp.get_var("session_secret");
"#
    );
    let runner_b3t = build_runner(yaml_bug3_throw, None).await;
    let smoke_b3t = runner_b3t.run_smoke().await.unwrap();
    assert!(!smoke_b3t.passed);
    let smoke_err_b3t = smoke_b3t.steps[0].error.as_deref().unwrap_or("");
    assert!(
        !smoke_err_b3t.contains("ephem_resp_secret_999"),
        "Bug 3 smoke error leaked secret: {smoke_err_b3t}"
    );
    assert!(smoke_err_b3t.contains(REDACTED));
    let res_b3t = runner_b3t.run_with_details(false).await.unwrap();
    assert!(!res_b3t.summary.errors.is_empty());
    let ring_err_b3t = &res_b3t.summary.errors[0].error;
    let ring_snip_b3t = res_b3t.summary.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !ring_err_b3t.contains("ephem_resp_secret_999")
            && !ring_snip_b3t.contains("ephem_resp_secret_999"),
        "Bug 3 ErrorRingBuffer leaked secret: err={ring_err_b3t}, snip={ring_snip_b3t}"
    );
    assert!(ring_err_b3t.contains(REDACTED) && ring_snip_b3t.contains(REDACTED));

    // Bug 3b: after_response resp.set_var + invalid branch return -> scrubbed in error & response_body_snippet.
    let yaml_bug3_branch = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug3_branch"
    steps:
      - name: "s1"
        get: "/ok-ephem"
        hooks:
          after_response:
            script: |
              resp.set_var("session_secret", "ephem_resp_secret_999");
              return "bad_after_" + resp.get_var("session_secret");
"#
    );
    let runner_b3b = build_runner(yaml_bug3_branch, None).await;
    let smoke_b3b = runner_b3b.run_smoke().await.unwrap();
    assert!(!smoke_b3b.passed);
    let smoke_err_b3b = smoke_b3b.steps[0].error.as_deref().unwrap_or("");
    assert!(
        !smoke_err_b3b.contains("ephem_resp_secret_999"),
        "Bug 3 invalid branch smoke error leaked secret: {smoke_err_b3b}"
    );
    assert!(smoke_err_b3b.contains(REDACTED));
    let res_b3b = runner_b3b.run_with_details(false).await.unwrap();
    assert!(!res_b3b.summary.errors.is_empty());
    let ring_err_b3b = &res_b3b.summary.errors[0].error;
    let ring_snip_b3b = res_b3b.summary.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(
        !ring_err_b3b.contains("ephem_resp_secret_999")
            && !ring_snip_b3b.contains("ephem_resp_secret_999"),
        "Bug 3 invalid branch ErrorRingBuffer leaked secret: err={ring_err_b3b}, snip={ring_snip_b3b}"
    );
    assert!(ring_err_b3b.contains(REDACTED) && ring_snip_b3b.contains(REDACTED));

    // Bug 4: before_request set_var("authorization", "Bearer <tok>") + abort(<tok>) -> stripped token scrubbed.
    let yaml_bug4 = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "bug4_bearer_var"
    steps:
      - name: "s1"
        get: "/target"
        hooks:
          before_request:
            script: |
              req.set_var("authorization", "Bearer bearer_secret_111");
              req.abort("failed with bearer_secret_111");
"#
    );
    let runner_b4 = build_runner(yaml_bug4, None).await;
    let smoke_b4 = runner_b4.run_smoke().await.unwrap();
    assert!(!smoke_b4.passed);
    let smoke_err_b4 = smoke_b4.steps[0].error.as_deref().unwrap_or("");
    assert!(
        !smoke_err_b4.contains("bearer_secret_111"),
        "Bug 4 smoke leaked stripped bearer token: {smoke_err_b4}"
    );
    assert!(smoke_err_b4.contains(REDACTED));
    let res_b4 = runner_b4.run_with_details(false).await.unwrap();
    assert!(!res_b4.summary.errors.is_empty());
    let ring_err_b4 = &res_b4.summary.errors[0].error;
    assert!(
        !ring_err_b4.contains("bearer_secret_111"),
        "Bug 4 ErrorRingBuffer leaked stripped bearer token: {ring_err_b4}"
    );
    assert!(ring_err_b4.contains(REDACTED));

    // Extract overwrite precedence: after_response runs before extract, so extract wins on same var name.
    recorded.lock().unwrap().clear();
    let yaml_precedence = format!(
        r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "60ms"
scenarios:
  - name: "extract_precedence"
    steps:
      - name: "s1"
        get: "/extract-precedence"
        hooks:
          after_response:
            script: |
              resp.set_var("shared_var", "from_hook_val");
              "continue"
        extract:
          shared_var: "$.shared_var"
      - name: "s2"
        post: "/target"
        body: "{{{{shared_var}}}}"
        checks:
          - status: 200
"#
    );
    let runner_prec = build_runner(yaml_precedence, None).await;
    let smoke_prec = runner_prec.run_smoke().await.unwrap();
    assert!(smoke_prec.passed, "precedence smoke failed: {smoke_prec:?}");
    let res_prec = runner_prec.run_with_details(false).await.unwrap();
    assert_eq!(res_prec.summary.http_req_failed, 0);
    let target_reqs: Vec<_> = recorded
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/target")
        .cloned()
        .collect();
    assert!(!target_reqs.is_empty());
    assert!(
        target_reqs.iter().all(|r| r.body == "from_extract_val"),
        "expected extract to overwrite resp.set_var, got: {target_reqs:?}"
    );

    server.abort();
}

#[cfg(feature = "protocols")]
mod cross_protocol_tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use http_body_util::combinators::BoxBody;
    use loadbench_core::protocols::grpc::{DynamicCodec, load_descriptor_pool_from_proto_source};
    use prost_reflect::DynamicMessage;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::TcpListenerStream;
    use tokio_tungstenite::tungstenite::Message;
    use tonic::body::Body as TonicBody;
    use tonic::codegen::Service;
    use tonic::codegen::http::Request as TonicHttpRequest;
    use tonic::server::{Grpc as ServerGrpc, NamedService};
    use tonic::transport::Server;
    use tonic::{Request as TonicRequest, Response as TonicResponse, Status};

    const ECHO_PROTO: &str = r#"
syntax = "proto3";
package loadbench.echo.v1;

message EchoRequest {
  string message = 1;
  int32 count = 2;
}

message EchoReply {
  string message = 1;
  int32 count = 2;
}

service EchoService {
  rpc Unary(EchoRequest) returns (EchoReply);
}
"#;

    struct MockEchoSvc {
        pool: prost_reflect::DescriptorPool,
        seen_hook_header: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl tonic::server::UnaryService<DynamicMessage> for MockEchoSvc {
        type Response = DynamicMessage;
        type Future = Pin<
            Box<
                dyn std::future::Future<Output = Result<TonicResponse<DynamicMessage>, Status>>
                    + Send,
            >,
        >;

        fn call(&mut self, request: TonicRequest<DynamicMessage>) -> Self::Future {
            let hdr_val = request
                .metadata()
                .get("x-grpc-hook")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            self.seen_hook_header.lock().unwrap().push(hdr_val);
            let req_msg = request.into_inner();
            let reply_desc = self
                .pool
                .get_message_by_name("loadbench.echo.v1.EchoReply")
                .unwrap();
            let mut reply = DynamicMessage::new(reply_desc);
            if let Some(m) = req_msg.get_field_by_name("message") {
                reply.set_field_by_name("message", m.into_owned());
            }
            if let Some(c) = req_msg.get_field_by_name("count") {
                reply.set_field_by_name("count", c.into_owned());
            }
            let mut resp = TonicResponse::new(reply);
            resp.metadata_mut()
                .insert("x-grpc-reply-tag", "grpc-hook-ok".parse().unwrap());
            Box::pin(async move { Ok(resp) })
        }
    }

    #[derive(Clone)]
    struct DynamicMockEchoService {
        pool: prost_reflect::DescriptorPool,
        seen_hook_header: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl tonic::server::NamedService for DynamicMockEchoService {
        const NAME: &'static str = "loadbench.echo.v1.EchoService";
    }

    impl Service<TonicHttpRequest<TonicBody>> for DynamicMockEchoService {
        type Response = tonic::codegen::http::Response<TonicBody>;
        type Error = std::convert::Infallible;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: TonicHttpRequest<TonicBody>) -> Self::Future {
            let pool = self.pool.clone();
            let seen = Arc::clone(&self.seen_hook_header);
            let svc = self.pool.get_service_by_name(Self::NAME).unwrap();
            let path = req.uri().path().to_owned();
            Box::pin(async move {
                let method_name = path.rsplit('/').next().unwrap_or("");
                let method_desc = svc.methods().find(|m| m.name() == method_name).unwrap();
                let codec = DynamicCodec::new(method_desc.output(), method_desc.input());
                let mut grpc = ServerGrpc::new(codec);
                let handler = MockEchoSvc {
                    pool,
                    seen_hook_header: seen,
                };
                Ok(grpc.unary(handler, req).await)
            })
        }
    }

    #[tokio::test]
    async fn grpc_hooks_mutate_metadata_body_and_propagate_after_response_var() {
        let pool = load_descriptor_pool_from_proto_source("echo.proto", ECHO_PROTO).unwrap();
        let fds = pool.encode_to_vec();
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(&fds)
            .build_v1()
            .unwrap();
        let seen_hdrs = Arc::new(Mutex::new(Vec::new()));
        let echo_svc = DynamicMockEchoService {
            pool,
            seen_hook_header: Arc::clone(&seen_hdrs),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(reflection)
                .add_service(echo_svc)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "grpc_hooks"
    steps:
      - name: "unary"
        grpc:
          method: "loadbench.echo.v1.EchoService/Unary"
          json:
            message: "original"
            count: 1
        hooks:
          before_request:
            script: |
              req.set_header("X-Grpc-Hook", "mutated-meta");
              req.body = "{{\"message\":\"hooked-grpc\",\"count\":7}}";
              "continue"
          after_response:
            script: |
              if resp.header("X-Grpc-Reply-Tag") == "grpc-hook-ok" {{
                  resp.set_var("grpc_ok", "yes");
              }}
              "continue"
        checks:
          - grpc_status: 0
          - jsonpath: "$.message"
            min_matches: 1
            min_len: 11
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf) = build_policy(&spec, None);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = ScenarioRunner::new_with_options(
            spec,
            eff,
            Some(ssrf),
            Redactor::new(),
            default_transport(Duration::from_secs(2)),
            dns,
            16,
            RunnerOptions::default(),
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(smoke.passed, "gRPC hook smoke failed: {smoke:?}");
        assert!(
            smoke.steps[0]
                .response_body_snippet
                .as_deref()
                .unwrap_or("")
                .contains("hooked-grpc")
        );
        let res = runner.run_with_details(false).await.unwrap();
        assert_eq!(res.summary.http_req_failed, 0);
        assert!(res.summary.http_reqs_total >= 1);
        assert!(
            seen_hdrs
                .lock()
                .unwrap()
                .iter()
                .any(|h| h.as_deref() == Some("mutated-meta"))
        );

        server.abort();
    }

    #[tokio::test]
    async fn ws_and_sse_hooks_execute_before_request_and_after_response() {
        // 1. WebSocket server & runner hook check
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let ws_seen_paths_c = Arc::clone(&ws_seen_paths);
        let ws_seen_payloads = Arc::new(Mutex::new(Vec::<(Option<String>, String)>::new()));
        let ws_seen_payloads_c = Arc::clone(&ws_seen_payloads);
        let ws_server = tokio::spawn(async move {
            while let Ok((tcp, _)) = ws_listener.accept().await {
                let paths = Arc::clone(&ws_seen_paths_c);
                let payloads = Arc::clone(&ws_seen_payloads_c);
                tokio::spawn(async move {
                    let mut p = String::new();
                    let mut hdr = None::<String>;
                    #[allow(clippy::result_large_err)]
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(
                        tcp,
                        |req: &http::Request<()>, mut resp: http::Response<()>| {
                            p = req.uri().path().to_owned();
                            hdr = req
                                .headers()
                                .get("x-ws-hook")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            resp.headers_mut()
                                .insert("x-ws-srv", http::HeaderValue::from_static("ready"));
                            Ok(resp)
                        },
                    )
                    .await
                    else {
                        return;
                    };
                    paths.lock().unwrap().push(p);
                    if let Some(Ok(Message::Text(txt))) = ws.next().await {
                        payloads
                            .lock()
                            .unwrap()
                            .push((hdr.clone(), txt.to_string()));
                        let reply = serde_json::json!({
                            "hdr": hdr,
                            "echo": txt.as_str(),
                        })
                        .to_string();
                        let _ = ws.send(Message::Text(reply.into())).await;
                    }
                });
            }
        });

        let ws_yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "ws_hook_flow"
    steps:
      - name: "ws_step"
        ws:
          path: "/orig"
          send_text: "orig_msg"
          frames: 1
        hooks:
          before_request:
            script: |
              req.path = "/hooked-ws";
              req.set_header("X-Ws-Hook", "ws-signed");
              req.body = "hooked_ws_payload";
              "continue"
          after_response:
            script: |
              if resp.header("X-Ws-Srv") == "ready" {{
                  resp.set_var("ws_hook_ok", "1");
              }}
              "continue"
        checks:
          - jsonpath: "$.hdr"
            min_len: 9
          - jsonpath: "$.echo"
            min_len: 17
"#
        );
        let ws_spec = validate_str_with_env(&ws_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff_ws, ssrf_ws) = build_policy(&ws_spec, None);
        let dns_ws = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ws_runner = ScenarioRunner::new_with_options(
            ws_spec,
            eff_ws,
            Some(ssrf_ws),
            Redactor::new(),
            default_transport(Duration::from_secs(2)),
            dns_ws,
            16,
            RunnerOptions::default(),
        )
        .await
        .unwrap();
        let ws_smoke = ws_runner.run_smoke().await.unwrap();
        assert!(ws_smoke.passed, "WS smoke failed: {ws_smoke:?}");
        let ws_res = ws_runner.run_with_details(false).await.unwrap();
        assert_eq!(ws_res.summary.http_req_failed, 0);
        assert!(
            ws_seen_paths
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == "/hooked-ws")
        );
        assert!(
            ws_seen_payloads
                .lock()
                .unwrap()
                .iter()
                .any(|(h, b)| h.as_deref() == Some("ws-signed") && b == "hooked_ws_payload")
        );
        ws_server.abort();

        // 2. SSE server & runner hook check
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let sse_hits = Arc::new(AtomicUsize::new(0));
        let sse_hits_c = Arc::clone(&sse_hits);
        let sse_seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let sse_seen_c = Arc::clone(&sse_seen);
        let sse_server = tokio::spawn(async move {
            while let Ok((tcp, _)) = sse_listener.accept().await {
                let hits = Arc::clone(&sse_hits_c);
                let seen = Arc::clone(&sse_seen_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits_r = Arc::clone(&hits);
                        let seen_r = Arc::clone(&seen);
                        async move {
                            hits_r.fetch_add(1, Ordering::SeqCst);
                            let hook_hdr = req
                                .headers()
                                .get("x-sse-hook")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let path = req.uri().path().to_owned();
                            seen_r
                                .lock()
                                .unwrap()
                                .push((path.clone(), hook_hdr.clone()));
                            let (tx, rx) =
                                mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(4);
                            let ev =
                                format!("data: {{\"path\":\"{path}\",\"hdr\":\"{hook_hdr}\"}}\n\n");
                            let _ = tx.send(Ok(hyper::body::Frame::data(Bytes::from(ev)))).await;
                            let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
                            let body: BoxBody<Bytes, Infallible> =
                                BoxBody::new(http_body_util::StreamBody::new(stream));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/event-stream")
                                    .header("x-sse-srv", "stream-ok")
                                    .body(body)
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TestHyperIo(tcp), svc)
                        .await;
                });
            }
        });

        let sse_yaml = format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "sse_hook_flow"
    steps:
      - name: "sse_step"
        sse:
          path: "/orig-sse"
        hooks:
          before_request:
            script: |
              req.path = "/hooked-sse";
              req.set_header("X-Sse-Hook", "sse-ok");
              "continue"
          after_response:
            script: |
              if resp.header("X-Sse-Srv") == "stream-ok" {{
                  resp.set_var("sse_hooked", "true");
              }}
              "continue"
        checks:
          - status: 200
          - jsonpath: "$.path"
            min_len: 11
          - jsonpath: "$.hdr"
            min_len: 6
"#
        );
        let sse_spec = validate_str_with_env(&sse_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff_s, ssrf_s) = build_policy(&sse_spec, None);
        let dns_s = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let sse_runner = ScenarioRunner::new_with_options(
            sse_spec,
            eff_s,
            Some(ssrf_s),
            Redactor::new(),
            default_transport(Duration::from_secs(2)),
            dns_s,
            16,
            RunnerOptions::default(),
        )
        .await
        .unwrap();
        let sse_smoke = sse_runner.run_smoke().await.unwrap();
        assert!(sse_smoke.passed, "SSE smoke failed: {sse_smoke:?}");
        let sse_res = sse_runner.run_with_details(false).await.unwrap();
        assert_eq!(sse_res.summary.http_req_failed, 0);
        assert!(sse_hits.load(Ordering::SeqCst) >= 1);
        assert!(
            sse_seen
                .lock()
                .unwrap()
                .iter()
                .any(|(p, h)| p == "/hooked-sse" && h == "sse-ok")
        );
        sse_server.abort();
    }
}

#[cfg(feature = "http3")]
mod http3_tests {
    use super::*;
    use loadbench_core::transport::TlsOptions;

    #[tokio::test]
    async fn http3_hooks_mutate_request_and_inspect_response() {
        let cert =
            rcgen::generate_simple_self_signed(["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let cert_pem = cert.cert.pem();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );

        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
        let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let seen_c = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let hits_conn = Arc::clone(&hits_c);
                let seen_conn = Arc::clone(&seen_c);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        hits_conn.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        let hdr = req
                            .headers()
                            .get("x-h3-hook")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        seen_conn.lock().unwrap().push((path.clone(), hdr.clone()));
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("x-h3-srv", "quic-ok")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_err() {
                            break;
                        }
                        let body = serde_json::json!({
                            "path": path,
                            "hdr": hdr,
                        })
                        .to_string();
                        let _ = stream.send_data(Bytes::from(body)).await;
                        let _ = stream.finish().await;
                    }
                });
            }
        });

        let yaml = format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "h3_hook_flow"
    steps:
      - name: "h3_step"
        get: "/orig-h3"
        hooks:
          before_request:
            script: |
              req.path = "/hooked-h3";
              req.set_header("X-H3-Hook", "quic-signed");
              "continue"
          after_response:
            script: |
              if resp.header("X-H3-Srv") == "quic-ok" {{
                  resp.set_var("h3_ok", "yes");
              }}
              "continue"
        checks:
          - status: 200
          - jsonpath: "$.path"
            min_len: 10
          - jsonpath: "$.hdr"
            min_len: 11
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf) = build_policy(&spec, None);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let mut transport = default_transport(Duration::from_secs(2));
        transport.tls = TlsOptions {
            custom_ca_pem: Some(cert_pem.into_bytes()),
            ..Default::default()
        };
        let runner = ScenarioRunner::new_with_options(
            spec,
            eff,
            Some(ssrf),
            Redactor::new(),
            transport,
            dns,
            16,
            RunnerOptions::default(),
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(smoke.passed, "HTTP/3 hook smoke failed: {smoke:?}");
        let res = runner.run_with_details(false).await.unwrap();
        assert_eq!(res.summary.http_req_failed, 0);
        assert!(hits.load(Ordering::SeqCst) >= 1);
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(p, h)| p == "/hooked-h3" && h == "quic-signed")
        );

        server.abort();
    }
}

#[tokio::test]
async fn header_extract_secrets_are_scrubbed_when_after_response_aborts_first() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                // Sensitive by name (contains "token") but not one of the fixed header names.
                let resp = "HTTP/1.1 200 OK\r\nx-session-token: hook-leak-secret-901\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    let yaml = format!(
        r#"
version: "1"
kind: http
target: "http://{addr}"
phases:
  - {{ name: p, executor: constant-vus, vus: 1, duration: 100ms }}
scenarios:
  - name: s
    steps:
      - get: /
        extract: {{ session: {{ header: x-session-token }} }}
        hooks:
          after_response: 'resp.abort("stop")'
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(&spec, None);
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
    )
    .await
    .unwrap();
    let summary = runner.run(false).await.unwrap();
    assert!(!summary.errors.is_empty());
    let errors = serde_json::to_string(&summary.errors).unwrap();
    assert!(errors.contains("x-session-token"), "{errors}");
    assert!(!errors.contains("hook-leak-secret-901"), "{errors}");
    let smoke = serde_json::to_string(&runner.run_smoke().await.unwrap()).unwrap();
    assert!(!smoke.contains("hook-leak-secret-901"), "{smoke}");
    server.abort();
}
