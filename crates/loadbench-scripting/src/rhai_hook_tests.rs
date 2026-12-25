use std::collections::BTreeMap;

use super::*;

#[test]
fn terminates_runaway_infinite_loop_at_operation_cap() {
    let hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                loop {}
            }
            "#,
        RhaiHookConfig::with_max_operations(500),
    )
    .expect("compile loop hook");

    let mut req = HookRequest {
        method: "GET".to_string(),
        path: "/health".to_string(),
        ..Default::default()
    };

    let err = hook
        .run_before_request(&mut req)
        .expect_err("infinite loop must terminate at operation cap");
    assert_eq!(err, RhaiHookError::OperationsLimitExceeded { limit: 500 });
}

#[test]
fn exposes_zero_filesystem_or_network_or_eval_access() {
    let disallowed_scripts = [
        r#"fn before_request(req) { open_file("/etc/passwd"); }"#,
        r#"fn before_request(req) { read_file("/etc/passwd"); }"#,
        r#"fn before_request(req) { write_file("/tmp/x", "y"); }"#,
        r#"fn before_request(req) { http_get("http://127.0.0.1"); }"#,
        r#"fn before_request(req) { tcp_connect("127.0.0.1:80"); }"#,
        r#"fn before_request(req) { eval("1 + 1"); }"#,
    ];

    for src in disallowed_scripts {
        let err = match RhaiHook::compile(src, RhaiHookConfig::default()) {
            Err(compile_err) => compile_err,
            Ok(hook) => {
                let mut req = HookRequest::default();
                hook.run_before_request(&mut req)
                    .expect_err("I/O and eval functions must not exist in sandbox")
            }
        };
        assert!(
            matches!(err, RhaiHookError::Compile(_) | RhaiHookError::Runtime(_)),
            "expected Compile or Runtime error for `{src}`, got {err:?}"
        );
    }
}

#[test]
fn module_imports_cannot_read_host_files() {
    struct RemoveOnDrop(std::path::PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let path =
        std::env::temp_dir().join(format!("lb_rhai_import_escape_{}.rhai", std::process::id()));
    std::fs::write(&path, "export let marker = \"host-file-read\";").expect("write module");
    let _cleanup = RemoveOnDrop(path.clone());
    let import_path = path.to_string_lossy().replace('\\', "\\\\");
    let source = format!(
        r#"
        fn before_request(req) {{
            import "{import_path}" as m;
            req.set_var("imported", m::marker);
        }}
        "#
    );

    let err = match RhaiHook::compile(&source, RhaiHookConfig::default()) {
        Err(compile_err) => compile_err,
        Ok(hook) => {
            let mut req = HookRequest::default();
            hook.run_before_request(&mut req)
                .expect_err("host file module import must be rejected")
        }
    };
    assert!(
        matches!(err, RhaiHookError::Compile(_) | RhaiHookError::Runtime(_)),
        "expected Compile or Runtime error for filesystem module import, got {err:?}"
    );
}

#[test]
fn before_request_hmac_sha256_signing_mutates_header() {
    let hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                let payload = req.method + "\n" + req.path + "\n" + req.body;
                let sig_hex = hmac_sha256_hex(req.get_var("hmac_secret"), payload);
                let sig_b64 = hmac_sha256_base64(req.get_var("hmac_secret"), payload);
                req.set_header("x-signature-hex", sig_hex);
                req.set_header("x-signature-b64", sig_b64);
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile signing hook");

    let mut req = HookRequest {
        method: "POST".to_string(),
        path: "/v1/orders".to_string(),
        body: r#"{"id":42}"#.to_string(),
        vars: BTreeMap::from([("hmac_secret".to_string(), "super-secret".to_string())]),
        ..Default::default()
    };

    let branch = hook.run_before_request(&mut req).expect("run signing hook");
    assert_eq!(branch, BranchAction::Continue);

    let expected_payload = "POST\n/v1/orders\n{\"id\":42}";
    assert_eq!(
        req.headers.get("x-signature-hex").map(String::as_str),
        Some(hmac_sha256_hex("super-secret", expected_payload).as_str())
    );
    assert_eq!(
        req.headers.get("x-signature-b64").map(String::as_str),
        Some(hmac_sha256_base64("super-secret", expected_payload).as_str())
    );
}

#[test]
fn after_response_hmac_verification_and_dynamic_branching() {
    let hook = RhaiHook::compile(
        r#"
            fn after_response(resp) {
                let expected = hmac_sha256_hex(resp.get_var("hmac_secret"), resp.body);
                if resp.header("x-signature") != expected {
                    return #{ action: "abort", reason: "bad response signature" };
                }
                if resp.status == 202 {
                    return "jump:poll_status";
                }
                if resp.status == 204 {
                    resp.skip();
                    return;
                }
                resp.set_var("verified", "true");
                "continue"
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile after_response hook");

    let body = r#"{"ok":true}"#.to_string();
    let valid_sig = hmac_sha256_hex("k1", &body);

    // 1. Valid 200 -> Continue + var set
    let mut resp_ok = HookResponse {
        status: 200,
        headers: BTreeMap::from([("x-signature".to_string(), valid_sig.clone())]),
        body: body.clone(),
        vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
    };
    assert_eq!(
        hook.run_after_response(&mut resp_ok).expect("200"),
        BranchAction::Continue
    );
    assert_eq!(
        resp_ok.vars.get("verified").map(String::as_str),
        Some("true")
    );

    // 2. Valid 202 -> JumpToStep("poll_status")
    let mut resp_jump = HookResponse {
        status: 202,
        headers: BTreeMap::from([("x-signature".to_string(), valid_sig.clone())]),
        body: body.clone(),
        vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
    };
    assert_eq!(
        hook.run_after_response(&mut resp_jump).expect("202"),
        BranchAction::JumpToStep("poll_status".to_string())
    );

    // 3. Valid 204 -> SkipStep via resp.skip()
    let mut resp_skip = HookResponse {
        status: 204,
        headers: BTreeMap::from([("x-signature".to_string(), valid_sig)]),
        body: body.clone(),
        vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
    };
    assert_eq!(
        hook.run_after_response(&mut resp_skip).expect("204"),
        BranchAction::SkipStep
    );

    // 4. Tampered signature -> AbortIteration
    let mut resp_bad = HookResponse {
        status: 200,
        headers: BTreeMap::from([("x-signature".to_string(), "deadbeef".to_string())]),
        body,
        vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
    };
    assert_eq!(
        hook.run_after_response(&mut resp_bad).expect("bad sig"),
        BranchAction::AbortIteration("bad response signature".to_string())
    );
}

#[test]
fn thread_local_engines_execute_compiled_hook_concurrently() {
    let hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                let sig = hmac_sha256_hex("thread-key", req.path);
                req.set_header("x-sig", sig);
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile hook");

    let mut handles = Vec::new();
    for i in 0..4 {
        let h = hook.clone();
        handles.push(std::thread::spawn(move || {
            let mut req = HookRequest {
                method: "GET".to_string(),
                path: format!("/items/{i}"),
                ..Default::default()
            };
            h.run_before_request(&mut req).expect("thread hook");
            assert_eq!(
                req.headers.get("x-sig").map(String::as_str),
                Some(hmac_sha256_hex("thread-key", &format!("/items/{i}")).as_str())
            );
        }));
    }

    for h in handles {
        h.join().expect("join thread");
    }
}

#[test]
fn unix_timestamp_ms_is_available_in_sandboxed_hooks() {
    let hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                let ts = unix_timestamp_ms();
                req.set_var("ts", ts.to_string());
                req.set_header("x-timestamp", ts.to_string());
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile timestamp hook");

    let mut req = HookRequest::default();
    hook.run_before_request(&mut req)
        .expect("run timestamp hook");
    let ts_val: i64 = req
        .vars
        .get("ts")
        .expect("ts var")
        .parse()
        .expect("integer timestamp");
    assert!(ts_val > 1_700_000_000_000);
    assert_eq!(
        req.headers.get("x-timestamp").map(String::as_str),
        Some(req.vars.get("ts").unwrap().as_str())
    );
}

#[test]
fn headers_are_case_insensitive_and_deduplicated_while_vars_preserve_case() {
    let hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                let existing = req.header("X-API-KEY");
                let from_map = req.headers["x-api-key"];
                req.set_var("SeenKey", existing + ":" + from_map);
                req.set_header("x-api-key", "rotated_secret_999");
                req.remove_header("X-REMOVE-ME");
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile header hook");

    let mut req = HookRequest {
        headers: BTreeMap::from([
            ("X-Api-Key".to_string(), "test-header-val".to_string()),
            ("x-remove-me".to_string(), "bye".to_string()),
        ]),
        ..Default::default()
    };
    hook.run_before_request(&mut req).expect("run header hook");
    assert_eq!(
        req.vars.get("SeenKey").map(String::as_str),
        Some("test-header-val:test-header-val")
    );
    // Case-variant duplicate must be removed.
    assert!(!req.headers.contains_key("X-Api-Key"));
    assert_eq!(
        req.headers.get("x-api-key").map(String::as_str),
        Some("rotated_secret_999")
    );
    assert!(!req.headers.contains_key("x-remove-me"));

    let resp_hook = RhaiHook::compile(
            r#"
            fn after_response(resp) {
                resp.set_var("SigCheck", resp.header("X-SIGNATURE") + ":" + resp.headers["x-signature"]);
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile resp header hook");
    let mut resp = HookResponse {
        status: 200,
        headers: BTreeMap::from([("X-Signature".to_string(), "abc123".to_string())]),
        ..Default::default()
    };
    resp_hook
        .run_after_response(&mut resp)
        .expect("run resp header hook");
    assert_eq!(
        resp.vars.get("SigCheck").map(String::as_str),
        Some("abc123:abc123")
    );
}

#[test]
fn static_jump_targets_extracts_all_forms_and_ignores_comments() {
    let hook = RhaiHook::compile(
        r#"
            // resp.jump_to("commented_out_step");
            /* return "jump:also_commented"; */
            fn after_response(resp) {
                if resp.status == 202 {
                    resp.jump_to("step_a");
                    return;
                }
                if resp.status == 203 {
                    return "jump:step_b";
                }
                if resp.status == 204 {
                    return #{ action: "jump", step: "step_c" };
                }
                if resp.status == 205 {
                    return #{ action: "jump_to_step", step: "step_d" };
                }
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile jump hook");

    let targets = hook.static_jump_targets();
    assert_eq!(
        targets,
        vec![
            "step_a".to_string(),
            "step_b".to_string(),
            "step_c".to_string(),
            "step_d".to_string(),
        ]
    );
}

#[test]
fn before_request_preserves_vars_and_headers_on_runtime_error_and_ops_limit() {
    let rt_hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                req.set_var("api_token", "var_secret_rt_1");
                req.set_header("Authorization", "Bearer hdr_secret_rt_2");
                throw "boom";
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile runtime error hook");
    let mut req_rt = HookRequest::default();
    let err_rt = rt_hook
        .run_before_request(&mut req_rt)
        .expect_err("throw must return Runtime error");
    assert!(matches!(err_rt, RhaiHookError::Runtime(_)));
    assert_eq!(
        req_rt.vars.get("api_token").map(String::as_str),
        Some("var_secret_rt_1")
    );
    assert_eq!(
        req_rt.headers.get("Authorization").map(String::as_str),
        Some("Bearer hdr_secret_rt_2")
    );

    let ops_hook = RhaiHook::compile(
        r#"
            fn before_request(req) {
                req.set_var("api_token", "var_secret_ops_1");
                req.set_header("X-Api-Key", "hdr_secret_ops_2");
                loop {}
            }
            "#,
        RhaiHookConfig::with_max_operations(50),
    )
    .expect("compile ops limit hook");
    let mut req_ops = HookRequest::default();
    let err_ops = ops_hook
        .run_before_request(&mut req_ops)
        .expect_err("loop must hit OperationsLimitExceeded");
    assert_eq!(
        err_ops,
        RhaiHookError::OperationsLimitExceeded { limit: 50 }
    );
    assert_eq!(
        req_ops.vars.get("api_token").map(String::as_str),
        Some("var_secret_ops_1")
    );
    assert_eq!(
        req_ops.headers.get("X-Api-Key").map(String::as_str),
        Some("hdr_secret_ops_2")
    );
}

#[test]
fn after_response_preserves_vars_on_runtime_error_and_ops_limit() {
    let rt_hook = RhaiHook::compile(
        r#"
            fn after_response(resp) {
                resp.set_var("session_secret", "resp_var_secret_rt_1");
                throw "boom";
            }
            "#,
        RhaiHookConfig::default(),
    )
    .expect("compile after_response runtime error hook");
    let mut resp_rt = HookResponse {
        status: 200,
        ..Default::default()
    };
    let err_rt = rt_hook
        .run_after_response(&mut resp_rt)
        .expect_err("throw must return Runtime error");
    assert!(matches!(err_rt, RhaiHookError::Runtime(_)));
    assert_eq!(
        resp_rt.vars.get("session_secret").map(String::as_str),
        Some("resp_var_secret_rt_1")
    );

    let ops_hook = RhaiHook::compile(
        r#"
            fn after_response(resp) {
                resp.set_var("session_secret", "resp_var_secret_ops_2");
                loop {}
            }
            "#,
        RhaiHookConfig::with_max_operations(50),
    )
    .expect("compile after_response ops limit hook");
    let mut resp_ops = HookResponse {
        status: 200,
        ..Default::default()
    };
    let err_ops = ops_hook
        .run_after_response(&mut resp_ops)
        .expect_err("loop must hit OperationsLimitExceeded");
    assert_eq!(
        err_ops,
        RhaiHookError::OperationsLimitExceeded { limit: 50 }
    );
    assert_eq!(
        resp_ops.vars.get("session_secret").map(String::as_str),
        Some("resp_var_secret_ops_2")
    );
}
