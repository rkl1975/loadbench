use super::*;
use loadbench_core::config;

#[test]
fn sensitive_query_env_var_covers_boundary_names_without_hash_false_positive() {
    for (param, expected) in [
        ("session_token", Some("SESSION_TOKEN")),
        ("sessionToken", Some("SESSIONTOKEN")),
        ("session%5Ftoken", Some("SESSION_TOKEN")),
        ("password", Some("PASSWORD")),
        ("q%23key", None),
        ("q#key", None),
        ("page", None),
    ] {
        assert_eq!(
            sensitive_query_env_var(param).as_deref(),
            expected,
            "param={param}"
        );
    }
}

#[test]
fn issue_4_ac_rewrites_auth_cookie_and_api_key_and_validates() {
    let cmd = r#"curl -H "Authorization: Bearer tok_123" -H "Cookie: sid=abc" "https://api.example.com/v1/items?api_key=xyz""#;
    let res = import_curl(cmd).expect("import should succeed");

    assert!(res.yaml.contains("${AUTH_TOKEN}"));
    assert!(res.yaml.contains("${COOKIE}"));
    assert!(res.yaml.contains("${API_KEY}"));
    assert!(!res.yaml.contains("tok_123"));
    assert!(!res.yaml.contains("sid=abc"));
    assert!(!res.yaml.contains("xyz"));
    assert_eq!(
        res.required_env_vars,
        vec![
            "API_KEY".to_string(),
            "AUTH_TOKEN".to_string(),
            "COOKIE".to_string()
        ]
    );

    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn supports_post_json_flag_and_x_api_key_and_user_agent() {
    let cmd = format!(
        r#"curl -X POST https://api.example.com/v1/orders \
            -H 'X-API-Key: {}' \
            -A 'loadbench-test/1.0' \
            --json '{{"item":"widget","qty":2}}'"#,
        ["super", "secret", "key"].join("_")
    );
    let res = import_curl(&cmd).expect("import should succeed");

    assert!(res.yaml.contains("post: \"/v1/orders\""));
    assert!(res.yaml.contains("\"${API_KEY}\""));
    assert!(!res.yaml.contains("super_secret_key"));
    assert!(res.yaml.contains("User-Agent"));
    assert!(res.yaml.contains("loadbench-test/1.0"));
    assert!(res.yaml.contains("json:"));
    assert!(res.yaml.contains("\"item\": \"widget\""));
    assert!(res.yaml.contains("\"qty\": 2"));
    assert_eq!(res.required_env_vars, vec!["API_KEY".to_string()]);

    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn supports_data_raw_data_binary_and_implies_post() {
    let cmd = r#"curl --data-raw 'hello=world&n=1' https://example.com/submit"#;
    let res = import_curl(cmd).expect("import should succeed");
    assert!(res.yaml.contains("post: \"/submit\""));
    assert!(res.yaml.contains("body: \"hello=world&n=1\""));
    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");

    let cmd_bin = r#"curl -X PUT --data-binary '{"ok":true}' -H 'Content-Type: application/json' https://example.com/put"#;
    let res_bin = import_curl(cmd_bin).expect("import should succeed");
    assert!(res_bin.yaml.contains("put: \"/put\""));
    assert!(res_bin.yaml.contains("json:"));
    config::validate_str(&res_bin.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn supports_cookie_flag_basic_auth_and_sensitive_query_params() {
    let cmd = format!(
        r#"curl -u {} -b 'session=s123' 'https://example.com/search?q=rust&key=k1&token=t1&sig=s1'"#,
        ["alice", "secretpass"].join(":")
    );
    let res = import_curl(&cmd).expect("import should succeed");

    assert!(res.yaml.contains("Basic ${BASIC_AUTH}"));
    assert!(res.yaml.contains("${COOKIE}"));
    assert!(res.yaml.contains("q=rust"));
    assert!(res.yaml.contains("key=${API_KEY}"));
    assert!(res.yaml.contains("token=${TOKEN}"));
    assert!(res.yaml.contains("sig=${SIG}"));
    assert!(!res.yaml.contains("alice:secretpass"));
    assert!(!res.yaml.contains("s123"));
    assert!(!res.yaml.contains("k1"));
    assert!(!res.yaml.contains("t1"));
    assert!(!res.yaml.contains("=s1"));
    assert_eq!(
        res.required_env_vars,
        vec![
            "API_KEY".to_string(),
            "BASIC_AUTH".to_string(),
            "COOKIE".to_string(),
            "SIG".to_string(),
            "TOKEN".to_string(),
        ]
    );

    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn supports_get_flag_with_data_params() {
    let cmd = r#"curl -G -d "page=2" -d "api_key=rawkey" https://example.com/list"#;
    let res = import_curl(cmd).expect("import should succeed");

    assert!(
        res.yaml
            .contains("get: \"/list?page=2&api_key=${API_KEY}\"")
    );
    assert!(!res.yaml.contains("rawkey"));
    assert!(!res.yaml.contains("body:"));
    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn supports_inline_short_flags_and_head_and_delete() {
    let cmd = r#"curl -XDELETE -H"X-API-Key: sec" -I https://example.com:8443/item/1"#;
    let res = import_curl(cmd).expect("import should succeed");
    assert!(res.yaml.contains("target: \"https://example.com:8443\""));
    assert!(res.yaml.contains("allow_hosts: [\"example.com\"]"));
    assert!(res.yaml.contains("head: \"/item/1\""));
    assert!(!res.yaml.contains("sec"));
    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
}

#[test]
fn rejects_invalid_inputs_cleanly() {
    assert_eq!(import_curl("   "), Err(CurlImportError::EmptyCommand));
    assert_eq!(
        import_curl("curl 'https://example.com"),
        Err(CurlImportError::UnclosedQuote)
    );
    assert_eq!(
        import_curl("curl -X"),
        Err(CurlImportError::MissingFlagValue("-X".to_string()))
    );
    assert_eq!(import_curl("curl -s -v"), Err(CurlImportError::MissingUrl));
    assert_eq!(
        import_curl("curl -X OPTIONS https://example.com"),
        Err(CurlImportError::UnsupportedMethod("OPTIONS".to_string()))
    );
}

#[test]
fn import_curl_strips_userinfo_from_target_and_preserves_at_in_path_and_query() {
    let cmd =
        "curl 'https://user:s3cr3t@api.example.com:8443/users/@alice?contact=bob@example.com'";
    let res = import_curl(cmd).expect("import should succeed");
    assert!(
        res.yaml
            .contains("target: \"https://api.example.com:8443\"")
    );
    assert!(res.yaml.contains("allow_hosts: [\"api.example.com\"]"));
    assert!(
        res.yaml
            .contains("get: \"/users/@alice?contact=bob@example.com\"")
    );
    assert!(!res.yaml.contains("user:s3cr3t"));
    assert!(!res.yaml.contains("s3cr3t"));
    config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");

    let cmd_no_port = "curl 'https://user:s3cr3t@api.example.com/v1'";
    let res_no_port = import_curl(cmd_no_port).expect("import without port should succeed");
    assert!(
        res_no_port
            .yaml
            .contains("target: \"https://api.example.com\"")
    );
    assert!(!res_no_port.yaml.contains("s3cr3t"));
    config::validate_str(&res_no_port.yaml).expect("no-port YAML must pass validation");

    let cmd_ipv6 = "curl 'http://user:s3cr3t@[::1]:8080/v1/@me?at=x@y'";
    let res_ipv6 = import_curl(cmd_ipv6).expect("import IPv6 should succeed");
    assert!(res_ipv6.yaml.contains("target: \"http://[::1]:8080\""));
    assert!(res_ipv6.yaml.contains("allow_hosts: [\"::1\"]"));
    assert!(res_ipv6.yaml.contains("get: \"/v1/@me?at=x@y\""));
    assert!(!res_ipv6.yaml.contains("s3cr3t"));
    config::validate_str(&res_ipv6.yaml).expect("IPv6 YAML must pass validation");
}
