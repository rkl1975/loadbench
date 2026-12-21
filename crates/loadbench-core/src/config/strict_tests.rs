use super::*;
use crate::config::{EnvOptions, validate_str_with_env};
use serde_json::json;
use std::collections::HashMap;

fn lint(doc: &Value) -> Vec<StrictWarning> {
    lint_document(doc, DEPRECATED_FIELDS)
}

fn pointers(warnings: &[StrictWarning]) -> Vec<&str> {
    warnings.iter().map(|w| w.pointer.as_str()).collect()
}

#[test]
fn plaintext_classifier_flags_only_non_loopback_http_and_ws() {
    for (raw, scheme, host) in [
        ("http://example.com", "http", "example.com"),
        ("HTTP://Example.COM:8080/x?y=1", "http", "example.com"),
        ("ws://chat.example.com/socket", "ws", "chat.example.com"),
        ("http://user:pw@api.example.com/", "http", "api.example.com"),
        ("http://10.0.0.5:9000", "http", "10.0.0.5"),
        ("http://[2001:db8::1]:80/", "http", "[2001:db8::1]"),
        ("http://128.0.0.1", "http", "128.0.0.1"),
        (
            "http://localhost.example.com",
            "http",
            "localhost.example.com",
        ),
        (
            "http://api.example.com/${PATH_PART}",
            "http",
            "api.example.com",
        ),
        // D5: a placeholder only in userinfo / port does not hide a literal host.
        (
            "http://user:${PASS}@api.example.com/",
            "http",
            "api.example.com",
        ),
        (
            "http://api.example.com:${PORT}/x",
            "http",
            "api.example.com",
        ),
        (
            "http://${USER}:{{pw}}@api.example.com:{{port}}",
            "http",
            "api.example.com",
        ),
        // D5: plaintext gRPC is covered and reported as grpc://.
        ("grpc://grpc.example.com:50051", "grpc", "grpc.example.com"),
        ("GRPC://10.1.2.3:50051/pkg.Svc", "grpc", "10.1.2.3"),
        // Mapped / trailing-dot look-alikes that are NOT loopback.
        ("http://[::ffff:10.0.0.1]/", "http", "[::ffff:10.0.0.1]"),
        (
            "http://localhost.evil.example.",
            "http",
            "localhost.evil.example.",
        ),
        // WHATWG special-scheme parsing (what the runtime uses) skips extra slashes, so
        // this connects to `no-host`.
        ("http:///no-host", "http", "no-host"),
    ] {
        assert_eq!(
            plaintext_non_loopback_host(raw),
            Some((scheme, host.to_string())),
            "{raw}"
        );
    }
}

#[test]
fn plaintext_classifier_exempts_loopback_tls_relative_and_placeholders() {
    for raw in [
        "http://127.0.0.1:8000",
        "http://127.0.0.5",
        "http://127.255.255.254/x",
        "http://[::1]:9000/mcp",
        "ws://[::1]",
        "http://localhost:3000",
        "http://LOCALHOST",
        "ws://localhost/socket",
        "https://example.com",
        "wss://example.com",
        "grpcs://example.com",
        "s3://bucket/key.csv",
        "gs://bucket/obj",
        "az://acct/container/blob",
        "/relative/path",
        "./users.csv",
        "${TARGET_URL}",
        "${SCHEME}://example.com",
        "http://${API_HOST}/v1",
        "http://${API_HOST}:8080",
        "http://{{host}}/v1",
        "http://user:${PASS}@${HOST}/",
        "http://${HOST}:${PORT}/",
        "http://api.{{tenant}}.example.com/",
        "grpc://${GRPC_HOST}:50051",
        "not a url",
        // D5 loopback additions: trailing-dot localhost, IPv4-mapped 127.0.0.0/8, grpc.
        "http://localhost.:8080/x",
        "ws://LOCALHOST./socket",
        "http://[::ffff:127.0.0.1]:8080",
        "http://[::ffff:7f12:3456]/",
        "grpc://127.0.0.1:50051",
        "grpc://[::1]:50051",
        "grpc://localhost:50051",
    ] {
        assert_eq!(plaintext_non_loopback_host(raw), None, "{raw}");
    }
}

#[test]
fn plaintext_url_rule_covers_targets_steps_auth_telemetry_and_mcp() {
    let doc = json!({
        "version": "1",
        "kind": "http",
        "target": "http://api.example.com",
        "setup": [{"post": "http://setup.example.com/seed"}],
        "teardown": [{"delete": "/relative/cleanup"}, {"delete": "http://127.0.0.1/td"}],
        "auth": {
            "step": {"post": "ws://auth.example.com/login"},
            "oauth2_client_credentials": {"token_url": "http://idp.example.com/token"},
            "jwt_assertion": {"token_url": "https://idp.example.com/token"}
        },
        "telemetry": {
            "otlp": {"endpoint": "http://otel.example.com:4318"},
            "prometheus_remote_write": {"endpoint": "http://localhost:9090/api/v1/write"}
        },
        "scenarios": [{
            "name": "s",
            "steps": [
                {"get": "/healthz"},
                {"get": "http://other.example.com/x", "target": "http://base.example.com"},
                {"ws": {"path": "ws://ws.example.com/chat"}},
                {"sse": {
                    "path": "http://sse.example.com/events",
                    "agentic_loop": {
                        "max_turns": 2,
                        "max_context_tokens": 100,
                        "tool_handlers": {
                            "search": {"http": {"url": "http://tools.example.com/s"}},
                            "rpc/x": {"grpc": {"target": "http://grpc.example.com", "method": "a.B/C"}},
                            "mcp": {"mcp": {"url": "http://mcp.example.com/mcp"}},
                            "local": {"mcp": {"url": "http://127.0.0.1:9100/mcp"}},
                            "mock": {"mock": {"json": {}}}
                        }
                    }
                }}
            ]
        }]
    });
    let warnings = lint(&doc);
    assert!(warnings.iter().all(|w| w.rule == RULE_PLAINTEXT_URL));
    assert_eq!(
        pointers(&warnings),
        vec![
            "/target",
            "/setup/0/post",
            "/auth/step/post",
            "/auth/oauth2_client_credentials/token_url",
            "/scenarios/0/steps/1/target",
            "/scenarios/0/steps/1/get",
            "/scenarios/0/steps/2/ws/path",
            "/scenarios/0/steps/3/sse/path",
            "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/mcp/mcp/url",
            "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/rpc~1x/grpc/target",
            "/scenarios/0/steps/3/sse/agentic_loop/tool_handlers/search/http/url",
            "/telemetry/otlp/endpoint",
        ]
    );
    assert_eq!(
        warnings[0].to_string(),
        "warning[strict/plaintext-url]: /target uses plaintext http:// to non-loopback host api.example.com"
    );
    assert!(warnings[2].message.contains("plaintext ws://"));
}

#[test]
fn plaintext_url_rule_covers_grpc_tool_handlers_and_targets() {
    let doc = json!({
        "target": "grpc://grpc.example.com:50051",
        "scenarios": [{"name": "s", "steps": [
            {"sse": {"path": "/events", "agentic_loop": {"tool_handlers": {
                "rpc": {"grpc": {"target": "grpc://tools.example.com:50051", "method": "a.B/C"}},
                "tls": {"grpc": {"target": "grpcs://tools.example.com:50051", "method": "a.B/C"}}
            }}}}
        ]}]
    });
    let warnings = lint(&doc);
    assert_eq!(
        pointers(&warnings),
        vec![
            "/target",
            "/scenarios/0/steps/0/sse/agentic_loop/tool_handlers/rpc/grpc/target",
        ]
    );
    assert_eq!(
        warnings[0].to_string(),
        "warning[strict/plaintext-url]: /target uses plaintext grpc:// to non-loopback host grpc.example.com"
    );
}

#[test]
fn pointer_segments_escape_control_characters() {
    let doc = json!({
        "feeders": {
            "a\nb": {"path": "http://x.example.com/a.csv"},
            "\u{1b}[31mred~/": {"path": "http://y.example.com/b.csv"}
        }
    });
    let warnings = lint(&doc);
    assert_eq!(
        pointers(&warnings),
        vec!["/feeders/\\u{1b}[31mred~0~1/path", "/feeders/a\\nb/path",]
    );
    for w in &warnings {
        let printed = w.to_string();
        assert!(!printed.chars().any(char::is_control), "{printed:?}");
    }
}

#[test]
fn plaintext_feeder_rule_flags_remote_http_paths_and_endpoints_only() {
    let doc = json!({
        "target": "https://api.example.com",
        "feeders": {
            "local": {"path": "./users.csv"},
            "remote_http": {"path": "http://data.example.com/users.csv"},
            "remote_https": {"path": "https://data.example.com/users.csv"},
            "loop": {"path": "http://127.0.0.1:9000/users.csv"},
            "s3": {"path": "s3://bucket/users.csv"},
            "minio": {"path": "s3://bucket/u.csv", "object_store": {"endpoint_url": "http://minio.internal:9000"}},
            "minio_local": {"path": "s3://bucket/u.csv", "object_store": {"endpoint_url": "http://localhost:9000"}},
            "a/b": {"path": "http://x.example.com/a.csv"}
        }
    });
    let warnings = lint(&doc);
    assert!(warnings.iter().all(|w| w.rule == RULE_PLAINTEXT_FEEDER));
    assert_eq!(
        pointers(&warnings),
        vec![
            "/feeders/a~1b/path",
            "/feeders/minio/object_store/endpoint_url",
            "/feeders/remote_http/path",
        ]
    );
    assert_eq!(
        warnings[2].to_string(),
        "warning[strict/plaintext-feeder]: /feeders/remote_http/path uses plaintext http:// to non-loopback host data.example.com"
    );
}

#[test]
fn secure_and_loopback_spec_has_no_warnings() {
    let doc = json!({
        "target": "https://api.example.com",
        "scenarios": [{"name": "s", "steps": [
            {"get": "/a"},
            {"get": "https://cdn.example.com/b"},
            {"ws": {"path": "wss://ws.example.com"}},
            {"target": "http://127.0.0.5:8080", "get": "/c"},
            {"target": "http://[::1]:8080", "get": "/d"},
            {"target": "http://LOCALHOST:8080", "get": "/e"}
        ]}],
        "telemetry": {"otlp": {"endpoint": "https://otel.example.com"}}
    });
    assert!(lint(&doc).is_empty());
}

#[test]
fn deprecation_list_is_empty_in_v1_and_plumbing_reports_matches() {
    assert!(DEPRECATED_FIELDS.is_empty());
    let doc = json!({
        "target": "https://api.example.com",
        "scenarios": [
            {"name": "a", "legacy": 1, "steps": []},
            {"name": "b", "steps": []},
            {"name": "c", "legacy": 2, "steps": []}
        ],
        "feeders": {"x/y": {"path": "a.csv", "old": true}}
    });
    assert!(lint(&doc).is_empty());
    let rules = [
        DeprecatedField {
            pointer: "/scenarios/*/legacy",
            since: "1.1",
            replacement: "`modern`",
        },
        DeprecatedField {
            pointer: "/feeders/*/old",
            since: "1.2",
            replacement: "`new`",
        },
    ];
    let warnings = lint_document(&doc, &rules);
    assert!(warnings.iter().all(|w| w.rule == RULE_DEPRECATED_FIELD));
    assert_eq!(
        pointers(&warnings),
        vec![
            "/scenarios/0/legacy",
            "/scenarios/2/legacy",
            "/feeders/x~1y/old"
        ]
    );
    assert_eq!(
        warnings[0].to_string(),
        "warning[strict/deprecated-field]: /scenarios/0/legacy is deprecated since 1.1 and will be removed in spec version \"2\"; use `modern` instead"
    );
}

#[test]
fn lint_strict_checks_resolved_env_hosts_and_skips_unresolved_ones() {
    let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://${LB_STRICT_HOST}:8080\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"http://${LB_STRICT_UNSET_HOST}/x\"\n      - get: \"http://plain.example.com/${LB_STRICT_UNSET_PATH}\"\n";

    // Resolved: the target host came from the environment; it is still linted, but the
    // resolved value is redacted from the printed message.
    let env: HashMap<String, String> = HashMap::from([(
        "LB_STRICT_HOST".to_string(),
        "env-host.example.com".to_string(),
    )]);
    let validated = validate_str_with_env(
        yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("valid spec");
    let warnings = lint_strict(&validated);
    assert_eq!(
        pointers(&warnings),
        vec!["/target", "/scenarios/0/steps/1/get"]
    );
    assert!(!warnings[0].message.contains("env-host"), "{}", warnings[0]);
    assert!(
        warnings[0].message.ends_with("host <redacted>"),
        "{}",
        warnings[0]
    );
    assert!(warnings[1].message.ends_with("plain.example.com"));

    // Unresolved host placeholder: host unknown, no warning for it.
    let validated = validate_str_with_env(
        yaml,
        &HashMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("valid spec with unresolved env");
    assert_eq!(
        pointers(&lint_strict(&validated)),
        vec!["/scenarios/0/steps/1/get"]
    );
}

fn lint_with_env(yaml: &str, vars: &[(&str, &str)]) -> Vec<StrictWarning> {
    let env: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let validated = validate_str_with_env(
        yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("valid spec");
    lint_strict(&validated)
}

fn spec_with_steps(target: &str, gets: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n"
    );
    for get in gets {
        writeln!(yaml, "      - get: \"{get}\"").expect("write to String");
    }
    yaml
}

#[test]
fn lint_strict_redacts_hosts_from_whole_partial_and_mixed_case_env_values() {
    let yaml = spec_with_steps(
        "${LB_WHOLE_URL}",
        &[
            "http://${LB_SUBDOMAIN}.corp.example.com/x",
            "http://${LB_MIXED_HOST}/y",
            "http://visible.example.com/${LB_PATH}",
            "http://user:${LB_PASS}@literal.example.com:${LB_PORT}/z",
        ],
    );
    let warnings = lint_with_env(
        &yaml,
        &[
            ("LB_WHOLE_URL", "http://Whole-Url.Example.com:8080/api"),
            ("LB_SUBDOMAIN", "secret-tenant"),
            ("LB_MIXED_HOST", "Mixed-Case.Example.COM"),
            ("LB_PATH", "some/path"),
            ("LB_PASS", "dummy-not-a-password"),
            ("LB_PORT", "8443"),
        ],
    );
    assert_eq!(
        pointers(&warnings),
        vec![
            "/target",
            "/scenarios/0/steps/0/get",
            "/scenarios/0/steps/1/get",
            "/scenarios/0/steps/2/get",
            "/scenarios/0/steps/3/get",
        ]
    );
    for w in &warnings[..3] {
        assert!(w.message.ends_with("host <redacted>"), "{w}");
    }
    for w in &warnings {
        let lower = w.to_string().to_ascii_lowercase();
        for leaked in ["whole-url", "secret-tenant", "mixed-case", "dummy-not"] {
            assert!(!lower.contains(leaked), "{w}");
        }
    }
    assert!(warnings[3].message.ends_with("host visible.example.com"));
    assert!(warnings[4].message.ends_with("host literal.example.com"));
}

#[test]
fn unresolved_userinfo_or_port_placeholder_still_warns_on_literal_host() {
    let yaml = spec_with_steps(
        "https://api.example.com",
        &[
            "http://user:${LB_UNSET_PASS}@plain.example.com/",
            "http://plain2.example.com:${LB_UNSET_PORT}/",
            "http://${LB_UNSET_HOST}:${LB_UNSET_PORT}/",
        ],
    );
    let warnings = lint_with_env(&yaml, &[]);
    assert_eq!(
        pointers(&warnings),
        vec!["/scenarios/0/steps/0/get", "/scenarios/0/steps/1/get"]
    );
    assert!(warnings[0].message.ends_with("host plain.example.com"));
    assert!(warnings[1].message.ends_with("host plain2.example.com"));
}

#[test]
fn non_ascii_hosts_never_panic_and_warn_as_punycode() {
    for (raw, scheme, host) in [
        ("http://müller.de", "http", "xn--mller-kva.de"),
        ("http://müller.de/x", "http", "xn--mller-kva.de"),
        ("http://例え.jp:80", "http", "xn--r8jz45g.jp"),
        ("ws://bücher.example", "ws", "xn--bcher-kva.example"),
        // With a placeholder the authority is split manually (byte scan; must not panic).
        ("http://müller.de/${LB_PATH}", "http", "xn--mller-kva.de"),
        ("http://例え.jp:${LB_PORT}/x", "http", "xn--r8jz45g.jp"),
        (
            "ws://ü${LB_X}@bücher.example/",
            "ws",
            "xn--bcher-kva.example",
        ),
        ("grpc://{{user}}@例え.jp:50051", "grpc", "xn--r8jz45g.jp"),
    ] {
        assert_eq!(
            plaintext_non_loopback_host(raw),
            Some((scheme, host.to_string())),
            "{raw}"
        );
    }
    for raw in [
        "http://${LB_HOST}ü例:80",
        "http://ü${LB_HOST}",
        "http://例{{host}}.jp/",
        "http://ü${unterminated",
        "http://例{{unterminated:80",
        "http://[ü例",
        "ws://例:ü${X}",
    ] {
        assert_eq!(plaintext_non_loopback_host(raw), None, "{raw}");
    }
}

#[test]
fn host_part_scans_bytes_inside_multibyte_hosts() {
    assert_eq!(host_part("müller.de:80"), "müller.de");
    assert_eq!(host_part("例え.jp"), "例え.jp");
    assert_eq!(host_part("ü${A}例:${P}"), "ü${A}例");
    assert_eq!(host_part("例{{a:b}}ü:1"), "例{{a:b}}ü");
    assert_eq!(host_part("ü${unterminated:1"), "ü${unterminated:1");
    assert_eq!(host_part("例{{x}:1"), "例{{x}:1");
    assert_eq!(host_part("[ü]:1"), "[ü]");
    assert_eq!(host_part("[例"), "[例");
    assert_eq!(host_part(""), "");
}

#[test]
fn authority_follows_whatwg_backslash_and_userinfo_rules() {
    for (raw, scheme) in [
        // `\` ends the authority (special schemes): the runtime connects to evil.example.
        ("http://evil.example\\@127.0.0.1/", "http"),
        ("http://evil.example\\@127.0.0.1/${LB_PATH}", "http"),
        ("ws://evil.example\\@[::1]/", "ws"),
        ("http:\\\\evil.example\\x", "http"),
        ("http:/\\evil.example/${LB_PATH}", "http"),
        // WHATWG strips surrounding C0/space and tab/newline anywhere.
        (" http://ev\til.example/ ", "http"),
        ("ht\ntp://evil.example/${LB_PATH}", "http"),
    ] {
        assert_eq!(
            plaintext_non_loopback_host(raw),
            Some((scheme, "evil.example".to_string())),
            "{raw}"
        );
    }
    for raw in [
        // The authority is `user:pa` (invalid port): never report `user` as the host.
        "http://user:pa/ss@evil/",
        "http://user:pa/ss@evil/${LB_PATH}",
        "http://user:pa/ss@evil.example:${LB_PORT}/",
        // `\` ends the authority, so the host really is loopback.
        "http://127.0.0.1\\@evil.example/",
        "http://localhost\\@evil.example/${LB_PATH}",
    ] {
        let got = plaintext_non_loopback_host(raw);
        assert!(
            got.as_ref().is_none_or(|(_, h)| h != "user"),
            "{raw}: {got:?}"
        );
        assert_eq!(got, None, "{raw}");
    }
}

#[test]
fn pointer_segments_escape_format_and_bidi_characters() {
    let doc = json!({
        "feeders": {
            "rtl\u{202e}gpj.exe": {"path": "http://x.example.com/a.csv"},
            "zero\u{200b}width\u{feff}": {"path": "http://y.example.com/b.csv"},
            "line\u{2028}sep\u{2029}": {"path": "http://z.example.com/c.csv"},
            "tag\u{e0041}\u{ad}": {"path": "http://w.example.com/d.csv"},
            "plain-ünïcödé-例": {"path": "http://v.example.com/e.csv"}
        }
    });
    let warnings = lint(&doc);
    assert_eq!(
        pointers(&warnings),
        vec![
            "/feeders/line\\u{2028}sep\\u{2029}/path",
            "/feeders/plain-ünïcödé-例/path",
            "/feeders/rtl\\u{202e}gpj.exe/path",
            "/feeders/tag\\u{e0041}\\u{ad}/path",
            "/feeders/zero\\u{200b}width\\u{feff}/path",
        ]
    );
    for w in &warnings {
        let printed = w.to_string();
        assert!(
            !printed
                .chars()
                .any(|c| c.is_control() || is_format_or_separator(c)),
            "{printed:?}"
        );
    }
}

#[test]
fn lint_strict_redacts_normalised_hosts_by_their_raw_form() {
    let yaml = spec_with_steps(
        "https://api.example.com",
        &[
            "http://[${LB_V6}]:8080/a",
            "http://${LB_IDN}/b",
            "http://${LB_SHORT_V4}:9000/c",
            "http://${LB_PCT}/d",
            "${LB_SCHEME}://scheme-only.example.com/e",
        ],
    );
    let warnings = lint_with_env(
        &yaml,
        &[
            ("LB_V6", "2001:db8:0:0:0:0:0:7"),
            ("LB_IDN", "müller-geheim.example"),
            ("LB_SHORT_V4", "203.7"),
            ("LB_PCT", "%73ecret-pct.example"),
            ("LB_SCHEME", "http"),
        ],
    );
    assert_eq!(
        pointers(&warnings),
        vec![
            "/scenarios/0/steps/0/get",
            "/scenarios/0/steps/1/get",
            "/scenarios/0/steps/2/get",
            "/scenarios/0/steps/3/get",
            "/scenarios/0/steps/4/get",
        ]
    );
    for w in &warnings[..4] {
        assert!(w.message.ends_with("host <redacted>"), "{w}");
    }
    for w in &warnings {
        let lower = w.to_string().to_lowercase();
        for leaked in [
            "2001",
            "db8",
            "xn--",
            "geheim",
            "203.0.0.7",
            "secret-pct",
            "%73",
        ] {
            assert!(!lower.contains(leaked), "{w}");
        }
    }
    // The env value `http` only supplied the scheme: the fixed message text is intact and
    // the literal host is printed.
    assert_eq!(
        warnings[4].to_string(),
        "warning[strict/plaintext-url]: /scenarios/0/steps/4/get uses plaintext http:// to non-loopback host scheme-only.example.com"
    );
}
