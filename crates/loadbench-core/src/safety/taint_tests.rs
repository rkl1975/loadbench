#[test]
fn m9_150_hyphenated_s3_and_gcs_query_params_are_scrubbed() {
    let r = Redactor::new();
    let url = "https://bucket.s3.us-east-1.amazonaws.com/k.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256\
               &X-Amz-Credential=AKIDEXAMPLE%2F20240101%2Fus-east-1%2Fs3%2Faws4_request\
               &X-Amz-Security-Token=sts-session-not-real&X-Amz-Signature=deadbeefnotreal\
               &x-goog-signature=goog-sig-not-real&X-Goog-Credential=svc%40p.iam\
               &sig=az-sig-not-real&sv=2021-08-06";
    let out = r.scrub_url(url);
    for secret in [
        "AKIDEXAMPLE%2F20240101",
        "sts-session-not-real",
        "deadbeefnotreal",
        "goog-sig-not-real",
        "svc%40p.iam",
        "az-sig-not-real",
    ] {
        assert!(!out.contains(secret), "{secret} leaked: {out}");
    }
    // Non-sensitive parameters survive.
    assert!(out.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"), "{out}");
    assert!(out.contains("sv=2021-08-06"), "{out}");
    for name in [
        "x-amz-signature",
        "X-Amz-Credential",
        "x-amz-security-token",
        "x-goog-signature",
        "X-Goog-Credential",
        "sig",
    ] {
        assert!(is_sensitive_query_param(name), "{name}");
    }
    // Hyphenated header families stay sensitive.
    for name in [
        "x-amz-security-token",
        "X-Amz-Date",
        "x-ms-date",
        "x-ms-version",
    ] {
        assert!(is_sensitive_header_name(name), "{name}");
    }
}

#[test]
fn m9_150_oauth_and_sts_secrets_are_tainted() {
    let r = Redactor::new();
    assert!(r.add_header_secret("Bearer ya29.gcs-token-not-real"));
    assert!(r.add_global_secret("sts-secret-key-not-real"));
    let out = r.scrub_str(
        "token ya29.gcs-token-not-real and key sts-secret-key-not-real in an error message",
    );
    assert!(!out.contains("ya29.gcs-token-not-real"), "{out}");
    assert!(!out.contains("sts-secret-key-not-real"), "{out}");
}

#[test]
fn redactor_and_taint_set_debug_never_print_secrets() {
    let r = Redactor::new();
    assert!(r.add_global_secret("oauth2-secret-not-real-value"));
    let dbg = format!("{r:?} {r:#?}");
    assert!(!dbg.contains("oauth2-secret-not-real-value"), "{dbg}");
    assert!(dbg.contains("global: [REDACTED; "), "{dbg}");
}

#[test]
fn taint_set_wipe_clears_all_variants() {
    let mut set = TaintSet::default();
    set.variants.push("variant-not-real".to_string());
    set.seen.insert("seen-not-real".to_string());
    set.wipe();
    assert!(set.variants.is_empty());
    assert!(set.seen.is_empty());
    // Dropping clones after a wipe is a no-op and must not panic.
    let r = Redactor::new();
    r.add_global_secret("clone-shared-secret-not-real");
    let clone = r.clone();
    drop(r);
    assert_eq!(
        clone.scrub_str("x clone-shared-secret-not-real y"),
        format!("x {REDACTED} y"),
        "earlier clone drops must not wipe the shared taint set"
    );
}

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use super::taint_set::TaintSet;
use super::*;

#[test]
fn short_and_public_env_vars_are_not_tainted() {
    let redactor = Redactor::with_public_env(["PUBLIC_REGION", "LOG_LEVEL"]);

    // Short < 6 chars is ignored even if not in public_env.
    assert!(!redactor.add_env_secret("ENV", "dev"));
    assert!(!redactor.add_env_secret("SHORT", "12345"));
    // public_env keys are ignored even if >= 6 chars.
    assert!(!redactor.add_env_secret("PUBLIC_REGION", "us-east-1"));
    assert!(!redactor.add_env_secret("LOG_LEVEL", "verbose_debug"));
    // Sensitive >= 6 chars is tainted.
    assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));

    let payload = "env=dev region=us-east-1 level=verbose_debug secret=supersecret123";
    let scrubbed = redactor.scrub_str(payload);
    assert_eq!(
        scrubbed,
        "env=dev region=us-east-1 level=verbose_debug secret=[REDACTED]"
    );
}

#[test]
fn raw_url_json_and_base64_variants_are_redacted() {
    let redactor = Redactor::new();
    let secret = "sec\"ret+val/123";
    assert!(redactor.add_env_secret("API_SECRET", secret));

    let url_encoded = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
    let json_escaped = serde_json::to_string(secret)
        .unwrap()
        .trim_matches('"')
        .to_string();
    let b64_std = STANDARD.encode(secret.as_bytes());
    let b64_url = URL_SAFE_NO_PAD.encode(secret.as_bytes());

    let input =
        format!("raw={secret} url={url_encoded} json={json_escaped} b64={b64_std} b64u={b64_url}");
    let scrubbed = redactor.scrub_str(&input);
    assert_eq!(
        scrubbed,
        "raw=[REDACTED] url=[REDACTED] json=[REDACTED] b64=[REDACTED] b64u=[REDACTED]"
    );
}

#[test]
fn sensitive_headers_and_query_params_are_scrubbed() {
    let redactor = Redactor::new();

    let headers = vec![
        ("Authorization".to_string(), "Bearer abc123xyz".to_string()),
        ("cookie".to_string(), "session=xyz".to_string()),
        ("Set-Cookie".to_string(), "sid=999; HttpOnly".to_string()),
        ("X-API-Key".to_string(), "key_123456".to_string()),
        ("X-Auth-Token".to_string(), "tok_987654".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let scrubbed = redactor.scrub_headers(&headers);
    assert_eq!(
        scrubbed,
        vec![
            ("Authorization".to_string(), "[REDACTED]".to_string()),
            ("cookie".to_string(), "[REDACTED]".to_string()),
            ("Set-Cookie".to_string(), "[REDACTED]".to_string()),
            ("X-API-Key".to_string(), "[REDACTED]".to_string()),
            ("X-Auth-Token".to_string(), "[REDACTED]".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ]
    );

    let mut hmap = HeaderMap::new();
    hmap.insert(
        "Authorization",
        HeaderValue::from_static("Bearer topsecret"),
    );
    hmap.insert("X-Request-Id", HeaderValue::from_static("req-42"));
    redactor.scrub_http_headers(&mut hmap);
    assert_eq!(hmap.get("Authorization").unwrap(), "[REDACTED]");
    assert_eq!(hmap.get("X-Request-Id").unwrap(), "req-42");

    let url =
        "https://api.example.com/v1/items?key=k123&api_key=ak456&token=t789&sig=s000&page=2#top";
    assert_eq!(
        redactor.scrub_url(url),
        "https://api.example.com/v1/items?key=[REDACTED]&api_key=[REDACTED]&token=[REDACTED]&sig=[REDACTED]&page=2#top"
    );
}

#[test]
fn ephemeral_guard_scrubs_extract_and_feeder_and_drops_on_scope_exit() {
    let redactor = Redactor::new();
    assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));

    {
        let mut guard = redactor.ephemeral_guard();
        // secret: true
        assert!(guard.taint_extract("session_id", "jwt_abc987", true));
        // secret: false, but sensitive name pattern
        assert!(guard.taint_extract("refreshToken", "ref_tok_555666", false));
        // non-secret extract
        assert!(!guard.taint_extract("user_id", "user_424242", false));
        // feeder sensitive column
        let sensitive_cols = vec!["ssn".to_string()];
        assert!(guard.taint_feeder_column("ssn", "123-45-6789", &sensitive_cols));
        assert!(!guard.taint_feeder_column("email", "alice@example.com", &sensitive_cols));

        let body =
            "api=supersecret123 jwt=jwt_abc987 ref=ref_tok_555666 uid=user_424242 ssn=123-45-6789";
        assert_eq!(
            guard.scrub_str(body),
            "api=[REDACTED] jwt=[REDACTED] ref=[REDACTED] uid=user_424242 ssn=[REDACTED]"
        );
    }

    // After EphemeralTaintGuard is dropped, ephemeral taints are gone, global remains.
    let after = "api=supersecret123 jwt=jwt_abc987 ssn=123-45-6789";
    assert_eq!(
        redactor.scrub_str(after),
        "api=[REDACTED] jwt=jwt_abc987 ssn=123-45-6789"
    );
    assert!(!redactor.is_globally_tainted("jwt_abc987"));
}

#[test]
fn ac_all_sinks_redacted_with_global_and_ephemeral_taints() {
    let redactor = Redactor::with_public_env(["ENV"]);
    assert!(!redactor.add_env_secret("ENV", "dev"));
    assert!(redactor.add_env_secret("API_SECRET", "supersecret123"));
    assert!(redactor.add_global_secret("auth_setup_secret_99"));

    let mut guard = redactor.ephemeral_guard();
    assert!(guard.taint_extract("auth_jwt", "jwt_abc987", true));

    let b64_api = STANDARD.encode(b"supersecret123");
    let b64_jwt = STANDARD.encode(b"jwt_abc987");

    // 1. JSON sink
    let json_payload = json!({
        "headers": {
            "Authorization": "Bearer jwt_abc987",
            "Cookie": "session=supersecret123",
            "Accept": "application/json"
        },
        "body": format!("leaked supersecret123 and {b64_jwt} and auth_setup_secret_99"),
        "url": "https://target.example.com/login?token=jwt_abc987&ok=1"
    });
    let scrubbed_json = guard.scrub_json(&json_payload);
    assert_eq!(scrubbed_json["headers"]["Authorization"], "[REDACTED]");
    assert_eq!(scrubbed_json["headers"]["Cookie"], "[REDACTED]");
    assert_eq!(scrubbed_json["headers"]["Accept"], "application/json");
    assert_eq!(
        scrubbed_json["body"],
        "leaked [REDACTED] and [REDACTED] and [REDACTED]"
    );
    assert_eq!(
        scrubbed_json["url"],
        "https://target.example.com/login?token=[REDACTED]&ok=1"
    );

    // 2. NDJSON sink
    let ndjson = format!(
        "{{\"err\":\"supersecret123\",\"b64\":\"{b64_api}\"}}\n{{\"jwt\":\"jwt_abc987\"}}\n"
    );
    assert_eq!(
        guard.scrub_str(&ndjson),
        "{\"err\":\"[REDACTED]\",\"b64\":\"[REDACTED]\"}\n{\"jwt\":\"[REDACTED]\"}\n"
    );

    // 3. JUnit XML sink
    let junit = "<failure message=\"supersecret123\">Authorization: Bearer jwt_abc987</failure>";
    assert_eq!(
        guard.scrub_str(junit),
        "<failure message=\"[REDACTED]\">Authorization: Bearer [REDACTED]</failure>"
    );

    // 4. Markdown sink
    let markdown = "| Error | `supersecret123` | `jwt_abc987` |\nAuthorization: Bearer raw_tok\n";
    assert_eq!(
        guard.scrub_str(markdown),
        "| Error | `[REDACTED]` | `[REDACTED]` |\nAuthorization: [REDACTED]\n"
    );

    // 5. HTML sink
    let html = format!("<pre>supersecret123 {b64_api} jwt_abc987</pre>");
    assert_eq!(
        guard.scrub_str(&html),
        "<pre>[REDACTED] [REDACTED] [REDACTED]</pre>"
    );

    // 6. stderr sink
    let stderr = "ERROR request failed: Cookie: session=abc; body=supersecret123 jwt_abc987";
    assert_eq!(
        guard.scrub_str(stderr),
        "ERROR request failed: Cookie: session=abc; body=[REDACTED] [REDACTED]"
    );

    // 7. Error ring buffer sink
    let ring_entry = "GET https://example.com/v1?api_key=supersecret123\nCookie: sid=jwt_abc987\nBody: jwt_abc987";
    assert_eq!(
        guard.scrub_str(ring_entry),
        "GET https://example.com/v1?api_key=[REDACTED]\nCookie: [REDACTED]\nBody: [REDACTED]"
    );
}

#[test]
fn x_otlp_key_is_sensitive_header_and_scrubbed_regardless_of_length() {
    assert!(is_sensitive_header_name("x-otlp-key"));
    assert!(is_sensitive_header_name("X-OTLP-KEY"));

    let redactor = Redactor::new();
    let headers = vec![
        ("X-OTLP-Key".to_string(), "abc".to_string()),
        (
            "Content-Type".to_string(),
            "application/x-protobuf".to_string(),
        ),
    ];
    let scrubbed = redactor.scrub_headers(&headers);
    assert_eq!(
        scrubbed,
        vec![
            ("X-OTLP-Key".to_string(), "[REDACTED]".to_string()),
            (
                "Content-Type".to_string(),
                "application/x-protobuf".to_string()
            ),
        ]
    );

    let mut hmap = HeaderMap::new();
    hmap.insert("x-otlp-key", HeaderValue::from_static("tiny"));
    redactor.scrub_http_headers(&mut hmap);
    assert_eq!(hmap.get("x-otlp-key").unwrap(), "[REDACTED]");

    let json = json!({ "x-otlp-key": "xyz", "ok": "val" });
    let scrubbed_json = redactor.scrub_json(&json);
    assert_eq!(scrubbed_json["x-otlp-key"], "[REDACTED]");
    assert_eq!(scrubbed_json["ok"], "val");

    let inline = "POST /v1/metrics\nX-OTLP-Key: short_val\nHost: otel";
    assert_eq!(
        redactor.scrub_str(inline),
        "POST /v1/metrics\nX-OTLP-Key: [REDACTED]\nHost: otel"
    );
}

#[test]
fn add_header_secret_registers_bearer_and_basic_tokens() {
    let redactor = Redactor::new();
    assert!(redactor.add_header_secret("Bearer prom_tok_987654"));
    assert!(redactor.add_header_secret("basic dXNlcjpwYXNzMTIz"));
    assert!(!redactor.add_header_secret("short"));
    // "Bearer abc" has >= 6 chars as a full header value, while "abc" (< 6 chars) is not tainted.
    assert!(redactor.add_header_secret("Bearer abc"));
    assert!(!redactor.is_globally_tainted("abc"));
    assert_eq!(redactor.scrub_str("abc"), "abc");

    let msg = "failed with token prom_tok_987654 and basic dXNlcjpwYXNzMTIz";
    let scrubbed = redactor.scrub_str(msg);
    assert!(!scrubbed.contains("prom_tok_987654"));
    assert!(!scrubbed.contains("dXNlcjpwYXNzMTIz"));
    assert_eq!(scrubbed, "failed with token [REDACTED] and [REDACTED]");
}

#[test]
fn ephemeral_guard_taint_header_secret_registers_sensitive_headers_and_bearer_tokens() {
    let redactor = Redactor::new();
    {
        let mut guard = redactor.ephemeral_guard();
        assert!(!guard.taint_header_secret("Content-Type", "application/json"));
        assert!(guard.taint_header_secret("Authorization", "Bearer hook_secret_tok_123"));
        assert!(guard.taint_header_secret("X-Custom-Token", "test-token-value"));

        let text = "err with hook_secret_tok_123 and test-token-value and application/json";
        assert_eq!(
            guard.scrub_str(text),
            "err with [REDACTED] and [REDACTED] and application/json"
        );
    }
    // Ephemeral header taints must clear on drop.
    assert_eq!(
        redactor.scrub_str("hook_secret_tok_123 test-token-value"),
        "hook_secret_tok_123 test-token-value"
    );
}

#[test]
fn proxy_authorization_is_sensitive_header_and_scrubbed() {
    assert!(is_sensitive_header_name("proxy-authorization"));
    assert!(is_sensitive_header_name("Proxy-Authorization"));

    let redactor = Redactor::new();
    let headers = vec![
        (
            "Proxy-Authorization".to_string(),
            "Basic dXNlcjpwYXNz".to_string(),
        ),
        ("Host".to_string(), "proxy.internal".to_string()),
    ];
    assert_eq!(
        redactor.scrub_headers(&headers),
        vec![
            ("Proxy-Authorization".to_string(), "[REDACTED]".to_string()),
            ("Host".to_string(), "proxy.internal".to_string()),
        ]
    );

    let mut hmap = HeaderMap::new();
    hmap.insert(
        "proxy-authorization",
        HeaderValue::from_static("Bearer proxytok"),
    );
    redactor.scrub_http_headers(&mut hmap);
    assert_eq!(hmap.get("proxy-authorization").unwrap(), "[REDACTED]");

    let inline = "GET / HTTP/1.1\nProxy-Authorization: Basic secret123\nHost: example.com";
    assert_eq!(
        redactor.scrub_str(inline),
        "GET / HTTP/1.1\nProxy-Authorization: [REDACTED]\nHost: example.com"
    );
}

#[test]
fn url_userinfo_is_scrubbed_while_paths_and_emails_are_preserved() {
    let redactor = Redactor::new();
    assert_eq!(
        redactor.scrub_url("https://svc:pw@api.example.com/v1?api_key=abc&ok=1"),
        "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
    );
    assert_eq!(
        redactor.scrub_url("https://tok_only@api.example.com:8443/v1"),
        "https://[REDACTED]@api.example.com:8443/v1"
    );
    assert_eq!(
        redactor.scrub_str("GET https://u:p@api.example.com/users/alice@example.com failed"),
        "GET https://[REDACTED]@api.example.com/users/alice@example.com failed"
    );
    assert_eq!(
        redactor.scrub_str("contact alice@example.com for access"),
        "contact alice@example.com for access"
    );
}

#[test]
fn auth_json_scrubs_only_string_leaves_under_sensitive_keys() {
    use serde_json::json;
    let payload = json!({
        "authorization": "Bearer init-secret-123",
        "nested": { "api_key": ["list-secret-456", 7], "region": "us" },
        "token": { "value": "deep-secret-789", "ttl": 30, "ok": true },
        "prompt_tokens": 1200,
        "pin_token": "abc"
    });
    let redactor = Redactor::new();
    assert_eq!(
        redactor.taint_and_scrub_auth_json(&payload),
        json!({
            "authorization": REDACTED,
            "nested": { "api_key": [REDACTED, 7], "region": "us" },
            "token": { "value": REDACTED, "ttl": 30, "ok": true },
            "prompt_tokens": 1200,
            "pin_token": REDACTED
        })
    );
    // Values stay tainted everywhere, including without their auth scheme.
    for secret in ["init-secret-123", "list-secret-456", "deep-secret-789"] {
        assert_eq!(redactor.scrub_str(secret), REDACTED);
    }

    let scoped = Redactor::new();
    {
        let mut guard = scoped.ephemeral_guard();
        guard.taint_and_scrub_auth_json(&payload);
        assert_eq!(guard.scrub_str("init-secret-123"), REDACTED);
    }
    assert_eq!(scoped.scrub_str("init-secret-123"), "init-secret-123");
}

#[test]
fn global_json_scrub_keeps_numeric_token_metrics() {
    use serde_json::json;
    let redactor = Redactor::new();
    redactor.taint_and_scrub_auth_json(&json!({ "token": "some-secret-value" }));
    let usage = json!({
        "prompt_tokens": 1200,
        "completion_tokens": 34,
        "reasoning_tokens": 5,
        "note_token": "not a tainted value"
    });
    assert_eq!(redactor.scrub_json(&usage), usage);
    assert_eq!(redactor.ephemeral_guard().scrub_json(&usage), usage);
}

#[test]
fn taint_extract_strips_bearer_and_basic_prefixes() {
    let redactor = Redactor::new();
    let mut guard = redactor.ephemeral_guard();
    assert!(guard.taint_extract("opaque_hdr", "Bearer bare_bearer_secret_99", true));
    assert!(guard.taint_extract("auth_token", "Basic bare_basic_secret_88", false));
    assert_eq!(
        guard.scrub_str("tok=bare_bearer_secret_99 basic=bare_basic_secret_88"),
        "tok=[REDACTED] basic=[REDACTED]"
    );
}

#[test]
fn sensitive_header_names_cover_cloud_and_llm_families() {
    for name in [
        "Authorization",
        "proxy-authorization",
        "Cookie",
        "set-cookie",
        "X-Api-Key",
        "x-auth-token",
        "x-otlp-key",
        "Anthropic-Api-Key",
        "x-goog-api-key",
        "OpenAI-Organization",
        "x-amz-security-token",
        "X-Amz-Date",
        "x-amz-content-sha256",
        "x-ms-blob-sas",
        "X-MS-Client-Principal",
    ] {
        assert!(is_sensitive_header_name(name), "{name} must be sensitive");
    }
    for name in [
        "content-type",
        "accept",
        "user-agent",
        "x-request-id",
        "x-amzn-trace",
        "openai-project",
        "anthropic-version",
    ] {
        assert!(
            !is_sensitive_header_name(name),
            "{name} must not be sensitive"
        );
    }
}

/// The four LLM credential headers named by #121.
const LLM_HEADERS: [(&str, &str); 4] = [
    ("x-api-key", "test-key-not-real-anthropic"),
    ("anthropic-api-key", "test-key-not-real-legacy"),
    ("x-goog-api-key", "test-key-not-real-gemini"),
    ("OpenAI-Organization", "org-test-not-real"),
];

#[test]
fn llm_credential_headers_are_scrubbed_from_every_redactor_sink() {
    let redactor = Redactor::new();
    for (name, _) in LLM_HEADERS {
        assert!(is_sensitive_header_name(name), "{name}");
        assert!(
            is_sensitive_header_name(&name.to_ascii_uppercase()),
            "{name}"
        );
    }

    // Header-pair sink (error ring request/response headers).
    let mut pairs: Vec<(String, String)> = LLM_HEADERS
        .iter()
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect();
    pairs.push(("content-type".to_string(), "application/json".to_string()));
    let scrubbed = redactor.scrub_headers(&pairs);
    for (i, (name, value)) in scrubbed.iter().enumerate() {
        if i < LLM_HEADERS.len() {
            assert_eq!(value, REDACTED, "{name}");
        } else {
            assert_eq!(value, "application/json");
        }
    }

    // `HeaderMap` sink (transport / telemetry exporters).
    let mut hmap = HeaderMap::new();
    for (name, value) in LLM_HEADERS {
        hmap.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_static(value),
        );
    }
    redactor.scrub_http_headers(&mut hmap);
    for (name, _) in LLM_HEADERS {
        assert_eq!(hmap.get(name).unwrap(), REDACTED, "{name}");
    }

    // JSON sink (reports, MCP results).
    let mut obj = serde_json::Map::new();
    for (name, value) in LLM_HEADERS {
        obj.insert(name.to_string(), Value::String(value.to_string()));
    }
    let scrubbed_json = redactor.scrub_json(&Value::Object(obj));
    for (name, value) in LLM_HEADERS {
        assert_eq!(scrubbed_json[name], REDACTED, "{name}");
        assert!(!scrubbed_json.to_string().contains(value), "{name}");
    }

    // Inline text sink (stderr, JUnit, Markdown, error messages).
    let inline: String = LLM_HEADERS
        .iter()
        .map(|(n, v)| format!("{n}: {v}\n"))
        .collect();
    let scrubbed_text = redactor.scrub_str(&inline);
    for (name, value) in LLM_HEADERS {
        assert!(!scrubbed_text.contains(value), "{name}: {scrubbed_text}");
        assert!(
            scrubbed_text.contains(&format!("{name}: {REDACTED}")),
            "{name}: {scrubbed_text}"
        );
    }
}

#[test]
fn llm_credential_header_values_are_tainted_for_free_text_sinks() {
    let redactor = Redactor::new();
    let mut guard = redactor.ephemeral_guard();
    for (name, value) in LLM_HEADERS {
        assert!(guard.taint_header_secret(name, value), "{name}");
    }
    // A provider echoing the credential back in an error body must not leak it.
    let body = LLM_HEADERS
        .iter()
        .map(|(_, v)| format!("invalid credential {v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let scrubbed = guard.scrub_str(&body);
    for (_, value) in LLM_HEADERS {
        assert!(!scrubbed.contains(value), "{scrubbed}");
    }
    assert_eq!(scrubbed.matches(REDACTED).count(), LLM_HEADERS.len());
}

#[test]
fn clear_global_secrets_wipes_every_variant() {
    let redactor = Redactor::new();
    let secret = "sec\"ret+val/123";
    assert!(redactor.add_env_secret("API_SECRET", secret));
    assert!(redactor.add_global_secret("another_secret_456"));
    assert!(redactor.is_globally_tainted(secret));
    assert!(redactor.scrub_str(secret).contains(REDACTED));

    let removed = redactor.clear_global_secrets();
    assert!(removed >= 2);
    assert!(!redactor.is_globally_tainted(secret));
    assert!(!redactor.is_globally_tainted("another_secret_456"));
    assert_eq!(redactor.scrub_str(secret), secret);
    assert_eq!(redactor.clear_global_secrets(), 0);
    // Re-adding after a clear works (seen-set was reset too).
    assert!(redactor.add_global_secret("another_secret_456"));
}

#[test]
fn h2_taint_set_clear_and_ephemeral_drop_wipe_variants() {
    let mut set = TaintSet::default();
    assert!(set.insert("ephemeral-secret-not-real"));
    assert!(!set.variants().is_empty());
    assert!(set.contains_raw("ephemeral-secret-not-real"));

    // Verify TaintSet::clear() delegates to wipe() and leaves no variants/seen behind.
    set.clear();
    assert!(set.variants().is_empty());
    assert_eq!(set.variants.len(), 0);
    assert!(!set.contains_raw("ephemeral-secret-not-real"));
    assert!(set.seen.is_empty());

    // Verify EphemeralTaintGuard::drop() wipes ephemeral taints while leaving global taints.
    let redactor = Redactor::new();
    assert!(redactor.add_global_secret("global-secret-not-real"));
    {
        let mut guard = redactor.ephemeral_guard();
        assert!(guard.add_ephemeral_secret("iter-ephemeral-secret"));
        assert_eq!(guard.scrub_str("iter-ephemeral-secret"), REDACTED);
    }
    assert_eq!(
        redactor.scrub_str("iter-ephemeral-secret global-secret-not-real"),
        format!("iter-ephemeral-secret {REDACTED}")
    );

    // Verify Redactor::clear_global_secrets() wipes all global variants cleanly.
    assert!(redactor.clear_global_secrets() > 0);
    assert_eq!(
        redactor.scrub_str("global-secret-not-real"),
        "global-secret-not-real"
    );
    assert!(!redactor.is_globally_tainted("global-secret-not-real"));
}

#[test]
fn h5_web_identity_token_query_param_is_scrubbed() {
    assert!(is_sensitive_query_param("webidentitytoken"));
    assert!(is_sensitive_query_param("WebIdentityToken"));
    let r = Redactor::new();
    let url = "https://sts.us-east-1.amazonaws.com/?Action=AssumeRoleWithWebIdentity&RoleArn=arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fr&WebIdentityToken=eyJhbGciOiJSUzI1NiJ9.secret.sig&Version=2011-06-15";
    let scrubbed = r.scrub_url(url);
    assert!(!scrubbed.contains("eyJhbGciOiJSUzI1NiJ9"), "{scrubbed}");
    assert!(
        scrubbed.contains("WebIdentityToken=[REDACTED]"),
        "{scrubbed}"
    );
    assert!(scrubbed.contains("Action=AssumeRoleWithWebIdentity"));
}

#[test]
fn max_variant_bytes_tracks_longest_registered_variant() {
    let r = Redactor::new();
    assert_eq!(r.max_variant_bytes(), 0);
    assert!(r.add_global_secret("secret_value_123"));
    let max_len = r.max_variant_bytes();
    // Base64 / percent-encoded variants are at least as long as the raw 16-byte secret.
    assert!(max_len >= "secret_value_123".len(), "got {max_len}");
    r.clear_global_secrets();
    assert_eq!(r.max_variant_bytes(), 0);
}

#[test]
fn scrub_truncated_str_redacts_crossing_secret_and_drops_sliced_tail() {
    let sec_a = format!("sk_alpha_{}", "a".repeat(91));
    let sec_b = format!("sk_beta_{}", "b".repeat(92));
    let r = Redactor::new();
    assert!(r.add_global_secret(&sec_a));
    assert!(r.add_global_secret(&sec_b));

    // Case 1: `sec_a` crosses `unsafe_start` (redacted intact), sliced `sec_b` starts after
    // `unsafe_start` (dropped cleanly, zero prefix leaked).
    let compact = format!("0123456789{sec_a}_pad_{}", &sec_b[..50]);
    let scrubbed_compact = r.scrub_truncated_str(&compact);
    assert_eq!(scrubbed_compact, format!("0123456789{REDACTED}"));
    assert!(!scrubbed_compact.contains("sk_alpha"));
    assert!(!scrubbed_compact.contains("sk_beta"));

    // Case 2: safe prefix between `sec_a` and `unsafe_start` survives while sliced `sec_b`
    // inside the unsafe tail window is discarded.
    let padded = format!("0123456789{sec_a}{}x{}", "_pad_".repeat(30), &sec_b[..50]);
    let scrubbed_padded = r.scrub_truncated_str(&padded);
    assert!(scrubbed_padded.starts_with(&format!("0123456789{REDACTED}_pad_")));
    assert!(!scrubbed_padded.contains("sk_alpha"));
    assert!(!scrubbed_padded.contains("sk_beta"));
}

#[test]
fn ephemeral_guard_scrub_truncated_str_redacts_global_and_ephemeral_across_4096_cap() {
    let global_sec = ["glb_", &"g".repeat(120)].concat();
    let eph_sec = ["eph_", &"e".repeat(96)].concat();
    let r = Redactor::new();
    assert!(r.add_global_secret(&global_sec));
    let mut guard = r.ephemeral_guard();
    assert!(guard.add_ephemeral_secret(&eph_sec));

    // Fill so earlier shrinking redactions (`global_sec` -> `[REDACTED]`) precede a sliced
    // ephemeral secret spanning the 4096-byte upstream cap (e.g. WS/SSE error snippets).
    let repeats = 30;
    let mut raw = String::new();
    for _ in 0..repeats {
        raw.push_str(&global_sec);
    }
    let tail_prefix_len = 4096 - raw.len() - 40;
    raw.push_str(&"p".repeat(tail_prefix_len));
    raw.push_str(&eph_sec);
    let sliced = &raw[..4096];

    let scrubbed = guard.scrub_truncated_str(sliced);
    assert!(!scrubbed.contains("glb_"), "global prefix leaked");
    assert!(!scrubbed.contains("eph_"), "ephemeral prefix leaked");
    assert!(scrubbed.contains(REDACTED));

    // Also verify the reverse pairing: shrinking ephemeral redactions preceding a sliced global
    // secret crossing byte 4096.
    let repeats_rev = 37;
    let mut raw_rev = String::new();
    for _ in 0..repeats_rev {
        raw_rev.push_str(&eph_sec);
    }
    let pad_rev = 4096 - raw_rev.len() - 40;
    raw_rev.push_str(&"q".repeat(pad_rev));
    raw_rev.push_str(&global_sec);
    let sliced_rev = &raw_rev[..4096];

    let scrubbed_rev = guard.scrub_truncated_str(sliced_rev);
    assert!(!scrubbed_rev.contains("eph_"), "ephemeral prefix leaked");
    assert!(!scrubbed_rev.contains("glb_"), "global prefix leaked");
    assert!(scrubbed_rev.contains(REDACTED));
}
