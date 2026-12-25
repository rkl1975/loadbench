use super::*;
use crate::safety::taint::REDACTED;

#[test]
fn ring_buffer_strictly_bounded_evicts_oldest() {
    let ring = ErrorRingBuffer::new(3);
    let redactor = Redactor::new();

    for i in 0..5 {
        let url = format!("https://api.example.com/items/{i}");
        ring.record(
            RawErrorSample {
                scenario: "checkout",
                step: "fetch",
                method: "GET",
                url: &url,
                status: Some(500),
                error: "internal server error",
                request_headers: &[],
                request_body: None,
                response_headers: &[],
                response_body: None,
                response_body_truncated: false,
            },
            &redactor,
        );
    }

    assert_eq!(ring.len(), 3);
    assert_eq!(ring.total_recorded(), 5);
    assert_eq!(ring.total_dropped(), 2);

    let snap = ring.snapshot();
    assert_eq!(snap[0].url, "https://api.example.com/items/2");
    assert_eq!(snap[1].url, "https://api.example.com/items/3");
    assert_eq!(snap[2].url, "https://api.example.com/items/4");
}

#[test]
fn ring_buffer_redacts_headers_tokens_query_params_and_bodies_before_serialization() {
    let ring = ErrorRingBuffer::with_snippet_limit(4, 256);
    let redactor = Redactor::new();
    redactor.add_global_secret("super_global_secret_token_999");

    let eph = ["ephemeral_jwt_", "xyz_123456"].concat();
    let mut guard = redactor.ephemeral_guard();
    guard.taint_extract("session_token", &eph, false);

    let req_headers = vec![
        (
            "Authorization".to_string(),
            "Bearer abcdef123456".to_string(),
        ),
        ("X-Custom".to_string(), eph.clone()),
    ];
    let resp_headers = vec![
        (
            "Set-Cookie".to_string(),
            "sid=secret_cookie_val".to_string(),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let req_body = format!(r#"{{"token":"{eph}","ok":true}}"#);
    let resp_body = br#"{"error":"bad super_global_secret_token_999"}"#;

    ring.record_with_guard(
        RawErrorSample {
            scenario: "auth_flow",
            step: "profile",
            method: "POST",
            url: "https://api.example.com/profile?api_key=my_secret_api_key&page=1",
            status: Some(401),
            error: &format!("status 401 with {eph}"),
            request_headers: &req_headers,
            request_body: Some(req_body.as_bytes()),
            response_headers: &resp_headers,
            response_body: Some(resp_body),
            response_body_truncated: false,
        },
        &guard,
    );

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 1);
    let json = serde_json::to_string(&snap).expect("serialize error ring");

    assert!(!json.contains("abcdef123456"));
    assert!(!json.contains(&eph));
    assert!(!json.contains("super_global_secret_token_999"));
    assert!(!json.contains("secret_cookie_val"));
    assert!(!json.contains("my_secret_api_key"));
    assert!(json.contains(REDACTED));
    assert!(json.contains("page=1"));
}

#[test]
fn ring_buffer_redacts_llm_provider_credential_headers() {
    let ring = ErrorRingBuffer::with_snippet_limit(4, 512);
    let redactor = Redactor::new();
    let llm_headers = [
        ("x-api-key", "test-key-not-real-anthropic"),
        ("anthropic-api-key", "test-key-not-real-legacy"),
        ("x-goog-api-key", "test-key-not-real-gemini"),
        ("OpenAI-Organization", "org-test-not-real"),
    ];
    let mut guard = redactor.ephemeral_guard();
    for (name, value) in llm_headers {
        assert!(guard.taint_header_secret(name, value), "{name}");
    }
    let req_headers: Vec<(String, String)> = llm_headers
        .iter()
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .chain(std::iter::once((
            "content-type".to_string(),
            "application/json".to_string(),
        )))
        .collect();
    let resp_headers = vec![(
        "openai-organization".to_string(),
        "org-test-not-real".to_string(),
    )];
    let resp_body =
        br#"{"error":{"message":"bad key test-key-not-real-gemini for org-test-not-real"}}"#;
    ring.record_with_guard(
        RawErrorSample {
            scenario: "llm",
            step: "chat",
            method: "POST",
            url: "http://127.0.0.1:11434/v1/chat/completions?key=test-key-not-real-gemini",
            status: Some(401),
            error: "401 from provider; x-api-key: test-key-not-real-anthropic",
            request_headers: &req_headers,
            request_body: Some(br#"{"model":"m"}"#),
            response_headers: &resp_headers,
            response_body: Some(resp_body),
            response_body_truncated: false,
        },
        &guard,
    );

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 1);
    for (name, value) in &snap[0].request_headers {
        if name == "content-type" {
            assert_eq!(value, "application/json");
        } else {
            assert_eq!(value, REDACTED, "{name}");
        }
    }
    assert_eq!(snap[0].response_headers[0].1, REDACTED);
    let json = serde_json::to_string(&snap).expect("serialize error ring");
    for (name, value) in llm_headers {
        assert!(!json.contains(value), "{name} leaked: {json}");
    }
    assert!(json.contains("application/json"));
}

#[test]
fn zero_capacity_ring_stores_nothing() {
    let ring = ErrorRingBuffer::new(0);
    let redactor = Redactor::new();
    ring.record(
        RawErrorSample {
            scenario: "s",
            step: "st",
            method: "GET",
            url: "https://example.com/",
            status: Some(502),
            error: "bad gateway",
            request_headers: &[],
            request_body: None,
            response_headers: &[],
            response_body: None,
            response_body_truncated: false,
        },
        &redactor,
    );
    assert!(ring.is_empty());
    assert_eq!(ring.total_recorded(), 1);
    assert_eq!(ring.total_dropped(), 1);
}

#[test]
fn snippet_cap_cannot_leak_secret_prefix_sliced_by_truncation() {
    let ring = ErrorRingBuffer::with_snippet_limit(1, 32);
    let redactor = Redactor::new();
    let mut guard = redactor.ephemeral_guard();
    let secret = format!("proveit_secret_{}", "x".repeat(64));
    assert!(guard.add_ephemeral_secret(&secret));
    let body = format!(r#"{{"cause":"{secret}","detail":"upstream echo"}}"#);

    ring.record_with_guard(
        RawErrorSample {
            scenario: "s",
            step: "st",
            method: "GET",
            url: "https://example.com/",
            status: Some(500),
            error: "internal server error",
            request_headers: &[],
            request_body: Some(body.as_bytes()),
            response_headers: &[],
            response_body: Some(body.as_bytes()),
            response_body_truncated: false,
        },
        &guard,
    );

    let snap = ring.snapshot();
    for snippet in [
        snap[0]
            .request_body_snippet
            .as_deref()
            .expect("request snippet"),
        snap[0]
            .response_body_snippet
            .as_deref()
            .expect("response snippet"),
    ] {
        assert!(
            !snippet.contains(&secret[..16]),
            "truncated snippet leaked sliced secret prefix: {snippet}"
        );
    }
}

#[test]
fn snapshot_since_tracks_cursor_bursts_and_wraparound() {
    let ring = ErrorRingBuffer::new(4);
    let redactor = Redactor::new();

    assert_eq!(ring.snapshot_since(0, 20), (0, Vec::new()));

    let push = |label: &str| {
        ring.record(
            RawErrorSample {
                scenario: "s",
                step: label,
                method: "GET",
                url: "https://example.com/",
                status: Some(500),
                error: label,
                request_headers: &[],
                request_body: None,
                response_headers: &[],
                response_body: None,
                response_body_truncated: false,
            },
            &redactor,
        );
    };

    push("e1");
    push("e2");
    let (cursor, batch1) = ring.snapshot_since(0, 20);
    assert_eq!(cursor, 2);
    let steps1: Vec<&str> = batch1.iter().map(|r| r.step.as_str()).collect();
    assert_eq!(steps1, vec!["e1", "e2"]);

    // Re-reading at the returned cursor yields empty.
    assert_eq!(ring.snapshot_since(cursor, 20), (2, Vec::new()));

    // Burst of 5 entries overflows capacity=4; snapshot_since returns at most min(new, len, limit).
    for label in ["e3", "e4", "e5", "e6", "e7"] {
        push(label);
    }
    let (cursor2, batch2) = ring.snapshot_since(cursor, 20);
    assert_eq!(cursor2, 7);
    let steps2: Vec<&str> = batch2.iter().map(|r| r.step.as_str()).collect();
    assert_eq!(steps2, vec!["e4", "e5", "e6", "e7"]);

    // Limit smaller than available returns the newest `limit` entries oldest-first.
    let (cursor3, capped) = ring.snapshot_since(0, 2);
    assert_eq!(cursor3, 7);
    let steps3: Vec<&str> = capped.iter().map(|r| r.step.as_str()).collect();
    assert_eq!(steps3, vec!["e6", "e7"]);
}

#[test]
fn ring_buffer_truncates_multibyte_utf8_cleanly_without_replacement_char() {
    let ring = ErrorRingBuffer::with_snippet_limit(2, 4);
    let redactor = Redactor::new();

    ring.record(
        RawErrorSample {
            scenario: "s",
            step: "utf8",
            method: "POST",
            url: "https://example.com/",
            status: Some(500),
            error: "boom",
            request_headers: &[],
            request_body: Some("a🦀b".as_bytes()), // 1 + 4 + 1 bytes
            response_headers: &[],
            response_body: None,
            response_body_truncated: false,
        },
        &redactor,
    );

    let snap = ring.snapshot();
    assert_eq!(snap[0].request_body_snippet.as_deref(), Some("a..."));
}

#[test]
fn ring_buffer_scrubs_upstream_truncated_body_without_leaking_tail_prefix() {
    let ring = ErrorRingBuffer::new(4);
    let redactor = Redactor::new();
    let long_secret = format!("long_ring_secret_{}", "a".repeat(111)); // 128 bytes
    let tail_global = "tail_global_secret_crossing_4096_cap";
    let tail_ephemeral = "tail_ephem_secret_crossing_4096_cap";
    assert!(redactor.add_global_secret(&long_secret));
    assert!(redactor.add_global_secret(tail_global));

    let mut guard = redactor.ephemeral_guard();
    assert!(guard.add_ephemeral_secret(tail_ephemeral));

    // 31 * 128 = 3968 bytes -> shrinks to 31 * 10 = 310 bytes after redaction.
    // + 118 bytes padding = 4086 bytes -> 428 bytes after redaction.
    // + 10-byte prefix of tail secret sliced at byte 4096 -> sits at bytes 428..438,
    // well inside the 1024-byte ErrorRingBuffer snippet cap.
    let build_sliced = |tail: &str| {
        let mut raw = long_secret.repeat(31);
        raw.push_str(&"x".repeat(4096 - raw.len() - 10));
        raw.push_str(tail);
        raw[..4096].to_string()
    };

    let sliced_global = build_sliced(tail_global);
    ring.record(
        RawErrorSample {
            scenario: "ws",
            step: "upgrade",
            method: "WS",
            url: "ws://127.0.0.1/ws",
            status: Some(401),
            error: "HTTP 401",
            request_headers: &[],
            request_body: None,
            response_headers: &[],
            response_body: Some(sliced_global.as_bytes()),
            response_body_truncated: true,
        },
        &redactor,
    );

    let sliced_ephem = build_sliced(tail_ephemeral);
    ring.record_with_guard(
        RawErrorSample {
            scenario: "sse",
            step: "stream",
            method: "GET",
            url: "http://127.0.0.1/sse",
            status: Some(500),
            error: "HTTP 500",
            request_headers: &[],
            request_body: None,
            response_headers: &[],
            response_body: Some(sliced_ephem.as_bytes()),
            response_body_truncated: true,
        },
        &guard,
    );

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 2);
    let snip_global = snap[0].response_body_snippet.as_deref().unwrap();
    assert!(
        !snip_global.contains(&tail_global[..6]),
        "global tail prefix leaked in record(): {snip_global}"
    );
    assert!(snip_global.contains(REDACTED));

    let snip_ephem = snap[1].response_body_snippet.as_deref().unwrap();
    assert!(
        !snip_ephem.contains(&tail_ephemeral[..6]),
        "ephemeral tail prefix leaked in record_with_guard(): {snip_ephem}"
    );
    assert!(snip_ephem.contains(REDACTED));
}
