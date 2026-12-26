use super::super::*;

#[test]
fn request_helpers_extract_model_and_max_tokens() {
    let body = serde_json::json!({"model": "m-1", "max_tokens": 64});
    assert_eq!(request_model(Some(&body), "/v1/chat"), Some("m-1".into()));
    assert_eq!(request_max_tokens(&body), Some(64));
    let body = serde_json::json!({"model": "{{model}}", "max_completion_tokens": "128"});
    assert_eq!(request_model(Some(&body), "/v1/chat"), None);
    assert_eq!(request_max_tokens(&body), Some(128));
    let gem = serde_json::json!({"generationConfig": {"maxOutputTokens": 10}});
    assert_eq!(request_max_tokens(&gem), Some(10));
    assert_eq!(
        request_model(
            Some(&gem),
            "/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
        ),
        Some("gemini-x".into())
    );
    assert_eq!(request_model(None, "/generate_stream"), None);
    assert_eq!(
        request_max_tokens(&serde_json::json!({"max_tokens": "{{n}}"})),
        None
    );
}

/// Review round 2, findings 2 and 8: a small decoy limit at a higher-priority pointer must
/// not shrink the reservation below the limit the server may actually honour.
#[test]
fn request_max_tokens_takes_the_largest_present_limit_and_fails_closed() {
    let decoys = [
        serde_json::json!({"model": "m", "max_completion_tokens": 1, "max_tokens": 100000}),
        serde_json::json!({"max_tokens": 1, "options": {"num_predict": 100000}}),
        serde_json::json!({"max_tokens": 1, "parameters": {"max_new_tokens": 100000}}),
        serde_json::json!({"max_tokens": "1", "generationConfig": {"maxOutputTokens": 100000}}),
    ];
    for body in &decoys {
        assert_eq!(request_max_tokens(body), Some(100_000), "{body}");
    }
    // Any unreadable / negative / templated pointer next to a decoy: unbounded (None).
    for body in [
        serde_json::json!({"max_tokens": 1, "options": {"num_predict": -1}}),
        serde_json::json!({"max_tokens": 1, "max_new_tokens": "{{n}}"}),
        serde_json::json!({"max_completion_tokens": 1, "max_tokens": null}),
        serde_json::json!({"max_tokens": 1.5}),
    ] {
        assert_eq!(request_max_tokens(&body), None, "{body}");
    }
    // The runtime reservation follows the largest limit too.
    let rule = LlmCostRule {
        model: Some("m".into()),
        pricing: ModelPricing::FREE,
        loopback: false,
        fallback_max_tokens: 7,
    };
    let body = br#"{"max_tokens": 1, "options": {"num_predict": 100000}}"#;
    assert_eq!(rule.max_tokens_for(Some(body)), 100_000);
    let body = br#"{"max_tokens": 1, "options": {"num_predict": -1}}"#;
    assert_eq!(rule.max_tokens_for(Some(body)), 7, "unbounded -> fallback");
}

#[test]
fn loopback_detection() {
    assert!(is_loopback_url("http://127.0.0.1:11434"));
    assert!(is_loopback_url("http://localhost:8000/v1"));
    assert!(is_loopback_url("http://[::1]:8000"));
    assert!(is_loopback_url("http://[::ffff:127.0.0.1]:8000"));
    assert!(!is_loopback_url("https://llm.example.com"));
    assert!(!is_loopback_url("http://10.0.0.1"));
    assert!(!is_loopback_url("http://evil.localhost:8000"));
    assert!(!is_loopback_url("http://localhost.:8000"));
    assert!(!is_loopback_url("not a url"));
    // `{`/`}` are legal WHATWG domain code points: templated hosts must fail closed.
    assert!(!is_loopback_url("http://{{h}}.localhost:8000"));
    assert!(!is_loopback_url("http://127.0.0.1:8000/${PATH}"));
}
