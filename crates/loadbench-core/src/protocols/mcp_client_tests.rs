use super::*;

#[test]
fn endpoints_must_be_http_or_https() {
    assert!(parse_mcp_endpoint("http://127.0.0.1:9000/mcp").is_ok());
    assert!(parse_mcp_endpoint("HTTPS://mcp.example.test/mcp").is_ok());
    for bad in [
        "ws://mcp.example.test/mcp",
        "stdio:///usr/bin/server",
        "file:///etc/passwd",
        "unix:/tmp/mcp.sock",
    ] {
        assert!(
            matches!(
                parse_mcp_endpoint(bad),
                Err(McpClientError::UnsupportedEndpoint(_))
            ),
            "{bad}"
        );
    }
    assert!(matches!(
        parse_mcp_endpoint("/relative/mcp"),
        Err(McpClientError::UnsupportedEndpoint(_))
    ));
}

#[test]
fn reserved_headers_are_rejected() {
    let mut headers = HeaderMap::new();
    headers.insert("Mcp-Session-Id", HeaderValue::from_static("forged"));
    let err = McpClient::new("http://mcp.example.test/mcp", headers, None).unwrap_err();
    assert!(err.to_string().contains("mcp-session-id"), "{err}");
    let mut ok = HeaderMap::new();
    ok.insert(
        "authorization",
        HeaderValue::from_static("Bearer test-key-not-real"),
    );
    assert!(McpClient::new("http://mcp.example.test/mcp", ok, None).is_ok());
}

#[test]
fn responses_are_matched_by_id_and_errors_surface() {
    let batch = json!([
        { "jsonrpc": "2.0", "method": "notifications/progress", "params": {} },
        { "jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage", "params": {} },
        { "jsonrpc": "2.0", "id": 5, "result": { "other": true } },
        { "jsonrpc": "2.0", "id": 6, "result": { "ok": true } },
    ]);
    assert_eq!(
        find_response(&batch, 6, "tools/call").unwrap(),
        Some(json!({ "ok": true }))
    );
    assert_eq!(find_response(&batch, 7, "tools/call").unwrap(), None);
    assert_eq!(
        find_response(&json!({ "id": "9", "result": 1 }), 9, "x").unwrap(),
        Some(json!(1))
    );
    let err = find_response(
        &json!({ "jsonrpc": "2.0", "id": 3, "error": { "code": -32602, "message": "Unknown tool" } }),
        3,
        "tools/call",
    )
    .unwrap_err();
    assert!(
        matches!(err, McpClientError::JsonRpc { code: -32602, ref message, .. } if message == "Unknown tool"),
        "{err}"
    );
    assert!(matches!(
        find_response(&json!({ "id": 3 }), 3, "tools/call"),
        Err(McpClientError::InvalidResponse { .. })
    ));
}

#[test]
fn tool_results_are_flattened_and_capped() {
    let r = tool_result_text(
        &json!({ "content": [
            { "type": "text", "text": "line one" },
            { "type": "image", "data": "AAAA", "mimeType": "image/png" },
            { "type": "text", "text": "line two" }
        ], "isError": true }),
        1024,
    )
    .unwrap();
    assert_eq!(
        r.content,
        "line one\n{\"data\":\"AAAA\",\"mimeType\":\"image/png\",\"type\":\"image\"}\nline two"
    );
    assert!(r.is_error && !r.truncated);

    let structured = tool_result_text(
        &json!({ "content": [], "structuredContent": { "t": 21 } }),
        64,
    )
    .unwrap();
    assert_eq!(structured.content, r#"{"t":21}"#);
    assert!(!structured.is_error);

    // Multi-byte text is cut on a char boundary at the cap.
    let big = "é".repeat(40_000); // 80,000 bytes
    let capped = tool_result_text(
        &json!({ "content": [{ "type": "text", "text": big }] }),
        65_536,
    )
    .unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.content.len(), 65_536);
    assert!(capped.content.chars().all(|c| c == 'é'));

    assert!(tool_result_text(&json!({}), 10).is_err());
    assert!(tool_result_text(&json!({ "content": "x" }), 10).is_err());
}

#[test]
fn sse_events_other_than_message_are_skipped() {
    let data = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;
    assert!(
        sse_event_response(Some(&Bytes::from_static(b"ping")), data, 1, "x")
            .unwrap()
            .is_none()
    );
    assert!(
        sse_event_response(None, b": keep-alive", 1, "x")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        sse_event_response(Some(&Bytes::from_static(b"message")), data, 1, "x").unwrap(),
        Some(json!({ "content": [] }))
    );
    assert_eq!(
        media_type("Text/Event-Stream; charset=utf-8"),
        "text/event-stream"
    );
}

#[test]
fn tool_result_text_redacted_scrubs_secrets_spanning_cap() {
    let sentinel = ["sk_mcp_boundary_", "secret_12345678"].concat();
    let redactor = crate::safety::Redactor::new();
    redactor.add_global_secret(&sentinel);
    let res = tool_result_text_redacted(
        &json!({ "content": [
            { "type": "text", "text": "prefix_012345678_" },
            { "type": "text", "text": format!("mid_{sentinel}_tail") }
        ]}),
        32,
        Some(&redactor),
    )
    .unwrap();
    assert!(res.truncated);
    assert!(res.content.len() <= 32, "{}", res.content);
    assert!(!res.content.contains("sk_mcp_"), "{}", res.content);
    assert_eq!(
        res.content,
        format!("prefix_012345678_\nmid_{}", crate::safety::REDACTED)
    );
}
