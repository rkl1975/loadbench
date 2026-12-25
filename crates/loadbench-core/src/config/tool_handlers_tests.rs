use super::*;
use serde_json::json;

fn args(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn url_placeholders_are_non_alphanumeric_encoded() {
    let t = ToolUrlTemplate::compile("http://tools.test:8080/v1/weather/{city}?units={units}&q=1")
        .unwrap();
    assert_eq!(t.origin(), "http://tools.test:8080");
    assert_eq!(t.arguments().collect::<Vec<_>>(), ["city", "units"]);
    let a = args(json!({ "city": "../../admin?x=1#frag", "units": "c f/%2e" }));
    let url = t.render(Some(&a)).unwrap();
    assert_eq!(
        url,
        "http://tools.test:8080/v1/weather/%2E%2E%2F%2E%2E%2Fadmin%3Fx%3D1%23frag?units=c%20f%2F%252e&q=1"
    );
    // Scalars render as text; null renders empty.
    let a = args(json!({ "city": 42, "units": null }));
    assert_eq!(
        t.render(Some(&a)).unwrap(),
        "http://tools.test:8080/v1/weather/42?units=&q=1"
    );
    let uri: http::Uri = url.parse().unwrap();
    assert_eq!(uri.host(), Some("tools.test"));
}

#[test]
fn url_render_errors_do_not_send() {
    let t = ToolUrlTemplate::compile("https://tools.test/{id}").unwrap();
    assert_eq!(
        t.render(Some(&args(json!({})))),
        Err(ToolTemplateError::MissingArgument("id".to_string()))
    );
    assert_eq!(
        t.render(Some(&args(json!({ "id": { "a": 1 } })))),
        Err(ToolTemplateError::NotScalar("id".to_string()))
    );
    assert_eq!(t.render(None), Err(ToolTemplateError::ArgumentsNotObject));
    let big = "a".repeat(MAX_TOOL_URL_BYTES);
    assert!(matches!(
        t.render(Some(&args(json!({ "id": big })))),
        Err(ToolTemplateError::TooLarge { .. })
    ));
    // No placeholders: arguments are not needed.
    let fixed = ToolUrlTemplate::compile("https://tools.test").unwrap();
    assert_eq!(fixed.render(None).unwrap(), "https://tools.test/");
}

#[test]
fn url_origin_must_be_static() {
    for bad in [
        "http://{host}/x",
        "http://tools.test:{port}/x",
        "http://user@tools.test/x",
        "ftp://tools.test/x",
        "stdio:///bin/sh",
        "/relative/{x}",
        "http:///x",
        "http://tools.test/x#{frag}",
        "http://tools.test/{{var}}",
        "http://tools.test/{bad-name}",
        "http://tools.test/{unclosed",
        "http://tools.test/x}",
        "http://tools.test/a b",
    ] {
        assert!(
            ToolUrlTemplate::compile(bad).is_err(),
            "{bad} must be rejected"
        );
    }
    assert!(parse_static_grpc_target("http://127.0.0.1:50051").is_ok());
    assert!(parse_static_grpc_target("https://grpc.test/").is_ok());
    assert!(parse_static_grpc_target("http://grpc.test/pkg.Svc/M").is_err());
    assert!(parse_static_grpc_target("http://{h}:1").is_err());
}

#[test]
fn json_template_escapes_scalars_and_keeps_types() {
    let t = ToolJsonTemplate::compile(&json!({
        "query": "{q}",
        "label": "city={q}; limit={limit} {not a placeholder}",
        "nested": ["{limit}", { "flag": "{flag}" }],
        "static": { "k": "v" }
    }));
    let a = args(json!({
        "q": "a\"b\\c\n</x>",
        "limit": 5,
        "flag": true
    }));
    let out = t.render(Some(&a)).unwrap();
    assert_eq!(out["query"], json!("a\"b\\c\n</x>"));
    assert_eq!(
        out["label"],
        json!("city=a\"b\\c\n</x>; limit=5 {not a placeholder}")
    );
    assert_eq!(out["nested"], json!([5, { "flag": true }]));
    assert_eq!(out["static"], json!({ "k": "v" }));
    // Serialization round-trips: interpolated quotes / newlines are escaped.
    let text = out.to_string();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), out);
    assert!(text.contains(r#"a\"b\\c\n</x>"#));
    assert_eq!(
        t.render(Some(&args(json!({ "q": "x", "limit": [1], "flag": 1 })))),
        Err(ToolTemplateError::NotScalar("limit".to_string()))
    );
}

#[test]
fn mcp_endpoints_are_static_http_urls_and_listed_for_ssrf() {
    assert!(validate_static_mcp_url("https://mcp.example.test/mcp").is_ok());
    assert!(validate_static_mcp_url("http://127.0.0.1:8931/mcp?tenant=a").is_ok());
    for bad in [
        "ws://mcp.example.test/mcp",
        "stdio:///usr/bin/mcp",
        "http://mcp.example.test/{tenant}/mcp",
        "http://{host}/mcp",
        "http://user@mcp.example.test/mcp",
        "http://mcp.example.test/mcp#frag",
    ] {
        assert!(validate_static_mcp_url(bad).is_err(), "{bad}");
    }
    assert!(valid_mcp_tool_name("tickets.get"));
    assert!(valid_mcp_tool_name(&"a".repeat(MAX_MCP_TOOL_NAME_LEN)));
    assert!(!valid_mcp_tool_name(""));
    assert!(!valid_mcp_tool_name("bad name"));
    assert!(!valid_mcp_tool_name(&"a".repeat(MAX_MCP_TOOL_NAME_LEN + 1)));
    for h in [
        "Mcp-Session-Id",
        "MCP-PROTOCOL-VERSION",
        "Accept",
        "content-type",
    ] {
        assert!(is_reserved_mcp_header(h), "{h}");
    }
    assert!(!is_reserved_mcp_header("authorization"));

    let cfg: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 100,
        "tool_handlers": { "t": { "mcp": { "url": "http://169.254.169.254/mcp" } } }
    }))
    .unwrap();
    assert_eq!(
        tool_handler_urls(&cfg, "/a"),
        vec![(
            "/a/tool_handlers/t/mcp/url".to_string(),
            "http://169.254.169.254/mcp"
        )]
    );
    assert_eq!(cfg.tool_handlers["t"].kind(), Some("mcp"));
}
