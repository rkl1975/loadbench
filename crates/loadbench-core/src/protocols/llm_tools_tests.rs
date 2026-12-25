use super::*;
use serde_json::json;

fn call(name: &str, args: &str) -> LlmToolCall {
    LlmToolCall {
        index: 0,
        id: None,
        name: name.to_string(),
        arguments: args.to_string(),
        arguments_truncated: false,
    }
}

fn weather_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "city": { "type": "string" } },
        "required": ["city"],
        "additionalProperties": false
    })
}

#[test]
fn extracts_every_provider_shape() {
    let openai = json!({"tools": [{"type": "function", "function": {
        "name": "get_weather", "parameters": weather_schema() }}]});
    let responses = json!({"tools": [{"type": "function", "name": "get_weather",
        "parameters": weather_schema()}, {"type": "web_search"}]});
    let anthropic = json!({"tools": [{"name": "get_weather",
        "input_schema": weather_schema()}]});
    let gemini = json!({"tools": [{"functionDeclarations": [{"name": "get_weather",
        "parameters": weather_schema()}]}]});
    for body in [openai, responses, anthropic, gemini] {
        let set = ToolSchemaSet::from_request_tools(&body).expect("tools");
        assert_eq!(set.len(), 1, "{body}");
        assert!(set.has_schema("get_weather"), "{body}");
        assert!(set.validate(&call("get_weather", r#"{"city":"Paris"}"#)));
        assert!(!set.validate(&call("get_weather", r#"{"town":"Paris"}"#)));
        assert!(!set.validate(&call("get_weather", r#"{"city":"Par"#)));
        assert!(!set.validate(&call("other_tool", "{}")));
    }
    assert!(ToolSchemaSet::from_request_tools(&json!({"model": "m"})).is_none());
    assert!(ToolSchemaSet::from_request_tools(&json!({"tools": []})).is_none());
}

#[test]
fn uncompilable_or_missing_schema_falls_back_to_object_check() {
    let body = json!({"tools": [
        {"name": "bad", "input_schema": {"type": "OBJECT"}},
        {"type": "function", "function": {"name": "noschema"}}
    ]});
    let set = ToolSchemaSet::from_request_tools(&body).expect("tools");
    assert_eq!(set.len(), 2);
    assert!(!set.has_schema("bad"));
    assert!(set.validate(&call("bad", r#"{"x":1}"#)));
    assert!(set.validate(&call("noschema", "")));
    assert!(!set.validate(&call("noschema", "[1,2]")));
}

#[test]
fn insert_rejects_bad_input_and_truncated_args_are_invalid() {
    let mut set = ToolSchemaSet::new();
    assert_eq!(
        set.insert("", &weather_schema()),
        Err(ToolSchemaError::EmptyName)
    );
    assert!(matches!(
        set.insert("t", &json!({"type": 12})),
        Err(ToolSchemaError::InvalidSchema { .. })
    ));
    set.insert("get_weather", &weather_schema()).unwrap();
    let mut c = call("get_weather", r#"{"city":"Rome"}"#);
    assert!(set.validate(&c));
    c.arguments_truncated = true;
    assert!(!set.validate(&c));
    assert!(!tool_call_is_valid(None, &c));
    assert!(tool_call_is_valid(None, &call("anything", r#"{"a":1}"#)));
    assert!(tool_call_is_valid(None, &call("anything", "  ")));
    assert!(!tool_call_is_valid(None, &call("anything", "not json")));
    assert!(format!("{set:?}").contains("get_weather"));
}
