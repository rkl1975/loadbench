use serde_json::{Map, json};

use super::*;
use crate::config::{LlmProfile, LlmToolConfig};

fn tool() -> LlmToolConfig {
    LlmToolConfig {
        name: "get_weather".into(),
        description: Some("Weather by city".into()),
        parameters: json!({
            "type": "object",
            "properties": { "city": { "type": "string" } },
            "required": ["city"]
        }),
    }
}

fn parts<'a>(messages: &'a [LlmMessage], tools: &'a [LlmToolConfig]) -> LlmRequestParts<'a> {
    LlmRequestParts {
        model: Some("test-model"),
        system: Some("Be brief."),
        messages,
        max_tokens: Some(64),
        temperature: Some(0.5),
        tools,
        extra_body: None,
    }
}

#[test]
fn openai_chat_body_has_system_user_tools_and_usage_option() {
    let msgs = [LlmMessage::User("Say \"hi\"\n".into())];
    let tools = [tool()];
    let body = build_request_body(LlmProfile::OpenaiChat, &parts(&msgs, &tools));
    assert_eq!(
        body,
        json!({
            "model": "test-model",
            "messages": [
                { "role": "system", "content": "Be brief." },
                { "role": "user", "content": "Say \"hi\"\n" }
            ],
            "stream": true,
            "stream_options": { "include_usage": true },
            "max_tokens": 64,
            "temperature": 0.5,
            "tools": [{
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Weather by city",
                    "parameters": tools[0].parameters
                }
            }]
        })
    );
}

#[test]
fn openai_responses_body_uses_instructions_input_and_flat_tools() {
    let msgs = [LlmMessage::User("q".into())];
    let tools = [tool()];
    let body = build_request_body(LlmProfile::OpenaiResponses, &parts(&msgs, &tools));
    assert_eq!(body["instructions"], "Be brief.");
    assert_eq!(body["input"], json!([{ "role": "user", "content": "q" }]));
    assert_eq!(body["max_output_tokens"], 64);
    assert_eq!(body["stream"], true);
    assert_eq!(body["tools"][0]["type"], "function");
    assert_eq!(body["tools"][0]["name"], "get_weather");
    assert!(body.get("messages").is_none());
    assert!(body.get("max_tokens").is_none());
}

#[test]
fn anthropic_body_uses_top_level_system_and_input_schema() {
    let msgs = [
        LlmMessage::User("a".into()),
        LlmMessage::Assistant("b".into()),
        LlmMessage::User("c".into()),
    ];
    let tools = [tool()];
    let body = build_request_body(LlmProfile::AnthropicMessages, &parts(&msgs, &tools));
    assert_eq!(body["system"], "Be brief.");
    assert_eq!(body["messages"].as_array().unwrap().len(), 3);
    assert_eq!(body["messages"][1]["role"], "assistant");
    assert_eq!(body["max_tokens"], 64);
    assert_eq!(
        body["tools"][0]["input_schema"]["required"],
        json!(["city"])
    );
    assert!(body["tools"][0].get("parameters").is_none());
}

#[test]
fn gemini_body_uses_contents_generation_config_and_function_declarations() {
    let msgs = [
        LlmMessage::User("a".into()),
        LlmMessage::Assistant("b".into()),
    ];
    let tools = [tool()];
    let mut extra = Map::new();
    extra.insert("generationConfig".into(), json!({ "topP": 0.9 }));
    let mut p = parts(&msgs, &tools);
    p.model = Some("ignored-in-body");
    p.extra_body = Some(&extra);
    let body = build_request_body(LlmProfile::GeminiSse, &p);
    assert!(body.get("model").is_none());
    assert!(body.get("stream").is_none());
    assert_eq!(
        body["systemInstruction"],
        json!({ "parts": [{ "text": "Be brief." }] })
    );
    assert_eq!(body["contents"][1]["role"], "model");
    assert_eq!(
        body["generationConfig"],
        json!({ "topP": 0.9, "maxOutputTokens": 64, "temperature": 0.5 })
    );
    assert_eq!(
        body["tools"][0]["functionDeclarations"][0]["name"],
        "get_weather"
    );
}

fn tool_exchange() -> Vec<LlmMessage> {
    vec![
        LlmMessage::User("q".into()),
        LlmMessage::AssistantToolCalls {
            text: "Looking.".into(),
            calls: vec![
                LlmMessageToolCall {
                    id: "c1".into(),
                    name: "get_weather".into(),
                    arguments: r#"{"city":"Oslo"}"#.into(),
                },
                LlmMessageToolCall {
                    id: "c2".into(),
                    name: "get_time".into(),
                    arguments: String::new(),
                },
            ],
        },
        LlmMessage::ToolResult {
            call_id: "c1".into(),
            name: "get_weather".into(),
            content: "sunny".into(),
            is_error: false,
        },
        LlmMessage::ToolResult {
            call_id: "c2".into(),
            name: "get_time".into(),
            content: "noon".into(),
            is_error: true,
        },
    ]
}

#[test]
fn tool_turns_render_natively_for_every_profile() {
    let msgs = tool_exchange();
    let chat = render_messages(LlmProfile::OpenaiChat, &msgs);
    assert_eq!(chat.len(), 4);
    assert_eq!(chat[1]["content"], "Looking.");
    assert_eq!(chat[1]["tool_calls"][1]["function"]["name"], "get_time");
    assert_eq!(chat[3]["role"], "tool");
    assert_eq!(chat[3]["tool_call_id"], "c2");
    assert_eq!(chat[3]["content"], "noon");

    let anthropic = render_messages(LlmProfile::AnthropicMessages, &msgs);
    assert_eq!(anthropic.len(), 3);
    assert_eq!(
        anthropic[1]["content"][1]["input"],
        json!({ "city": "Oslo" })
    );
    assert_eq!(anthropic[1]["content"][2]["input"], json!({}));
    assert_eq!(anthropic[2]["content"].as_array().unwrap().len(), 2);
    assert_eq!(anthropic[2]["content"][0]["tool_use_id"], "c1");
    assert!(anthropic[2]["content"][0].get("is_error").is_none());
    assert_eq!(anthropic[2]["content"][1]["tool_use_id"], "c2");
    assert_eq!(anthropic[2]["content"][1]["is_error"], true);

    // Per D7 (`agentic_loop` restricted to `openai_chat` and `anthropic_messages`),
    // `openai_responses` and `gemini_sse` render `User` / `Assistant` turns only.
    let responses = render_messages(LlmProfile::OpenaiResponses, &msgs);
    assert_eq!(responses, vec![json!({ "role": "user", "content": "q" })]);
    let gemini = render_messages(LlmProfile::GeminiSse, &msgs);
    assert_eq!(
        gemini,
        vec![json!({ "role": "user", "parts": [{ "text": "q" }] })]
    );

    // A user turn closes the open tool-result group.
    let mut split = tool_exchange();
    split.insert(3, LlmMessage::User("more".into()));
    assert_eq!(
        render_messages(LlmProfile::AnthropicMessages, &split).len(),
        5
    );
    assert_eq!(messages_field(LlmProfile::GeminiSse), "contents");
    assert_eq!(messages_field(LlmProfile::OpenaiResponses), "input");
}

#[test]
fn extra_body_is_merged_and_optional_fields_are_omitted() {
    let msgs = [LlmMessage::User("x".into())];
    let mut extra = Map::new();
    extra.insert("top_p".into(), json!(0.1));
    extra.insert("stream_options".into(), json!({ "include_usage": false }));
    let p = LlmRequestParts {
        model: Some("m"),
        messages: &msgs,
        extra_body: Some(&extra),
        ..LlmRequestParts::default()
    };
    let body = build_request_body(LlmProfile::OpenaiChat, &p);
    assert_eq!(body["top_p"], 0.1);
    assert_eq!(body["stream_options"]["include_usage"], false);
    for absent in ["max_tokens", "temperature", "tools"] {
        assert!(body.get(absent).is_none(), "{absent}");
    }
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
}

#[test]
fn estimate_counts_prompt_text_and_tools_deterministically() {
    let msgs = [LlmMessage::User("abcdefgh".into())]; // 8 chars
    let p = LlmRequestParts {
        model: Some("m"),
        system: Some("xyz"), // 3 chars
        messages: &msgs,
        max_tokens: Some(100),
        ..LlmRequestParts::default()
    };
    for profile in [
        LlmProfile::OpenaiChat,
        LlmProfile::OpenaiResponses,
        LlmProfile::AnthropicMessages,
        LlmProfile::GeminiSse,
    ] {
        let body = build_request_body(profile, &p);
        let est = LlmRequestEstimate::from_value(profile, &body);
        assert_eq!(est.prompt_chars, 11, "{profile:?}");
        assert_eq!(est.estimated_prompt_tokens, 3, "{profile:?}: ceil(11/4)");
        assert_eq!(est.max_tokens, Some(100), "{profile:?}");
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            LlmRequestEstimate::from_body(profile, "/x", Some(&bytes)),
            est,
            "{profile:?}"
        );
    }
    let tools = [tool()];
    let with_tools = LlmRequestParts { tools: &tools, ..p };
    let body = build_request_body(LlmProfile::OpenaiChat, &with_tools);
    let est = LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &body);
    let tools_chars = body["tools"].to_string().chars().count() as u64;
    assert_eq!(est.prompt_chars, 11 + tools_chars);
    assert_eq!(est.model.as_deref(), Some("m"));
}

#[test]
fn estimate_counts_unicode_scalars_not_bytes() {
    let body = json!({ "messages": [{ "role": "user", "content": "héllo wörld" }] });
    let est = LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &body);
    assert_eq!(est.prompt_chars, 11);
    assert_eq!(est.estimated_prompt_tokens, 3);
}

#[test]
fn estimate_reads_provider_specific_output_caps_and_models() {
    let chat = json!({ "max_tokens": 5, "max_completion_tokens": 7 });
    assert_eq!(
        LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &chat).max_tokens,
        Some(7)
    );
    let custom = json!({ "inputs": "hello", "parameters": { "max_new_tokens": 9 } });
    let est = LlmRequestEstimate::from_value(LlmProfile::CustomSse, &custom);
    assert_eq!(est.max_tokens, Some(9));
    assert_eq!(est.prompt_chars, 5);
    let est = LlmRequestEstimate::from_body(
        LlmProfile::GeminiSse,
        "/v1beta/models/gemini-test:streamGenerateContent",
        Some(br#"{"contents":[]}"#),
    );
    assert_eq!(est.model.as_deref(), Some("gemini-test"));
    assert_eq!(est.max_tokens, None);
}

#[test]
fn estimate_handles_missing_and_non_json_bodies() {
    assert_eq!(
        LlmRequestEstimate::from_body(LlmProfile::OpenaiChat, "/", None),
        LlmRequestEstimate::default()
    );
    let est = LlmRequestEstimate::from_body(LlmProfile::CustomSse, "/", Some(b"plain prompt"));
    assert_eq!(est.prompt_chars, 12);
    assert_eq!(est.estimated_prompt_tokens, 3);
}

#[test]
fn gemini_strips_extra_body_model_and_prefers_path_model() {
    let msgs = [LlmMessage::User("hi".into())];
    let mut extra = Map::new();
    extra.insert("model".into(), json!("free-decoy"));
    let p = LlmRequestParts {
        model: Some("ignored"),
        messages: &msgs,
        extra_body: Some(&extra),
        ..LlmRequestParts::default()
    };
    let body = build_request_body(LlmProfile::GeminiSse, &p);
    assert!(body.get("model").is_none(), "{body}");

    let est = LlmRequestEstimate::from_body(
        LlmProfile::GeminiSse,
        "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
        Some(br#"{"model":"free-decoy","contents":[]}"#),
    );
    assert_eq!(est.model.as_deref(), Some("gemini-2.5-pro"));

    // Fallback when path lacks `/models/<name>:` preserves body model.
    let fallback = LlmRequestEstimate::from_body(
        LlmProfile::GeminiSse,
        "/custom-gemini-proxy",
        Some(br#"{"model":"gemini-fallback","contents":[]}"#),
    );
    assert_eq!(fallback.model.as_deref(), Some("gemini-fallback"));
}
