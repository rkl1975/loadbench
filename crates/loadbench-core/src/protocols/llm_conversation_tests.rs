use super::*;
use serde_json::json;

fn limits(max_context_tokens: u64) -> ConversationLimits {
    ConversationLimits {
        max_turns: 8,
        max_context_tokens,
        max_tool_calls_per_turn: 8,
        max_tool_argument_bytes: 64 * 1024,
        max_tool_result_bytes: 64 * 1024,
    }
}

fn chat_seed() -> Value {
    json!({
        "model": "m",
        "messages": [
            { "role": "system", "content": "sys" },
            { "role": "user", "content": "what is the weather?" }
        ],
        "stream": true,
        "tools": [{ "type": "function", "function": { "name": "get_weather", "parameters": { "type": "object" } } }]
    })
}

fn call(index: usize, id: Option<&str>, args: &str) -> LlmToolCall {
    LlmToolCall {
        index,
        id: id.map(str::to_string),
        name: "get_weather".into(),
        arguments: args.into(),
        arguments_truncated: false,
    }
}

fn exchange(turn: u32, l: &ConversationLimits, result: &str) -> Vec<LlmMessage> {
    let t = assistant_tool_turn("", &[call(0, None, r#"{"city":"Oslo"}"#)], l, turn);
    let id = t.calls()[0].id.clone();
    vec![
        t.message,
        LlmMessage::ToolResult {
            call_id: id,
            name: "get_weather".into(),
            content: result.into(),
            is_error: false,
        },
    ]
}

#[test]
fn running_estimate_matches_request_estimate_for_both_profiles() {
    let l = limits(1_000_000);
    for (profile, seed) in [
        (LlmProfile::OpenaiChat, chat_seed()),
        (
            LlmProfile::AnthropicMessages,
            json!({
                "model": "m", "system": "sys", "max_tokens": 64, "stream": true,
                "messages": [{ "role": "user", "content": "what is the weather?" }],
                "tools": [{ "name": "get_weather", "input_schema": { "type": "object" } }]
            }),
        ),
    ] {
        let mut st = ConversationState::seed_value(profile, l, seed).unwrap();
        for turn in 1..=3 {
            assert!(st.push_exchange(exchange(turn, &l, "{\"temp_c\":21}")));
            let body = st.request_body();
            let est = LlmRequestEstimate::from_value(profile, &body);
            assert_eq!(
                est.prompt_chars,
                st.prompt_chars(),
                "{profile:?} turn {turn}"
            );
            assert_eq!(est.estimated_prompt_tokens, st.context_tokens());
            assert_eq!(
                body[messages_field(profile)].as_array().unwrap().len(),
                st.messages_len()
            );
        }
        assert_eq!(st.history().count(), 6);
    }
}

#[test]
fn openai_chat_exchange_renders_tool_calls_and_tool_messages() {
    let l = limits(1_000_000);
    let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
    st.push_exchange(exchange(1, &l, "sunny"));
    let body = st.request_body();
    let msgs = body["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(msgs[2]["role"], "assistant");
    assert_eq!(msgs[2]["content"], Value::Null);
    assert_eq!(msgs[2]["tool_calls"][0]["id"], "call_1_0");
    assert_eq!(msgs[2]["tool_calls"][0]["type"], "function");
    assert_eq!(
        msgs[2]["tool_calls"][0]["function"]["arguments"],
        r#"{"city":"Oslo"}"#
    );
    assert_eq!(
        msgs[3],
        json!({ "role": "tool", "tool_call_id": "call_1_0", "content": "sunny" })
    );
    assert_eq!(body["model"], "m");
    assert_eq!(body["tools"], chat_seed()["tools"]);
}

#[test]
fn anthropic_exchange_groups_tool_results_in_one_user_message() {
    let l = limits(1_000_000);
    let seed = json!({
        "model": "m", "max_tokens": 64,
        "messages": [{ "role": "user", "content": "q" }]
    });
    let mut st = ConversationState::seed_value(LlmProfile::AnthropicMessages, l, seed).unwrap();
    let t = assistant_tool_turn(
        "Checking.",
        &[
            call(1, Some("toolu_b"), r#"{"city":"Rome"}"#),
            call(0, Some("toolu_a"), "{not json"),
        ],
        &l,
        1,
    );
    let ids: Vec<String> = t.calls().iter().map(|c| c.id.clone()).collect();
    assert_eq!(ids, ["toolu_a", "toolu_b"], "ordered by decoder index");
    let mut ex = vec![t.message];
    for (i, id) in ids.iter().enumerate() {
        ex.push(LlmMessage::ToolResult {
            call_id: id.clone(),
            name: "get_weather".into(),
            content: format!("r{i}"),
            is_error: i == 1,
        });
    }
    st.push_exchange(ex);
    let body = st.request_body();
    let msgs = body["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3, "user, assistant, one grouped user");
    assert_eq!(msgs[1]["role"], "assistant");
    assert_eq!(
        msgs[1]["content"][0],
        json!({ "type": "text", "text": "Checking." })
    );
    assert_eq!(msgs[1]["content"][1]["type"], "tool_use");
    assert_eq!(
        msgs[1]["content"][1]["input"],
        json!({}),
        "invalid args -> {{}}"
    );
    assert_eq!(msgs[1]["content"][2]["input"], json!({ "city": "Rome" }));
    assert_eq!(msgs[2]["role"], "user");
    let blocks = msgs[2]["content"].as_array().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["tool_use_id"], "toolu_a");
    assert!(blocks[0].get("is_error").is_none());
    assert_eq!(blocks[1]["is_error"], true);
}

#[test]
fn oldest_exchanges_are_trimmed_and_the_newest_is_kept() {
    let probe =
        ConversationState::seed_value(LlmProfile::OpenaiChat, limits(u64::MAX), chat_seed())
            .unwrap();
    let base = probe.context_tokens();
    let big = "x".repeat(400); // ~100 tokens per result
    let l = limits(base + 250);
    let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
    for turn in 1..=6 {
        assert!(st.push_exchange(exchange(turn, &l, &big)), "turn {turn}");
        assert!(st.context_tokens() <= l.max_context_tokens);
    }
    assert_eq!(st.exchanges_len(), 2);
    assert_eq!(st.trimmed_exchanges(), 4);
    // Pinned seed messages survive; the newest exchange is the last one.
    let msgs: Vec<&Value> = st.messages().collect();
    assert_eq!(msgs[0]["role"], "system");
    assert_eq!(msgs[1]["role"], "user");
    assert_eq!(msgs.last().unwrap()["tool_call_id"], "call_6_0");
    // Deterministic: replaying the same pushes yields the same body.
    let mut again = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
    for turn in 1..=6 {
        again.push_exchange(exchange(turn, &l, &big));
    }
    assert_eq!(again.request_body(), st.request_body());
}

#[test]
fn exchange_larger_than_budget_reports_overflow() {
    let probe =
        ConversationState::seed_value(LlmProfile::OpenaiChat, limits(u64::MAX), chat_seed())
            .unwrap();
    let l = limits(probe.context_tokens() + 10);
    let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
    assert!(st.fits());
    assert!(!st.push_exchange(exchange(1, &l, &"y".repeat(1000))));
    assert_eq!(
        st.exchanges_len(),
        1,
        "the newest exchange is never dropped"
    );
}

#[test]
fn tool_turn_caps_call_count_and_argument_bytes() {
    let mut l = limits(1_000);
    l.max_tool_calls_per_turn = 2;
    l.max_tool_argument_bytes = 5;
    let mut truncated = call(2, None, "{}");
    truncated.arguments_truncated = true;
    let calls = [
        call(0, Some(""), "\u{e9}\u{e9}\u{e9}"), // 6 bytes -> cut to 4 (char boundary)
        call(1, Some("c1"), "{}"),
        truncated,
    ];
    let t = assistant_tool_turn("", &calls, &l, 3);
    assert_eq!(t.dropped_calls, 1);
    assert_eq!(t.truncated_arguments, 1);
    assert_eq!(t.calls().len(), 2);
    assert_eq!(t.calls()[0].id, "call_3_0", "empty id is replaced");
    assert_eq!(t.calls()[0].arguments, "\u{e9}\u{e9}");
    assert_eq!(t.calls()[1].id, "c1");
}

#[test]
fn truncate_respects_char_boundaries() {
    let mut s = "a\u{1F600}b".to_string(); // 1 + 4 + 1 bytes
    assert!(truncate_on_char_boundary(&mut s, 3));
    assert_eq!(s, "a");
    let mut short = "abc".to_string();
    assert!(!truncate_on_char_boundary(&mut short, 3));
}

#[test]
fn seeding_requires_a_json_object_with_the_profile_conversation_array() {
    let l = limits(10);
    assert_eq!(
        ConversationState::seed(LlmProfile::OpenaiChat, l, b"not json").unwrap_err(),
        ConversationError::NotJsonObject
    );
    assert_eq!(
        ConversationState::seed_value(LlmProfile::AnthropicMessages, l, json!({ "input": [] }))
            .unwrap_err(),
        ConversationError::MissingMessages { field: "messages" }
    );
    let st = ConversationState::seed(
        LlmProfile::OpenaiChat,
        l,
        br#"{"model":"m","messages":[{"role":"user","content":"abcd"}]}"#,
    )
    .unwrap();
    assert_eq!(st.prompt_chars(), 4);
    assert_eq!(st.context_tokens(), 1);
    assert_eq!(st.request_body()["model"], "m");
}
