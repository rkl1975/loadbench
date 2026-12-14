use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode};

use super::super::sse::{SseEvent, SseObserver};
use super::*;

fn run(
    profile: LlmProfile,
    custom: Option<&LlmCustomPaths>,
    frames: &[(&str, &str)],
) -> LlmAccumulator {
    let spec = LlmStreamSpec::new(profile, custom).unwrap();
    let mut dec = spec.decoder();
    let mut acc = LlmAccumulator::new();
    let t0 = Instant::now();
    for (i, (name, data)) in frames.iter().enumerate() {
        let mut out = Vec::new();
        let ok = dec.decode((!name.is_empty()).then_some(*name), data, &mut out);
        acc.note_event(ok);
        for ev in out {
            acc.apply(ev, t0 + Duration::from_millis(i as u64));
        }
    }
    acc
}

#[test]
fn estimator_is_ceil_chars_over_four() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("a"), 1);
    assert_eq!(estimate_tokens("abcd"), 1);
    assert_eq!(estimate_tokens("abcde"), 2);
    // Counts unicode scalar values, not bytes.
    assert_eq!(estimate_tokens("\u{1F600}\u{1F600}\u{1F600}\u{1F600}"), 1);
    assert_eq!(estimate_tokens_from_chars(0), 0);
    assert_eq!(estimate_tokens_from_chars(9), 3);
}

#[test]
fn openai_chat_content_reasoning_tools_usage() {
    let frames = [
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"reasoning_content":"Let me think."},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"content":"Hel"},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"get_weather","arguments":""}}]},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":"}}]},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"Paris\"}"}}]},"finish_reason":null}]}"#,
        ),
        (
            "",
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        ),
        (
            "",
            r#"{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":12,"total_tokens":32,"prompt_tokens_details":{"cached_tokens":8},"completion_tokens_details":{"reasoning_tokens":5}}}"#,
        ),
        ("", "[DONE]"),
    ];
    let acc = run(LlmProfile::OpenaiChat, None, &frames);
    assert_eq!(acc.content(), "Hello");
    assert_eq!(acc.finish_reason(), Some("tool_calls"));
    let calls = acc.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].id.as_deref(), Some("call_a"));
    assert_eq!(calls[0].name, "get_weather");
    assert_eq!(calls[0].arguments, r#"{"city":"Paris"}"#);
    let u = acc.usage();
    assert_eq!(u.prompt_tokens, Some(20));
    assert_eq!(u.completion_tokens, Some(12));
    assert_eq!(u.cached_tokens, Some(8));
    assert_eq!(u.reasoning_tokens, Some(5));
    assert_eq!(acc.output_tokens(), (12, TokenSource::Server));
    assert_eq!(acc.malformed_events(), 0);
    // reasoning + 2 content + 3 tool call fragments with payload (name, 2 args).
    assert_eq!(acc.arrivals().len(), 1 + 2 + 3);
    assert_eq!(acc.arrivals()[0].kind, TokenEventKind::Reasoning);
}

#[test]
fn openai_chat_alt_reasoning_field_and_no_usage_falls_back_to_estimate() {
    let frames = [
        ("", r#"{"choices":[{"delta":{"reasoning":"abcd"}}]}"#),
        (
            "",
            r#"{"choices":[{"delta":{"content":"efgh"},"finish_reason":"length"}]}"#,
        ),
    ];
    let acc = run(LlmProfile::OpenaiChat, None, &frames);
    assert_eq!(acc.finish_reason(), Some("length"));
    assert_eq!(acc.emitted_chars(), 8);
    assert_eq!(acc.output_tokens(), (2, TokenSource::Estimated));
}

#[test]
fn malformed_json_is_counted_not_fatal() {
    let acc = run(
        LlmProfile::OpenaiChat,
        None,
        &[
            ("", "{not json"),
            ("", r#"{"choices":[{"delta":{"content":"x"}}]}"#),
        ],
    );
    assert_eq!(acc.malformed_events(), 1);
    assert_eq!(acc.events_decoded(), 1);
    assert_eq!(acc.content(), "x");
}

#[test]
fn openai_responses_events() {
    let frames = [
        (
            "response.created",
            r#"{"type":"response.created","response":{"id":"resp_1"}}"#,
        ),
        (
            "response.reasoning_summary_text.delta",
            r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"Thinking"}"#,
        ),
        (
            "response.output_text.delta",
            r#"{"type":"response.output_text.delta","output_index":1,"delta":"Hi "}"#,
        ),
        (
            "response.output_text.delta",
            r#"{"type":"response.output_text.delta","output_index":1,"delta":"there"}"#,
        ),
        (
            "response.output_item.added",
            r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","id":"fc_1","call_id":"call_z","name":"lookup","arguments":""}}"#,
        ),
        (
            "response.function_call_arguments.delta",
            r#"{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"q\":1}"}"#,
        ),
        (
            "response.completed",
            r#"{"type":"response.completed","response":{"status":"completed","output":[{"type":"function_call"}],"usage":{"input_tokens":30,"output_tokens":14,"input_tokens_details":{"cached_tokens":10},"output_tokens_details":{"reasoning_tokens":6}}}}"#,
        ),
    ];
    let acc = run(LlmProfile::OpenaiResponses, None, &frames);
    assert_eq!(acc.content(), "Hi there");
    assert_eq!(acc.finish_reason(), Some("tool_calls"));
    let calls = acc.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].id.as_deref(), Some("call_z"));
    assert_eq!(calls[0].name, "lookup");
    assert_eq!(calls[0].arguments, r#"{"q":1}"#);
    assert_eq!(
        *acc.usage(),
        LlmUsage {
            prompt_tokens: Some(30),
            completion_tokens: Some(14),
            cached_tokens: Some(10),
            reasoning_tokens: Some(6)
        }
    );
    assert!(
        acc.arrivals()
            .iter()
            .any(|a| a.kind == TokenEventKind::Reasoning)
    );
}

#[test]
fn openai_responses_incomplete_maps_to_length() {
    let acc = run(
        LlmProfile::OpenaiResponses,
        None,
        &[(
            "",
            r#"{"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":9}}}"#,
        )],
    );
    assert_eq!(acc.finish_reason(), Some("length"));
    assert_eq!(acc.usage().completion_tokens, Some(9));
}

#[test]
fn anthropic_messages_events() {
    let frames = [
        (
            "message_start",
            r#"{"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":25,"cache_read_input_tokens":100,"cache_creation_input_tokens":5,"output_tokens":1}}}"#,
        ),
        (
            "content_block_start",
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
        ),
        (
            "content_block_delta",
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Hmm."}}"#,
        ),
        (
            "content_block_delta",
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}"#,
        ),
        (
            "content_block_start",
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
        ),
        (
            "content_block_delta",
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Sure"}}"#,
        ),
        (
            "content_block_start",
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"calc","input":{}}}"#,
        ),
        (
            "content_block_delta",
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"x\":"}}"#,
        ),
        (
            "content_block_delta",
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"2}"}}"#,
        ),
        (
            "message_delta",
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}"#,
        ),
        ("message_stop", r#"{"type":"message_stop"}"#),
        ("ping", r#"{"type":"ping"}"#),
    ];
    let acc = run(LlmProfile::AnthropicMessages, None, &frames);
    assert_eq!(acc.content(), "Sure");
    assert_eq!(acc.finish_reason(), Some("tool_calls"));
    let calls = acc.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].index, 2);
    assert_eq!(calls[0].id.as_deref(), Some("toolu_1"));
    assert_eq!(calls[0].name, "calc");
    assert_eq!(calls[0].arguments, r#"{"x":2}"#);
    let u = acc.usage();
    assert_eq!(u.prompt_tokens, Some(130));
    assert_eq!(u.cached_tokens, Some(100));
    assert_eq!(u.completion_tokens, Some(42));
    assert_eq!(u.reasoning_tokens, None);
}

#[test]
fn anthropic_end_turn_and_max_tokens_normalise() {
    for (raw, want) in [
        ("end_turn", "stop"),
        ("max_tokens", "length"),
        ("stop_sequence", "stop"),
    ] {
        let acc = run(
            LlmProfile::AnthropicMessages,
            None,
            &[(
                "",
                &format!(
                    r#"{{"type":"message_delta","delta":{{"stop_reason":"{raw}"}},"usage":{{"output_tokens":1}}}}"#
                ),
            )],
        );
        assert_eq!(acc.finish_reason(), Some(want));
    }
}

#[test]
fn gemini_sse_events() {
    let frames = [
        (
            "",
            r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Pondering","thought":true}]},"index":0}]}"#,
        ),
        (
            "",
            r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Answer "}]},"index":0}]}"#,
        ),
        (
            "",
            r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"here"},{"functionCall":{"name":"search","args":{"q":"rust"}}}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10,"cachedContentTokenCount":20,"thoughtsTokenCount":7,"totalTokenCount":67}}"#,
        ),
    ];
    let acc = run(LlmProfile::GeminiSse, None, &frames);
    assert_eq!(acc.content(), "Answer here");
    let calls = acc.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].name, "search");
    assert_eq!(calls[0].arguments, r#"{"q":"rust"}"#);
    assert_eq!(acc.finish_reason(), Some("tool_calls"));
    let u = acc.usage();
    assert_eq!(u.prompt_tokens, Some(50));
    assert_eq!(u.completion_tokens, Some(17));
    assert_eq!(u.cached_tokens, Some(20));
    assert_eq!(u.reasoning_tokens, Some(7));
}

#[test]
fn gemini_plain_stop_and_safety() {
    let acc = run(
        LlmProfile::GeminiSse,
        None,
        &[(
            "",
            r#"{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}]}"#,
        )],
    );
    assert_eq!(acc.finish_reason(), Some("stop"));
    let acc = run(
        LlmProfile::GeminiSse,
        None,
        &[("", r#"{"candidates":[{"finishReason":"SAFETY"}]}"#)],
    );
    assert_eq!(acc.finish_reason(), Some("content_filter"));
    let acc = run(
        LlmProfile::GeminiSse,
        None,
        &[("", r#"{"candidates":[{"finishReason":"MAX_TOKENS"}]}"#)],
    );
    assert_eq!(acc.finish_reason(), Some("length"));
}

#[test]
fn custom_sse_jsonpath() {
    let cfg = LlmCustomPaths {
        content: Some("$.token.text".into()),
        reasoning: Some("$.thought".into()),
        finish_reason: Some("$.done_reason".into()),
        prompt_tokens: Some("$.stats.in".into()),
        completion_tokens: Some("$.stats.out".into()),
        cached_tokens: Some("$.stats.cached".into()),
        reasoning_tokens: Some("$.stats.think".into()),
    };
    let frames = [
        ("", r#"{"thought":"hm"}"#),
        ("", r#"{"token":{"text":"abc"}}"#),
        ("", r#"{"token":{"text":"def"}}"#),
        (
            "",
            r#"{"done_reason":"end_turn","stats":{"in":7,"out":6,"cached":2,"think":1}}"#,
        ),
    ];
    let acc = run(LlmProfile::CustomSse, Some(&cfg), &frames);
    assert_eq!(acc.content(), "abcdef");
    assert_eq!(acc.finish_reason(), Some("stop"));
    assert_eq!(
        *acc.usage(),
        LlmUsage {
            prompt_tokens: Some(7),
            completion_tokens: Some(6),
            cached_tokens: Some(2),
            reasoning_tokens: Some(1)
        }
    );
}

#[test]
fn custom_sse_requires_valid_paths() {
    assert_eq!(
        LlmStreamSpec::new(LlmProfile::CustomSse, None).unwrap_err(),
        LlmDecodeError::MissingCustomPaths
    );
    let bad = LlmCustomPaths {
        content: Some("not a path".into()),
        ..LlmCustomPaths::default()
    };
    assert!(matches!(
        LlmStreamSpec::new(LlmProfile::CustomSse, Some(&bad)),
        Err(LlmDecodeError::InvalidJsonPath {
            field: "content",
            ..
        })
    ));
}

/// Review round 2, finding 7: the server-controlled tool-call `id` is capped too.
#[test]
fn tool_call_id_is_capped_and_marks_the_call_invalid() {
    let mut acc = LlmAccumulator::new();
    acc.apply(
        LlmEvent::ToolCall(ToolCallDelta {
            index: 0,
            id: Some("\u{00e9}".repeat(MAX_TOOL_CALL_ID_BYTES)),
            name: Some("get_weather".into()),
            arguments: "{}".into(),
        }),
        Instant::now(),
    );
    let calls = acc.tool_calls();
    let id = calls[0].id.as_deref().unwrap();
    assert!(id.len() <= MAX_TOOL_CALL_ID_BYTES && id.len() > MAX_TOOL_CALL_ID_BYTES - 2);
    assert!(calls[0].arguments_truncated);
    let mut ok = LlmAccumulator::new();
    ok.apply(
        LlmEvent::ToolCall(ToolCallDelta {
            index: 0,
            id: Some("call_1".into()),
            name: Some("get_weather".into()),
            arguments: "{}".into(),
        }),
        Instant::now(),
    );
    let calls = ok.tool_calls();
    assert_eq!(calls[0].id.as_deref(), Some("call_1"));
    assert!(!calls[0].arguments_truncated);
}

/// Review round 1, finding 9: streamed name deltas are capped like arguments.
#[test]
fn tool_name_is_capped_and_marks_the_call_invalid() {
    let mut acc = LlmAccumulator::new();
    let t = Instant::now();
    for _ in 0..1_000 {
        acc.apply(
            LlmEvent::ToolCall(ToolCallDelta {
                index: 0,
                id: None,
                name: Some("\u{00e9}abc".into()), // 5 bytes per delta
                arguments: String::new(),
            }),
            t,
        );
    }
    let calls = acc.tool_calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].name.len() <= MAX_TOOL_NAME_BYTES);
    assert!(calls[0].name.len() > MAX_TOOL_NAME_BYTES - 5);
    assert!(
        calls[0].arguments_truncated,
        "oversized name marks the call"
    );
    assert!(!crate::protocols::llm_tools::tool_call_is_valid(
        None, &calls[0]
    ));
    // A normal name is untouched.
    let mut ok = LlmAccumulator::new();
    ok.apply(
        LlmEvent::ToolCall(ToolCallDelta {
            index: 0,
            id: None,
            name: Some("get_weather".into()),
            arguments: "{}".into(),
        }),
        t,
    );
    let calls = ok.tool_calls();
    assert_eq!(calls[0].name, "get_weather");
    assert!(!calls[0].arguments_truncated);
}

#[test]
fn tool_argument_cap_truncates_on_char_boundary() {
    let mut acc = LlmAccumulator::new();
    let t = Instant::now();
    let big = "\u{00e9}".repeat(MAX_TOOL_ARGUMENT_BYTES); // 2 bytes each
    acc.apply(
        LlmEvent::ToolCall(ToolCallDelta {
            index: 0,
            id: None,
            name: Some("f".into()),
            arguments: big,
        }),
        t,
    );
    let calls = acc.tool_calls();
    assert!(calls[0].arguments_truncated);
    assert!(calls[0].arguments.len() <= MAX_TOOL_ARGUMENT_BYTES);
}

#[test]
fn outcome_ttft_uses_first_arrival() {
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let mut obs = LlmObserver::new(&spec);
    let t0 = Instant::now();
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
    obs.on_event(&SseEvent {
        event: None,
        data: bytes::Bytes::from_static(br#"{"choices":[{"delta":{"content":"hi"}}]}"#),
        id: None,
        retry_ms: None,
        arrival: t0 + Duration::from_millis(40),
    });
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
    assert_eq!(out.ttft(), Some(Duration::from_millis(40)));
    assert_eq!(out.status, Some(200));
    assert!(out.headers_received && !out.aborted && !out.timed_out && !out.rate_limited);
    assert_eq!(out.estimated_output_tokens, 1);
}

#[test]
fn non_success_status_events_are_not_decoded_and_429_flagged() {
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let mut obs = LlmObserver::new(&spec);
    let t0 = Instant::now();
    let mut h = HeaderMap::new();
    h.insert(http::header::RETRY_AFTER, "2".parse().unwrap());
    obs.on_headers(StatusCode::TOO_MANY_REQUESTS, &h, t0);
    obs.on_event(&SseEvent {
        event: None,
        data: bytes::Bytes::from_static(br#"{"choices":[{"delta":{"content":"hi"}}]}"#),
        id: None,
        retry_ms: None,
        arrival: t0,
    });
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
    assert!(out.rate_limited);
    assert_eq!(out.retry_after, Some(Duration::from_secs(2)));
    assert_eq!(out.emitted_chars, 0);
}

#[test]
fn aborted_and_timed_out_flags() {
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let mut obs = LlmObserver::new(&spec);
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), Instant::now());
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
    assert!(out.aborted && !out.timed_out);
    let obs = LlmObserver::new(&spec);
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
    assert!(!out.aborted && !out.headers_received);
    let obs = LlmObserver::new(&spec);
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::TimedOut);
    assert!(out.timed_out && !out.cancelled);
    let mut obs = LlmObserver::new(&spec);
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), Instant::now());
    let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Cancelled);
    assert!(out.cancelled && out.aborted && !out.timed_out);
}

fn ev(data: &'static [u8], at: Instant) -> SseEvent {
    SseEvent {
        event: None,
        data: bytes::Bytes::from_static(data),
        id: None,
        retry_ms: None,
        arrival: at,
    }
}

#[test]
fn outcome_timings_ttft_itl_tpot_from_arrivals() {
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let mut obs = LlmObserver::new(&spec);
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
    // A tool-call delta first: it is a token arrival (ITL) but not the TTFT event.
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{}"}}]}}]}"#,
        t0 + ms(30),
    ));
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"content":"ab"}}]}"#,
        t0 + ms(50),
    ));
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"content":"cd"}}]}"#,
        t0 + ms(70),
    ));
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"content":"ef"},"finish_reason":"stop"}]}"#,
        t0 + ms(100),
    ));
    obs.on_event(&ev(
        br#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":6}}"#,
        t0 + ms(105),
    ));
    obs.on_stream_end(t0 + ms(110));
    let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
    let t = out.timings();
    assert_eq!(t.ttft, Some(ms(50)));
    assert_eq!(t.itl, vec![ms(20), ms(20), ms(30)]);
    assert_eq!(t.e2e, Some(ms(110)));
    // (110 - 50) / (6 - 1) = 12 ms
    assert_eq!(t.tpot, Some(ms(12)));
    assert_eq!(out.input_tokens(), (7, TokenSource::Server));
    assert_eq!((out.tool_calls.len(), out.tool_calls_valid), (1, 1));

    // The same stream ending in failure has no e2e and therefore no TPOT.
    let failed = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
    assert_eq!(failed.response_end, None);
    assert_eq!(failed.timings().tpot, None);
    assert_eq!(failed.timings().ttft, Some(ms(50)));
}

#[test]
fn tpot_is_omitted_for_single_output_token_and_input_estimate_falls_back() {
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let mut obs = LlmObserver::new(&spec);
    obs.set_request_body(br#"{"model":"m"}"#); // 13 chars -> ceil(13/4) = 4
    let t0 = Instant::now();
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"content":"hi"}}]}"#,
        t0 + Duration::from_millis(5),
    ));
    obs.on_stream_end(t0 + Duration::from_millis(9));
    let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
    assert_eq!(out.output_tokens(), (1, TokenSource::Estimated));
    let t = out.timings();
    assert_eq!(t.tpot, None, "output_tokens <= 1 has no TPOT");
    assert_eq!(t.e2e, Some(Duration::from_millis(9)));
    assert!(t.itl.is_empty());
    assert_eq!(out.input_tokens(), (4, TokenSource::Estimated));
}

#[test]
fn tool_calls_are_validated_against_spec_tool_schemas() {
    let tools = super::super::llm_tools::ToolSchemaSet::from_request_tools(&serde_json::json!({
        "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {
            "type": "object", "required": ["city"],
            "properties": {"city": {"type": "string"}}}}}]
    }))
    .unwrap();
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
        .unwrap()
        .with_tools(tools);
    assert!(spec.tools().is_some());
    let mut obs = LlmObserver::new(&spec);
    let t0 = Instant::now();
    obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
    obs.on_event(&ev(
        br#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"get_weather","arguments":"{\"city\":\"Oslo\"}"}},{"index":1,"id":"b","function":{"name":"get_weather","arguments":"{\"town\":1}"}}]}}]}"#,
        t0,
    ));
    let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
    assert_eq!((out.tool_calls.len(), out.tool_calls_valid), (2, 1));
    assert!(
        LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
            .unwrap()
            .with_tools(super::super::llm_tools::ToolSchemaSet::new())
            .tools()
            .is_none()
    );
}
