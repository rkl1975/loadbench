//! Fuzz the M6 LLM streaming path: `SseFramer` (WHATWG SSE framing over arbitrary chunk
//! boundaries) -> `LlmDecoder` (OpenAI chat / responses, Anthropic, Gemini, custom JSONPath)
//! -> `LlmAccumulator` tool-call assembly -> `ToolSchemaSet` validation (M10 #182).
//!
//! Invariants: never panics; no event exceeds the framer cap; once overflowed the framer emits
//! nothing more; assembled tool calls respect the name / argument caps and a truncated call is
//! never valid.
#![no_main]

use std::sync::OnceLock;
use std::time::Instant;

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use loadbench_core::protocols::llm::{
    LlmAccumulator, LlmCustomPaths, LlmProfile, LlmStreamSpec, MAX_TOOL_ARGUMENT_BYTES,
    MAX_TOOL_NAME_BYTES,
};
use loadbench_core::protocols::llm_tools::{ToolSchemaSet, tool_call_is_valid};
use loadbench_core::protocols::sse::SseFramer;

const MAX_EVENT_BYTES: usize = 64 * 1024;
const MAX_EVENTS: usize = 4096;

fn tool_schemas() -> &'static ToolSchemaSet {
    static SET: OnceLock<ToolSchemaSet> = OnceLock::new();
    SET.get_or_init(|| {
        let body = serde_json::json!({
            "tools": [
                {"type": "function", "function": {
                    "name": "get_weather",
                    "parameters": {
                        "type": "object",
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"]
                    }
                }},
                {"type": "function", "function": {"name": "noop"}}
            ]
        });
        ToolSchemaSet::from_request_tools(&body).expect("fixed tool set")
    })
}

fn custom_paths() -> LlmCustomPaths {
    LlmCustomPaths {
        content: Some("$.choices[0].delta.content".to_string()),
        reasoning: Some("$.reasoning".to_string()),
        finish_reason: Some("$.choices[0].finish_reason".to_string()),
        prompt_tokens: Some("$.usage.prompt_tokens".to_string()),
        completion_tokens: Some("$.usage.completion_tokens".to_string()),
        cached_tokens: Some("$.usage.cached".to_string()),
        reasoning_tokens: Some("$.usage.reasoning".to_string()),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let profile = match selector % 5 {
        0 => LlmProfile::OpenaiChat,
        1 => LlmProfile::OpenaiResponses,
        2 => LlmProfile::AnthropicMessages,
        3 => LlmProfile::GeminiSse,
        _ => LlmProfile::CustomSse,
    };
    let custom = custom_paths();
    let spec = LlmStreamSpec::new(profile, Some(&custom)).expect("fixed spec compiles");
    let mut decoder = spec.decoder();
    let mut acc = LlmAccumulator::new();

    // Chunk size 1..=32 from the selector's upper bits exercises boundary-crossing lines.
    let chunk = usize::from(selector >> 3) + 1;
    let mut framer = SseFramer::with_max_event_bytes(MAX_EVENT_BYTES);
    let now = Instant::now();
    let mut events = Vec::new();
    for piece in body.chunks(chunk) {
        let was_overflowed = framer.overflowed();
        let produced = framer.push_chunk(Bytes::copy_from_slice(piece), now);
        if was_overflowed {
            assert!(produced.is_empty(), "framer produced events after overflow");
        }
        events.extend(produced);
        if events.len() > MAX_EVENTS {
            break;
        }
    }
    if let Some(last) = framer.finish(now) {
        events.push(last);
    }

    let mut out = Vec::new();
    for ev in events.into_iter().take(MAX_EVENTS) {
        assert!(ev.data.len() <= MAX_EVENT_BYTES, "SSE event exceeds cap");
        let event_name = ev.event.as_ref().and_then(|e| std::str::from_utf8(e).ok());
        let Ok(text) = std::str::from_utf8(&ev.data) else {
            acc.note_event(false);
            continue;
        };
        out.clear();
        let ok = decoder.decode(event_name, text, &mut out);
        acc.note_event(ok);
        for llm_event in out.drain(..) {
            acc.apply(llm_event, ev.arrival);
        }
    }

    let _ = acc.content();
    let _ = acc.finish_reason();
    let _ = acc.output_tokens();
    for call in acc.tool_calls() {
        assert!(
            call.name.len() <= MAX_TOOL_NAME_BYTES,
            "tool name exceeds cap"
        );
        assert!(
            call.arguments.len() <= MAX_TOOL_ARGUMENT_BYTES,
            "tool arguments exceed cap"
        );
        let valid = tool_call_is_valid(Some(tool_schemas()), &call);
        if call.arguments_truncated {
            assert!(!valid, "a truncated tool call must never be valid");
        }
        let _ = tool_call_is_valid(None, &call);
    }
});
