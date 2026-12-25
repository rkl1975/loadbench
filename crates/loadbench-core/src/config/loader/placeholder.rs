//! Temporary placeholder substitution for semantic validation of unresolved `${ENV_VAR}` specs.

use serde_json::{Number, Value};

use super::super::types::{MAX_AGENTIC_CONTEXT_TOKENS, MAX_TOOL_PAYLOAD_BYTES};
use crate::util::text::escape_json_pointer;

pub(in crate::config) fn normalize_unresolved_placeholders_for_semantics(value: &mut Value) {
    normalize_placeholders_at(value, "");
}

fn normalize_placeholders_at(node: &mut Value, pointer: &str) {
    match node {
        Value::String(s) if s.contains("${") => {
            if let Some(replacement) = placeholder_replacement_for_pointer(pointer) {
                *node = replacement;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                normalize_placeholders_at(item, &child_ptr);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(k));
                normalize_placeholders_at(v, &child_ptr);
            }
        }
        _ => {}
    }
}

fn step_subpath<'a>(segs: &'a [&'a str]) -> Option<&'a [&'a str]> {
    match segs {
        ["scenarios", _, "steps", _, rest @ ..]
        | ["setup", _, rest @ ..]
        | ["teardown", _, rest @ ..]
        | ["auth", "step", rest @ ..] => Some(rest),
        _ => None,
    }
}

fn placeholder_replacement_for_pointer(pointer: &str) -> Option<Value> {
    let segs: Vec<&str> = pointer.split('/').skip(1).collect();

    if let Some(step_rest) = step_subpath(segs.as_slice()) {
        return match step_rest {
            ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
            ["grpc", "calls_per_connection" | "max_messages"] => Some(Value::Number(1u64.into())),
            ["ws", "frames" | "max_events"] => Some(Value::Number(1u64.into())),
            ["sse", "max_events"] => Some(Value::Number(usize::MAX.into())),
            ["sse", "collect_events"] => Some(Value::Bool(true)),
            ["sse", "llm", "max_tokens"] => Some(Value::Number(1u64.into())),
            ["sse", "llm", "temperature"] => Number::from_f64(0.0).map(Value::Number),
            [
                "sse",
                "agentic_loop",
                "max_turns" | "max_tool_calls_per_turn",
            ] => Some(Value::Number(1u64.into())),
            ["sse", "agentic_loop", "max_context_tokens"] => {
                Some(Value::Number(MAX_AGENTIC_CONTEXT_TOKENS.into()))
            }
            [
                "sse",
                "agentic_loop",
                "max_tool_argument_bytes" | "max_tool_result_bytes",
            ] => Some(Value::Number(MAX_TOOL_PAYLOAD_BYTES.into())),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "seed"] => {
                Some(Value::Number(0u64.into()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "mock",
                "is_error",
            ] => Some(Value::Bool(false)),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "latency"] => {
                Some(Value::String("0ms".to_string()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "http" | "grpc" | "mcp",
                "timeout",
            ] => Some(Value::String("1s".to_string())),
            ["checks", _, "graphql_no_errors"] => Some(Value::Bool(true)),
            ["checks", _, "grpc_status"] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "min_events" | "min_messages" | "min_len" | "min_matches",
            ] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "max_events" | "max_messages" | "max_len" | "max_matches",
            ] => Some(Value::Number(usize::MAX.into())),
            _ => None,
        };
    }

    match segs.as_slice() {
        ["safety", "max_rps" | "max_in_flight"] => Some(Value::Number(1u64.into())),
        ["safety", "abort_on", "error_rate"] => Number::from_f64(0.5).map(Value::Number),
        ["safety", "abort_on", "min_samples"] => Some(Value::Number(1u64.into())),
        // M6 cost fields (review round 2): coerced to numbers by `env::coercion_kind_for_pointer`.
        ["safety", "max_estimated_cost_usd"] => Number::from_f64(1.0).map(Value::Number),
        [
            "pricing",
            _,
            "input_per_1m" | "output_per_1m" | "cached_per_1m" | "reasoning_per_1m",
        ] => Number::from_f64(0.0).map(Value::Number),
        ["grpc", "reflection"] => Some(Value::Bool(true)),
        ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
        [
            "phases",
            _,
            "rate" | "start_rate" | "end_rate" | "vus" | "start_vus" | "end_vus" | "max_in_flight",
        ] => Some(Value::Number(1u64.into())),
        ["phases", _, "record_metrics"] => Some(Value::Bool(true)),
        ["scenarios", _, "weight"] => Some(Value::Number(1u64.into())),
        ["scenarios", _, "retry_on", "max_retries"] => Some(Value::Number(1u64.into())),
        ["replay", "speed"] => Number::from_f64(1.0).map(Value::Number),
        [
            "replay",
            "allow_mutations" | "preserve_auth" | "replay_recorded_hosts",
        ] => Some(Value::Bool(false)),
        _ => None,
    }
}
