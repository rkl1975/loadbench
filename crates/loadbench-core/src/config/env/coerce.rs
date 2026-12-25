//! Pointer-based scalar coercion rules for resolved `${ENV_VAR}` values.

use std::collections::HashMap;

use serde_json::{Number, Value};

use super::super::SourceSpan;
use super::super::types::parse_duration;
use super::lookup::EnvViolation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScalarCoercionKind {
    Integer,
    Number,
    Boolean,
    Duration,
    StringOnly,
}

pub(super) fn coerce_scalar(
    kind: ScalarCoercionKind,
    raw_val: &str,
    var_name: &str,
    pointer: &str,
    spans: &HashMap<String, SourceSpan>,
) -> Result<Value, EnvViolation> {
    let span = spans.get(pointer).copied();
    match kind {
        ScalarCoercionKind::Integer => {
            let parsed = raw_val.parse::<i64>().map_err(|_| EnvViolation {
                instance_path: pointer.to_string(),
                span,
                var_name: var_name.to_string(),
                message: format!(
                    "failed to coerce environment variable '${{{var_name}}}' to integer"
                ),
            })?;
            Ok(Value::Number(parsed.into()))
        }
        ScalarCoercionKind::Number => {
            let parsed = raw_val.parse::<f64>().map_err(|_| EnvViolation {
                instance_path: pointer.to_string(),
                span,
                var_name: var_name.to_string(),
                message: format!(
                    "failed to coerce environment variable '${{{var_name}}}' to number"
                ),
            })?;
            let num = Number::from_f64(parsed).ok_or_else(|| EnvViolation {
                instance_path: pointer.to_string(),
                span,
                var_name: var_name.to_string(),
                message: format!("environment variable '${{{var_name}}}' is not a finite number"),
            })?;
            Ok(Value::Number(num))
        }
        ScalarCoercionKind::Boolean => match raw_val {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(EnvViolation {
                instance_path: pointer.to_string(),
                span,
                var_name: var_name.to_string(),
                message: format!(
                    "failed to coerce environment variable '${{{var_name}}}' to boolean (expected 'true' or 'false')"
                ),
            }),
        },
        ScalarCoercionKind::Duration => {
            parse_duration(raw_val, pointer).map_err(|_| EnvViolation {
                instance_path: pointer.to_string(),
                span,
                var_name: var_name.to_string(),
                message: format!(
                    "failed to coerce environment variable '${{{var_name}}}' to duration (expected <integer>(ms|s|m|h))"
                ),
            })?;
            Ok(Value::String(raw_val.to_string()))
        }
        ScalarCoercionKind::StringOnly => Ok(Value::String(raw_val.to_string())),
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

pub(super) fn coercion_kind_for_pointer(pointer: &str) -> ScalarCoercionKind {
    let segs: Vec<&str> = pointer.split('/').skip(1).collect();

    if let Some(step_rest) = step_subpath(segs.as_slice()) {
        match step_rest {
            ["hooks", "max_operations"] => return ScalarCoercionKind::Integer,
            ["grpc", "calls_per_connection" | "max_messages"] => {
                return ScalarCoercionKind::Integer;
            }
            ["checks", _, "graphql_no_errors"] => return ScalarCoercionKind::Boolean,
            ["grpc", "send_interval"] => return ScalarCoercionKind::Duration,
            ["ws", "frames" | "max_events"] => return ScalarCoercionKind::Integer,
            ["ws", "ping_interval" | "send_interval"] => return ScalarCoercionKind::Duration,
            ["sse", "max_events"] => return ScalarCoercionKind::Integer,
            ["sse", "collect_events"] => return ScalarCoercionKind::Boolean,
            ["sse", "llm", "max_tokens"] => return ScalarCoercionKind::Integer,
            ["sse", "llm", "temperature"] => return ScalarCoercionKind::Number,
            [
                "sse",
                "agentic_loop",
                "max_turns"
                | "max_context_tokens"
                | "max_tool_calls_per_turn"
                | "max_tool_argument_bytes"
                | "max_tool_result_bytes",
            ] => return ScalarCoercionKind::Integer,
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "seed"] => {
                return ScalarCoercionKind::Integer;
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "mock",
                "is_error",
            ] => {
                return ScalarCoercionKind::Boolean;
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "http" | "grpc" | "mcp",
                "timeout",
            ] => {
                return ScalarCoercionKind::Duration;
            }
            [
                "checks",
                _,
                "grpc_status" | "min_events" | "max_events" | "min_messages" | "max_messages",
            ] => {
                return ScalarCoercionKind::Integer;
            }
            _ => {}
        }
    }

    match segs.as_slice() {
        ["timeouts", "connect" | "tls" | "request" | "graceful_stop"] => {
            ScalarCoercionKind::Duration
        }
        ["safety", "max_rps" | "max_in_flight"] => ScalarCoercionKind::Integer,
        ["safety", "abort_on", "error_rate"] => ScalarCoercionKind::Number,
        ["safety", "max_estimated_cost_usd"] => ScalarCoercionKind::Number,
        [
            "pricing",
            _,
            "input_per_1m" | "output_per_1m" | "cached_per_1m" | "reasoning_per_1m",
        ] => ScalarCoercionKind::Number,
        ["safety", "abort_on", "window"] => ScalarCoercionKind::Duration,
        ["safety", "abort_on", "min_samples"] => ScalarCoercionKind::Integer,
        ["auth", "refresh_interval"] => ScalarCoercionKind::Duration,
        ["auth", "jwt_assertion", "ttl"] => ScalarCoercionKind::Duration,
        ["auth", "mtls_client_rotation", "refresh_interval"] => ScalarCoercionKind::Duration,
        ["grpc", "reflection"] => ScalarCoercionKind::Boolean,
        [
            "telemetry",
            "prometheus_remote_write" | "otlp",
            "timeout" | "interval",
        ] => ScalarCoercionKind::Duration,
        ["hooks", "max_operations"] => ScalarCoercionKind::Integer,
        [
            "phases",
            _,
            "rate" | "start_rate" | "end_rate" | "vus" | "start_vus" | "end_vus" | "max_in_flight",
        ] => ScalarCoercionKind::Integer,
        ["phases", _, "duration"] => ScalarCoercionKind::Duration,
        ["phases", _, "record_metrics"] => ScalarCoercionKind::Boolean,
        ["scenarios", _, "weight"] => ScalarCoercionKind::Integer,
        ["scenarios", _, "retry_on", "max_retries"] => ScalarCoercionKind::Integer,
        ["replay", "speed"] => ScalarCoercionKind::Number,
        [
            "replay",
            "allow_mutations" | "preserve_auth" | "replay_recorded_hosts",
        ] => ScalarCoercionKind::Boolean,
        _ => ScalarCoercionKind::StringOnly,
    }
}
