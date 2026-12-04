//! Post-parse `${ENV_VAR}` interpolation and typed scalar coercion.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Number, Value};

use super::types::parse_duration;
use super::{ConfigError, SourceSpan};

/// Options controlling post-parse environment variable resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnvOptions {
    /// When `true`, unresolved `${ENV_VAR}` placeholders are preserved instead of failing validation.
    pub allow_unresolved_env: bool,
}

/// Abstraction over environment variable lookup (enables deterministic unit testing).
pub trait EnvLookup {
    fn get(&self, name: &str) -> Option<String>;
}

/// Default [`EnvLookup`] backed by `std::env::var`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvLookup for ProcessEnv {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl EnvLookup for HashMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

impl EnvLookup for std::collections::BTreeMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

/// A single environment interpolation or scalar coercion failure.
///
/// Note: Resolved environment variable values are intentionally omitted from all fields
/// and display messages so secrets are never echoed in validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvViolation {
    pub instance_path: String,
    pub span: Option<SourceSpan>,
    pub var_name: String,
    pub message: String,
}

/// Result of post-parse `${ENV_VAR}` resolution and scalar coercion.
#[derive(Debug, Clone)]
pub struct ResolvedEnvResult {
    pub value: Value,
    pub has_unresolved: bool,
    /// Resolved values collected for error-message redaction (never logged directly).
    pub resolved_secrets: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarCoercionKind {
    Integer,
    Number,
    Boolean,
    Duration,
    StringOnly,
}

/// Resolve `${ENV_VAR}` placeholders in `value` and coerce whole-scalar typed fields.
///
/// Whole-scalar placeholders (`"${VAR}"`) in numeric, boolean, and duration schema positions
/// are coerced to their target JSON types. Partial interpolations (`"Bearer ${TOKEN}"`) remain
/// strings. Resolved values are never echoed in returned errors.
pub fn resolve_and_coerce(
    value: &Value,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ResolvedEnvResult, ConfigError> {
    let mut out = value.clone();
    let mut violations = Vec::new();
    let mut has_unresolved = false;
    let mut resolved_set = BTreeSet::new();

    walk_and_resolve(
        &mut out,
        "",
        spans,
        env,
        options,
        &mut violations,
        &mut has_unresolved,
        &mut resolved_set,
    );

    if !violations.is_empty() {
        return Err(ConfigError::EnvResolution(violations));
    }

    Ok(ResolvedEnvResult {
        value: out,
        has_unresolved,
        resolved_secrets: resolved_set.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_and_resolve(
    node: &mut Value,
    pointer: &str,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
    violations: &mut Vec<EnvViolation>,
    has_unresolved: &mut bool,
    resolved_set: &mut BTreeSet<String>,
) {
    match node {
        Value::String(s) => {
            let kind = coercion_kind_for_pointer(pointer);
            if let Some(var_name) = exact_env_placeholder(s) {
                match env.get(var_name) {
                    Some(raw_val) => {
                        if !raw_val.is_empty() {
                            resolved_set.insert(raw_val.clone());
                        }
                        match coerce_scalar(kind, &raw_val, var_name, pointer, spans) {
                            Ok(coerced) => *node = coerced,
                            Err(v) => violations.push(v),
                        }
                    }
                    None if options.allow_unresolved_env => {
                        *has_unresolved = true;
                    }
                    None => {
                        violations.push(EnvViolation {
                            instance_path: pointer.to_string(),
                            span: spans.get(pointer).copied(),
                            var_name: var_name.to_string(),
                            message: format!("unresolved environment variable '${{{var_name}}}'"),
                        });
                    }
                }
                return;
            }

            if s.contains("${") {
                match interpolate_string(s, pointer, spans, env, options, resolved_set) {
                    Ok((interpolated, saw_unresolved)) => {
                        if saw_unresolved {
                            *has_unresolved = true;
                        }
                        *s = interpolated;
                    }
                    Err(mut errs) => violations.append(&mut errs),
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                walk_and_resolve(
                    item,
                    &child_ptr,
                    spans,
                    env,
                    options,
                    violations,
                    has_unresolved,
                    resolved_set,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(k));
                walk_and_resolve(
                    v,
                    &child_ptr,
                    spans,
                    env,
                    options,
                    violations,
                    has_unresolved,
                    resolved_set,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn escape_json_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

/// If `raw` is strictly `${VAR_NAME}` matching `[A-Z_][A-Z0-9_]*`, return `Some("VAR_NAME")`.
fn exact_env_placeholder(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("${")?.strip_suffix('}')?;
    if is_valid_env_name(inner) {
        Some(inner)
    } else {
        None
    }
}

fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn interpolate_string(
    raw: &str,
    pointer: &str,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
    resolved_set: &mut BTreeSet<String>,
) -> Result<(String, bool), Vec<EnvViolation>> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut saw_unresolved = false;
    let mut errors = Vec::new();

    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 2..];
        if let Some(end) = after_prefix.find('}') {
            let candidate = &after_prefix[..end];
            if is_valid_env_name(candidate) {
                match env.get(candidate) {
                    Some(val) => {
                        if !val.is_empty() {
                            resolved_set.insert(val.clone());
                        }
                        out.push_str(&val);
                    }
                    None if options.allow_unresolved_env => {
                        saw_unresolved = true;
                        out.push_str("${");
                        out.push_str(candidate);
                        out.push('}');
                    }
                    None => {
                        errors.push(EnvViolation {
                            instance_path: pointer.to_string(),
                            span: spans.get(pointer).copied(),
                            var_name: candidate.to_string(),
                            message: format!("unresolved environment variable '${{{candidate}}}'"),
                        });
                    }
                }
                rest = &after_prefix[end + 1..];
                continue;
            }
        }
        // Not a valid ${ENV_VAR} placeholder; preserve literal "${" and advance.
        out.push_str("${");
        rest = after_prefix;
    }
    out.push_str(rest);

    if errors.is_empty() {
        Ok((out, saw_unresolved))
    } else {
        Err(errors)
    }
}

fn coerce_scalar(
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

fn coercion_kind_for_pointer(pointer: &str) -> ScalarCoercionKind {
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

/// Redact any resolved environment variable values from an error message.
pub(crate) fn redact_resolved_values(message: &str, resolved_values: &[String]) -> String {
    let mut sanitized = message.to_string();
    // Replace longest values first so substrings don't leave partial fragments.
    let mut sorted: Vec<&str> = resolved_values
        .iter()
        .map(String::as_str)
        .filter(|v| v.len() >= 3)
        .collect();
    sorted.sort_by_key(|v| std::cmp::Reverse(v.len()));
    for secret in sorted {
        if sanitized.contains(secret) {
            sanitized = sanitized.replace(secret, "<redacted>");
        }
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llm_cost_pointers_coerce_to_numbers() {
        assert_eq!(
            coercion_kind_for_pointer("/safety/max_estimated_cost_usd"),
            ScalarCoercionKind::Number
        );
        for field in [
            "input_per_1m",
            "output_per_1m",
            "cached_per_1m",
            "reasoning_per_1m",
        ] {
            assert_eq!(
                coercion_kind_for_pointer(&format!("/pricing/test-model/{field}")),
                ScalarCoercionKind::Number,
                "{field}"
            );
        }
        assert_eq!(
            coercion_kind_for_pointer("/pricing/test-model/bogus"),
            ScalarCoercionKind::StringOnly
        );
    }

    #[test]
    fn v04_pointers_resolve_expected_coercion_kinds_and_preserve_header_keys() {
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/prometheus_remote_write/timeout"),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/prometheus_remote_write/interval"),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/otlp/timeout"),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/otlp/interval"),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer("/hooks/max_operations"),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer("/grpc/reflection"),
            ScalarCoercionKind::Boolean
        );

        for prefix in [
            "/scenarios/0/steps/0",
            "/setup/0",
            "/teardown/0",
            "/auth/step",
        ] {
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/hooks/max_operations")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/grpc/calls_per_connection")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/ws/frames")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/ws/ping_interval")),
                ScalarCoercionKind::Duration
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/ws/send_interval")),
                ScalarCoercionKind::Duration
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/sse/max_events")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/sse/collect_events")),
                ScalarCoercionKind::Boolean
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/checks/0/grpc_status")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/checks/0/min_events")),
                ScalarCoercionKind::Integer
            );
            assert_eq!(
                coercion_kind_for_pointer(&format!("{prefix}/checks/0/max_events")),
                ScalarCoercionKind::Integer
            );
        }

        // Map keys named like typed sibling fields must stay StringOnly.
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/prometheus_remote_write/headers/timeout"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/telemetry/otlp/headers/interval"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/scenarios/0/steps/0/grpc/metadata/calls_per_connection"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/scenarios/0/steps/0/ws/headers/ping_interval"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/scenarios/0/steps/0/sse/headers/max_events"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/scenarios/0/steps/0/sse/headers/collect_events"),
            ScalarCoercionKind::StringOnly
        );
    }

    #[test]
    fn resolve_and_coerce_rejects_invalid_v04_scalars_without_echoing_secrets() {
        let doc = serde_json::json!({
            "grpc": { "reflection": "${GRPC_REFL}" },
            "telemetry": {
                "otlp": {
                    "endpoint": "https://otel.example.com/v1/metrics",
                    "timeout": "${OTLP_TIMEOUT}"
                }
            }
        });
        let spans = HashMap::new();
        let bad_bool = HashMap::from([
            ("GRPC_REFL".to_string(), "yes-secret-flag".to_string()),
            ("OTLP_TIMEOUT".to_string(), "10s".to_string()),
        ]);
        let err = resolve_and_coerce(&doc, &spans, &bad_bool, EnvOptions::default())
            .expect_err("non-boolean reflection env must fail");
        let rendered = format!("{err:?}");
        assert!(!rendered.contains("yes-secret-flag"));

        let bad_dur = HashMap::from([
            ("GRPC_REFL".to_string(), "true".to_string()),
            ("OTLP_TIMEOUT".to_string(), "invalid-secret-dur".to_string()),
        ]);
        let err2 = resolve_and_coerce(&doc, &spans, &bad_dur, EnvOptions::default())
            .expect_err("non-duration timeout env must fail");
        let rendered2 = format!("{err2:?}");
        assert!(!rendered2.contains("invalid-secret-dur"));
    }

    #[test]
    fn replay_pointers_resolve_expected_coercion_kinds_and_redact_invalid_secrets() {
        assert_eq!(
            coercion_kind_for_pointer("/replay/speed"),
            ScalarCoercionKind::Number
        );
        assert_eq!(
            coercion_kind_for_pointer("/replay/allow_mutations"),
            ScalarCoercionKind::Boolean
        );
        assert_eq!(
            coercion_kind_for_pointer("/replay/preserve_auth"),
            ScalarCoercionKind::Boolean
        );
        assert_eq!(
            coercion_kind_for_pointer("/replay/replay_recorded_hosts"),
            ScalarCoercionKind::Boolean
        );
        assert_eq!(
            coercion_kind_for_pointer("/replay/source"),
            ScalarCoercionKind::StringOnly
        );
        assert_eq!(
            coercion_kind_for_pointer("/replay/format"),
            ScalarCoercionKind::StringOnly
        );

        let doc = serde_json::json!({
            "replay": {
                "source": "./trace.har",
                "speed": "${REPLAY_SPEED}",
                "allow_mutations": "${ALLOW_MUT}",
                "preserve_auth": "${PRESERVE_AUTH}",
                "replay_recorded_hosts": "${REPLAY_HOSTS}"
            }
        });
        let spans = HashMap::new();

        let valid = HashMap::from([
            ("REPLAY_SPEED".to_string(), "2.5".to_string()),
            ("ALLOW_MUT".to_string(), "true".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "true".to_string()),
        ]);
        let coerced = resolve_and_coerce(&doc, &spans, &valid, EnvOptions::default())
            .expect("valid replay env scalars must coerce");
        assert_eq!(coerced.value["replay"]["speed"], serde_json::json!(2.5));
        assert_eq!(
            coerced.value["replay"]["allow_mutations"],
            serde_json::json!(true)
        );
        assert_eq!(
            coerced.value["replay"]["preserve_auth"],
            serde_json::json!(false)
        );
        assert_eq!(
            coerced.value["replay"]["replay_recorded_hosts"],
            serde_json::json!(true)
        );

        let bad_speed = HashMap::from([
            ("REPLAY_SPEED".to_string(), "bad-speed-secret".to_string()),
            ("ALLOW_MUT".to_string(), "false".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "false".to_string()),
        ]);
        let err = resolve_and_coerce(&doc, &spans, &bad_speed, EnvOptions::default())
            .expect_err("non-numeric replay.speed env must fail");
        assert!(!format!("{err:?}").contains("bad-speed-secret"));

        let non_finite_speed = HashMap::from([
            ("REPLAY_SPEED".to_string(), "NaN".to_string()),
            ("ALLOW_MUT".to_string(), "false".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "false".to_string()),
        ]);
        assert!(
            resolve_and_coerce(&doc, &spans, &non_finite_speed, EnvOptions::default()).is_err()
        );

        let bad_bool = HashMap::from([
            ("REPLAY_SPEED".to_string(), "1.0".to_string()),
            ("ALLOW_MUT".to_string(), "yes-bool-secret".to_string()),
            ("PRESERVE_AUTH".to_string(), "false".to_string()),
            ("REPLAY_HOSTS".to_string(), "false".to_string()),
        ]);
        let err2 = resolve_and_coerce(&doc, &spans, &bad_bool, EnvOptions::default())
            .expect_err("non-boolean replay.allow_mutations env must fail");
        assert!(!format!("{err2:?}").contains("yes-bool-secret"));
    }
}
