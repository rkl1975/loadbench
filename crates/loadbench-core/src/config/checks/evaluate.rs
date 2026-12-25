//! Validation and protocol-aware evaluation of [`CheckConfig`].

use serde_json::Value;
use serde_json_path::JsonPath;

use super::super::ConfigError;
use super::super::types::CheckConfig;
use super::jsonpath::{CheckFailure, CompiledJsonPathCheck, compile_jsonpath};

/// Evaluate `graphql_no_errors` against a response body.
///
/// Understands a plain GraphQL response (`errors`), a `graphql-transport-ws` message (`payload`
/// of `next`/`error`), and an array of either (collected stream events).
pub fn evaluate_graphql_no_errors(body: Option<&Value>) -> Result<(), CheckFailure> {
    fn count(value: &Value) -> usize {
        let size = |errors: &Value| match errors {
            Value::Null => 0,
            Value::Array(items) => items.len(),
            _ => 1,
        };
        match value {
            Value::Array(items) => items.iter().map(count).sum(),
            Value::Object(map) if map.get("type").and_then(Value::as_str) == Some("error") => {
                map.get("payload").map_or(1, size).max(1)
            }
            Value::Object(map) => {
                let own = map.get("errors").map_or(0, size);
                let wrapped = match map.get("type").and_then(Value::as_str) {
                    Some("next") => map.get("payload").map_or(0, count),
                    _ => 0,
                };
                own + wrapped
            }
            _ => 0,
        }
    }
    match count(body.ok_or(CheckFailure::MissingGraphQlBody)?) {
        0 => Ok(()),
        count => Err(CheckFailure::GraphQlErrors { count }),
    }
}

/// Evaluate `min_messages`/`max_messages` bounds against a received gRPC message count.
pub fn evaluate_message_bounds(
    min: Option<usize>,
    max: Option<usize>,
    messages_total: Option<usize>,
) -> Result<(), CheckFailure> {
    if min.is_none() && max.is_none() {
        return Ok(());
    }
    let actual = messages_total.ok_or(CheckFailure::MissingMessageCount)?;
    if let Some(min) = min
        && actual < min
    {
        return Err(CheckFailure::TooFewMessages { min, actual });
    }
    if let Some(max) = max
        && actual > max
    {
        return Err(CheckFailure::TooManyMessages { max, actual });
    }
    Ok(())
}

/// Validate a [`CheckConfig`] for structural and RFC 9535 JSONPath correctness.
pub fn validate_check(check: &CheckConfig, instance_path: &str) -> Result<(), ConfigError> {
    let has_len_bounds = check.min_len.is_some() || check.max_len.is_some();
    let has_match_bounds = check.min_matches.is_some() || check.max_matches.is_some();
    let has_event_bounds = check.min_events.is_some() || check.max_events.is_some();

    if check.status.is_none()
        && check.grpc_status.is_none()
        && !has_event_bounds
        && check.min_messages.is_none()
        && check.max_messages.is_none()
        && check.graphql_no_errors.is_none()
        && check.jsonpath.is_none()
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "check must specify 'status', 'grpc_status', 'min_events'/'max_events', 'min_messages'/'max_messages', 'graphql_no_errors', and/or 'jsonpath'"
                .to_string(),
        });
    }

    if let Some(grpc_status) = check.grpc_status
        && grpc_status > 16
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/grpc_status"),
            message: format!("grpc_status ({grpc_status}) must be between 0 and 16"),
        });
    }

    if let (Some(min), Some(max)) = (check.min_events, check.max_events)
        && min > max
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("min_events ({min}) cannot exceed max_events ({max})"),
        });
    }

    if let (Some(min), Some(max)) = (check.min_messages, check.max_messages)
        && min > max
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("min_messages ({min}) cannot exceed max_messages ({max})"),
        });
    }

    if (has_len_bounds || has_match_bounds) && check.jsonpath.is_none() {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "min_len/max_len/min_matches/max_matches require 'jsonpath'".to_string(),
        });
    }

    if let (Some(min), Some(max)) = (check.min_len, check.max_len)
        && min > max
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("min_len ({min}) cannot exceed max_len ({max})"),
        });
    }

    if let (Some(min), Some(max)) = (check.min_matches, check.max_matches)
        && min > max
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("min_matches ({min}) cannot exceed max_matches ({max})"),
        });
    }

    if let Some(expr) = check.jsonpath.as_deref() {
        compile_jsonpath(expr, &format!("{instance_path}/jsonpath"))?;
    }

    Ok(())
}

/// Evaluate a [`CheckConfig`] against an HTTP status code and optional JSON body.
pub fn evaluate_check(
    check: &CheckConfig,
    status_code: Option<u16>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_check_with_protocol(check, status_code, None, json_body)
}

/// Evaluate a [`CheckConfig`] against an HTTP status code, gRPC status code, and optional JSON body.
pub fn evaluate_check_with_protocol(
    check: &CheckConfig,
    status_code: Option<u16>,
    grpc_status: Option<i32>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_check_full(check, status_code, grpc_status, None, json_body)
}

/// Evaluate a [`CheckConfig`] against an HTTP status code, SSE event count, and optional JSON body.
#[cfg(test)]
pub(super) fn evaluate_check_with_events(
    check: &CheckConfig,
    status_code: Option<u16>,
    events_total: Option<usize>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_check_full(check, status_code, None, events_total, json_body)
}

fn evaluate_check_full(
    check: &CheckConfig,
    status_code: Option<u16>,
    grpc_status: Option<i32>,
    events_total: Option<usize>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    if let Some(expected_status) = check.status {
        match status_code {
            Some(actual) if actual == expected_status => {}
            Some(actual) => {
                return Err(CheckFailure::StatusMismatch {
                    expected: expected_status,
                    actual,
                });
            }
            None => return Err(CheckFailure::MissingStatus),
        }
    }

    if let Some(expected_grpc) = check.grpc_status {
        match grpc_status {
            Some(actual) if actual == i32::from(expected_grpc) => {}
            Some(actual) => {
                return Err(CheckFailure::GrpcStatusMismatch {
                    expected: expected_grpc,
                    actual,
                });
            }
            None => return Err(CheckFailure::MissingGrpcStatus),
        }
    }

    // `min_messages`/`max_messages` need the received count, which only streaming gRPC
    // callers have; they use `evaluate_message_bounds` directly.
    if check.graphql_no_errors == Some(true) {
        evaluate_graphql_no_errors(json_body)?;
    }

    if check.min_events.is_some() || check.max_events.is_some() {
        let actual = events_total.ok_or(CheckFailure::MissingEventCount)?;
        if let Some(min) = check.min_events
            && actual < min
        {
            return Err(CheckFailure::TooFewEvents { min, actual });
        }
        if let Some(max) = check.max_events
            && actual > max
        {
            return Err(CheckFailure::TooManyEvents { max, actual });
        }
    }

    if let Some(expr) = check.jsonpath.as_deref() {
        let body = json_body.ok_or_else(|| CheckFailure::MissingJsonBody {
            expr: expr.to_string(),
        })?;
        let path = JsonPath::parse(expr).map_err(|err| CheckFailure::InvalidJsonPath {
            expr: expr.to_string(),
            reason: err.to_string(),
        })?;
        let compiled = CompiledJsonPathCheck {
            expr: expr.to_string(),
            path,
            min_len: check.min_len,
            max_len: check.max_len,
            min_matches: check.min_matches,
            max_matches: check.max_matches,
        };
        compiled.evaluate(body)?;
    }

    Ok(())
}
