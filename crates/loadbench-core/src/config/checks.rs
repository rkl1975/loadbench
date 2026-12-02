//! RFC 9535 JSONPath compilation and typed check evaluation via `serde_json_path`.

use serde_json::Value;
use serde_json_path::JsonPath;
use thiserror::Error;

use super::ConfigError;
use super::types::CheckConfig;

/// Failure produced when evaluating a [`CheckConfig`] against an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CheckFailure {
    #[error("status check failed: expected {expected}, got {actual}")]
    StatusMismatch { expected: u16, actual: u16 },
    #[error("status check failed: HTTP status unavailable")]
    MissingStatus,
    #[error("grpc_status check failed: expected {expected}, got {actual}")]
    GrpcStatusMismatch { expected: u16, actual: i32 },
    #[error("grpc_status check failed: gRPC status unavailable")]
    MissingGrpcStatus,
    #[error("SSE event count {actual} is less than min_events {min}")]
    TooFewEvents { min: usize, actual: usize },
    #[error("SSE event count {actual} exceeds max_events {max}")]
    TooManyEvents { max: usize, actual: usize },
    #[error("event count check failed: SSE event count unavailable")]
    MissingEventCount,
    #[error("gRPC message count {actual} is less than min_messages {min}")]
    TooFewMessages { min: usize, actual: usize },
    #[error("gRPC message count {actual} exceeds max_messages {max}")]
    TooManyMessages { max: usize, actual: usize },
    #[error("message count check failed: gRPC message count unavailable")]
    MissingMessageCount,
    #[error("graphql_no_errors check failed: response contains {count} GraphQL error(s)")]
    GraphQlErrors { count: usize },
    #[error("graphql_no_errors check failed: response body is not valid JSON")]
    MissingGraphQlBody,
    #[error("jsonpath check '{expr}' failed: response body is not valid JSON")]
    MissingJsonBody { expr: String },
    #[error("invalid jsonpath '{expr}': {reason}")]
    InvalidJsonPath { expr: String, reason: String },
    #[error("jsonpath '{expr}' matched {actual} nodes, expected at least {min}")]
    TooFewMatches {
        expr: String,
        min: usize,
        actual: usize,
    },
    #[error("jsonpath '{expr}' matched {actual} nodes, expected at most {max}")]
    TooManyMatches {
        expr: String,
        max: usize,
        actual: usize,
    },
    #[error("jsonpath '{expr}' matched {actual} nodes; min_len/max_len requires a singular match")]
    NonSingularMatch { expr: String, actual: usize },
    #[error("jsonpath '{expr}' matched {kind}, which has no container/string length")]
    UnsupportedLengthType { expr: String, kind: &'static str },
    #[error("jsonpath '{expr}' length {actual} is less than min_len {min}")]
    LengthTooShort {
        expr: String,
        min: usize,
        actual: usize,
    },
    #[error("jsonpath '{expr}' length {actual} exceeds max_len {max}")]
    LengthTooLong {
        expr: String,
        max: usize,
        actual: usize,
    },
    #[error("jsonpath '{expr}' matched 0 nodes")]
    NoMatch { expr: String },
}

/// Pre-compiled RFC 9535 JSONPath check ready for hot-path response evaluation.
#[derive(Debug, Clone)]
pub struct CompiledJsonPathCheck {
    pub expr: String,
    pub path: JsonPath,
    pub min_len: Option<usize>,
    pub max_len: Option<usize>,
    pub min_matches: Option<usize>,
    pub max_matches: Option<usize>,
}

impl CompiledJsonPathCheck {
    /// Compile a [`CheckConfig`] into a [`CompiledJsonPathCheck`].
    pub fn compile(check: &CheckConfig, instance_path: &str) -> Result<Option<Self>, ConfigError> {
        let Some(expr) = check.jsonpath.as_deref() else {
            return Ok(None);
        };
        let path = compile_jsonpath(expr, &format!("{instance_path}/jsonpath"))?;
        Ok(Some(Self {
            expr: expr.to_string(),
            path,
            min_len: check.min_len,
            max_len: check.max_len,
            min_matches: check.min_matches,
            max_matches: check.max_matches,
        }))
    }

    /// Evaluate this compiled JSONPath check against a parsed JSON response body.
    pub fn evaluate(&self, body: &Value) -> Result<(), CheckFailure> {
        let nodes = self.path.query(body);
        let match_count = nodes.len();

        if let Some(min) = self.min_matches
            && match_count < min
        {
            return Err(CheckFailure::TooFewMatches {
                expr: self.expr.clone(),
                min,
                actual: match_count,
            });
        }

        if let Some(max) = self.max_matches
            && match_count > max
        {
            return Err(CheckFailure::TooManyMatches {
                expr: self.expr.clone(),
                max,
                actual: match_count,
            });
        }

        if self.min_len.is_some() || self.max_len.is_some() {
            if match_count != 1 {
                return Err(CheckFailure::NonSingularMatch {
                    expr: self.expr.clone(),
                    actual: match_count,
                });
            }

            let matched = nodes.first().expect("match_count == 1 guarantees first");
            let actual_len = match matched {
                Value::Array(arr) => arr.len(),
                Value::String(s) => s.chars().count(),
                Value::Object(obj) => obj.len(),
                Value::Null => {
                    return Err(CheckFailure::UnsupportedLengthType {
                        expr: self.expr.clone(),
                        kind: "null",
                    });
                }
                Value::Bool(_) => {
                    return Err(CheckFailure::UnsupportedLengthType {
                        expr: self.expr.clone(),
                        kind: "boolean",
                    });
                }
                Value::Number(_) => {
                    return Err(CheckFailure::UnsupportedLengthType {
                        expr: self.expr.clone(),
                        kind: "number",
                    });
                }
            };

            if let Some(min) = self.min_len
                && actual_len < min
            {
                return Err(CheckFailure::LengthTooShort {
                    expr: self.expr.clone(),
                    min,
                    actual: actual_len,
                });
            }

            if let Some(max) = self.max_len
                && actual_len > max
            {
                return Err(CheckFailure::LengthTooLong {
                    expr: self.expr.clone(),
                    max,
                    actual: actual_len,
                });
            }
        } else if self.min_matches.is_none() && self.max_matches.is_none() && match_count == 0 {
            return Err(CheckFailure::NoMatch {
                expr: self.expr.clone(),
            });
        }

        Ok(())
    }
}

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

/// Compile an RFC 9535 JSONPath expression, mapping syntax errors to [`ConfigError`].
pub fn compile_jsonpath(expr: &str, instance_path: &str) -> Result<JsonPath, ConfigError> {
    JsonPath::parse(expr).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid RFC 9535 JSONPath '{expr}': {err}"),
    })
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
pub fn evaluate_check_with_events(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_check_accepts_protocol_only_checks_and_bounds() {
        let grpc_ok = CheckConfig {
            grpc_status: Some(0),
            ..Default::default()
        };
        validate_check(&grpc_ok, "/scenarios/0/steps/0/checks/0").unwrap();

        let grpc_max_ok = CheckConfig {
            grpc_status: Some(16),
            ..Default::default()
        };
        validate_check(&grpc_max_ok, "/scenarios/0/steps/0/checks/0").unwrap();

        let grpc_out_of_range = CheckConfig {
            grpc_status: Some(17),
            ..Default::default()
        };
        let err = validate_check(&grpc_out_of_range, "/scenarios/0/steps/0/checks/0")
            .expect_err("grpc_status > 16 must fail");
        match err {
            ConfigError::SemanticValidation { instance_path, .. } => {
                assert_eq!(instance_path, "/scenarios/0/steps/0/checks/0/grpc_status");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let min_events_only = CheckConfig {
            min_events: Some(1),
            ..Default::default()
        };
        validate_check(&min_events_only, "/scenarios/0/steps/0/checks/0").unwrap();

        let max_events_only = CheckConfig {
            max_events: Some(5),
            ..Default::default()
        };
        validate_check(&max_events_only, "/scenarios/0/steps/0/checks/0").unwrap();

        let equal_events = CheckConfig {
            min_events: Some(3),
            max_events: Some(3),
            ..Default::default()
        };
        validate_check(&equal_events, "/scenarios/0/steps/0/checks/0").unwrap();

        let inverted_events = CheckConfig {
            min_events: Some(5),
            max_events: Some(2),
            ..Default::default()
        };
        let err = validate_check(&inverted_events, "/scenarios/0/steps/0/checks/1")
            .expect_err("min_events > max_events must fail");
        match err {
            ConfigError::SemanticValidation { instance_path, .. } => {
                assert_eq!(instance_path, "/scenarios/0/steps/0/checks/1");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn validate_check_rejects_empty_and_preserves_jsonpath_bounds() {
        let empty = CheckConfig::default();
        assert!(matches!(
            validate_check(&empty, "/scenarios/0/steps/0/checks/0"),
            Err(ConfigError::SemanticValidation { .. })
        ));

        let missing_jsonpath = CheckConfig {
            status: Some(200),
            min_len: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            validate_check(&missing_jsonpath, "/scenarios/0/steps/0/checks/0"),
            Err(ConfigError::SemanticValidation { .. })
        ));

        let bad_len = CheckConfig {
            jsonpath: Some("$.items".to_string()),
            min_len: Some(5),
            max_len: Some(2),
            ..Default::default()
        };
        assert!(matches!(
            validate_check(&bad_len, "/scenarios/0/steps/0/checks/0"),
            Err(ConfigError::SemanticValidation { .. })
        ));

        let bad_matches = CheckConfig {
            jsonpath: Some("$.items[*]".to_string()),
            min_matches: Some(4),
            max_matches: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            validate_check(&bad_matches, "/scenarios/0/steps/0/checks/0"),
            Err(ConfigError::SemanticValidation { .. })
        ));
    }

    #[test]
    fn evaluate_check_with_protocol_validates_grpc_status() {
        let check = CheckConfig {
            grpc_status: Some(5),
            jsonpath: Some("$.detail".to_string()),
            ..Default::default()
        };
        let body = serde_json::json!({"detail": "missing"});
        evaluate_check_with_protocol(&check, None, Some(5), Some(&body)).unwrap();

        assert_eq!(
            evaluate_check_with_protocol(&check, None, Some(0), Some(&body)),
            Err(CheckFailure::GrpcStatusMismatch {
                expected: 5,
                actual: 0,
            })
        );
        assert_eq!(
            evaluate_check_with_protocol(&check, None, None, Some(&body)),
            Err(CheckFailure::MissingGrpcStatus)
        );
    }

    #[test]
    fn evaluate_check_with_events_validates_event_bounds() {
        let check = CheckConfig {
            status: Some(200),
            min_events: Some(2),
            max_events: Some(4),
            ..Default::default()
        };
        evaluate_check_with_events(&check, Some(200), Some(2), None).unwrap();
        evaluate_check_with_events(&check, Some(200), Some(4), None).unwrap();

        assert_eq!(
            evaluate_check_with_events(&check, Some(200), Some(1), None),
            Err(CheckFailure::TooFewEvents { min: 2, actual: 1 })
        );
        assert_eq!(
            evaluate_check_with_events(&check, Some(200), Some(5), None),
            Err(CheckFailure::TooManyEvents { max: 4, actual: 5 })
        );
        assert_eq!(
            evaluate_check_with_events(&check, Some(200), None, None),
            Err(CheckFailure::MissingEventCount)
        );
    }

    #[test]
    fn graphql_no_errors_is_deterministic() {
        use serde_json::json;
        for clean in [
            json!({ "data": { "a": 1 } }),
            json!({ "data": {}, "errors": [] }),
            json!({ "data": {}, "errors": null }),
            json!({ "type": "next", "payload": { "data": { "errors": "a field" } } }),
            json!([{ "data": {} }, { "data": {} }]),
        ] {
            assert_eq!(evaluate_graphql_no_errors(Some(&clean)), Ok(()), "{clean}");
        }
        for (dirty, count) in [
            (json!({ "data": {}, "errors": [{ "message": "x" }, {}] }), 2),
            (json!({ "errors": "oops" }), 1),
            (
                json!({ "type": "error", "payload": [{ "message": "x" }] }),
                1,
            ),
            (json!({ "type": "next", "payload": { "errors": [{}] } }), 1),
            (json!([{ "data": {} }, { "errors": [{}] }]), 1),
        ] {
            assert_eq!(
                evaluate_graphql_no_errors(Some(&dirty)),
                Err(CheckFailure::GraphQlErrors { count }),
                "{dirty}"
            );
        }
        assert_eq!(
            evaluate_graphql_no_errors(None),
            Err(CheckFailure::MissingGraphQlBody)
        );
        let disabled = CheckConfig {
            graphql_no_errors: Some(false),
            ..Default::default()
        };
        assert!(validate_check(&disabled, "/c").is_ok());
        assert_eq!(
            evaluate_check(&disabled, Some(200), Some(&json!({ "errors": [{}] }))),
            Ok(())
        );
        let enabled = CheckConfig {
            graphql_no_errors: Some(true),
            ..Default::default()
        };
        assert!(validate_check(&enabled, "/c").is_ok());
        assert!(evaluate_check(&enabled, Some(200), Some(&json!({ "errors": [{}] }))).is_err());
        let bounds_only = CheckConfig {
            status: Some(200),
            min_messages: Some(1),
            ..Default::default()
        };
        assert_eq!(evaluate_check(&bounds_only, Some(200), None), Ok(()));
    }
}
