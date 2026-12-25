//! RFC 9535 JSONPath compilation and compiled check evaluation.

use serde_json::Value;
use serde_json_path::JsonPath;
use thiserror::Error;

use super::super::ConfigError;
use super::super::types::CheckConfig;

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

/// Compile an RFC 9535 JSONPath expression, mapping syntax errors to [`ConfigError`].
pub fn compile_jsonpath(expr: &str, instance_path: &str) -> Result<JsonPath, ConfigError> {
    JsonPath::parse(expr).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid RFC 9535 JSONPath '{expr}': {err}"),
    })
}
