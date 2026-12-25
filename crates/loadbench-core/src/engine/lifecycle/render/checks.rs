//! Compiled response check evaluation across HTTP, gRPC, WebSocket, and SSE steps.

use serde_json::Value;

use crate::config::checks::{CheckFailure, evaluate_graphql_no_errors, evaluate_message_bounds};

use super::super::types::CompiledCheck;

/// Evaluate pre-compiled checks against an HTTP status code and optional parsed JSON body.
pub fn evaluate_compiled_checks(
    checks: &[CompiledCheck],
    status: u16,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, Some(status), None, json_body)
}

/// Evaluate pre-compiled checks against a gRPC status code and optional parsed JSON body.
pub fn evaluate_compiled_grpc_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, None, Some(grpc_status), json_body)
}

/// Evaluate pre-compiled checks against a WebSocket step; `events_total` is set for subscriptions.
pub fn evaluate_compiled_ws_checks(
    checks: &[CompiledCheck],
    events_total: Option<usize>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, None, None, events_total, json_body, None)
}

/// Evaluate pre-compiled checks against a `graphql-transport-ws` subscription outcome.
///
/// Fails `graphql_no_errors: true` whenever `errored` is true even if `json_body` (`events`)
/// contains only `next` payloads or hit its retention cap.
pub fn evaluate_compiled_ws_subscription_checks(
    checks: &[CompiledCheck],
    events_total: usize,
    errored: bool,
    error_payload: Option<&Value>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    let err_count = errored.then(|| {
        error_payload
            .and_then(|p| p.as_array().map(Vec::len))
            .unwrap_or(1)
            .max(1)
    });
    evaluate_compiled_checks_inner(checks, None, None, Some(events_total), json_body, err_count)
}

/// Evaluate pre-compiled checks against a streaming gRPC outcome.
pub fn evaluate_compiled_grpc_stream_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    messages_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        evaluate_message_bounds(chk.min_messages, chk.max_messages, Some(messages_total))?;
    }
    evaluate_compiled_grpc_checks(checks, grpc_status, json_body)
}

/// Evaluate pre-compiled checks against an SSE HTTP status code, event count, and optional parsed JSON body.
pub fn evaluate_compiled_sse_checks(
    checks: &[CompiledCheck],
    status: u16,
    events_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(
        checks,
        Some(status),
        None,
        Some(events_total),
        json_body,
        None,
    )
}

/// Evaluate pre-compiled checks against HTTP/gRPC status codes and an optional parsed JSON body.
pub fn evaluate_compiled_checks_with_protocol(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, http_status, grpc_status, None, json_body, None)
}

fn evaluate_compiled_checks_inner(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    events_total: Option<usize>,
    json_body: Option<&Value>,
    graphql_err_count: Option<usize>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        if let Some(expected) = chk.status {
            match http_status {
                Some(actual) if actual == expected => {}
                Some(actual) => {
                    return Err(CheckFailure::StatusMismatch { expected, actual });
                }
                None => return Err(CheckFailure::MissingStatus),
            }
        }
        if let Some(expected_grpc) = chk.grpc_status {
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
        if chk.min_events.is_some() || chk.max_events.is_some() {
            let actual = events_total.ok_or(CheckFailure::MissingEventCount)?;
            if let Some(min) = chk.min_events
                && actual < min
            {
                return Err(CheckFailure::TooFewEvents { min, actual });
            }
            if let Some(max) = chk.max_events
                && actual > max
            {
                return Err(CheckFailure::TooManyEvents { max, actual });
            }
        }
        if chk.graphql_no_errors {
            if let Some(count) = graphql_err_count {
                return Err(CheckFailure::GraphQlErrors { count });
            }
            evaluate_graphql_no_errors(json_body)?;
        }
        if let Some(jp) = &chk.jsonpath {
            let body = json_body.ok_or_else(|| CheckFailure::MissingJsonBody {
                expr: jp.expr.clone(),
            })?;
            jp.evaluate(body)?;
        }
    }
    Ok(())
}
