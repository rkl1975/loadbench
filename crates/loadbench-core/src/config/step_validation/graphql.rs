//! GraphQL request, WebSocket (`graphql-transport-ws`), and SSE (`graphql-sse`) validation.

use super::super::ConfigError;
use super::super::types::{GraphQlRequestConfig, SsePreset, SseStepConfig, WsStepConfig};

fn validate_graphql_request(
    request: Option<&GraphQlRequestConfig>,
    path: &str,
) -> Result<(), ConfigError> {
    let fail = |instance_path: String, message: &str| {
        Err(ConfigError::SemanticValidation {
            instance_path,
            message: message.to_string(),
        })
    };
    let Some(request) = request else {
        return fail(
            format!("{path}/graphql"),
            "GraphQL subscriptions require a 'graphql' block",
        );
    };
    if request.query.trim().is_empty() {
        return fail(
            format!("{path}/graphql/query"),
            "graphql.query must not be empty",
        );
    }
    if request.variables.as_ref().is_some_and(|v| !v.is_object()) {
        return fail(
            format!("{path}/graphql/variables"),
            "graphql.variables must be an object",
        );
    }
    Ok(())
}

pub(super) fn validate_graphql_ws(ws: &WsStepConfig, path: &str) -> Result<(), ConfigError> {
    let fail = |field: &str, message: &str| {
        Err(ConfigError::SemanticValidation {
            instance_path: format!("{path}/{field}"),
            message: message.to_string(),
        })
    };
    if ws.subprotocol.is_none() {
        for (field, present) in [
            ("connection_init", ws.connection_init.is_some()),
            ("graphql", ws.graphql.is_some()),
            ("max_events", ws.max_events.is_some()),
        ] {
            if present {
                return fail(
                    field,
                    "only valid with ws.subprotocol 'graphql-transport-ws'",
                );
            }
        }
        return Ok(());
    }
    for (field, present) in [
        ("send_text", ws.send_text.is_some()),
        ("send_binary_base64", ws.send_binary_base64.is_some()),
        ("frames", ws.frames.is_some()),
        ("ping_interval", ws.ping_interval.is_some()),
        ("send_interval", ws.send_interval.is_some()),
    ] {
        if present {
            return fail(
                field,
                "not valid with ws.subprotocol 'graphql-transport-ws'",
            );
        }
    }
    if ws.max_events == Some(0) {
        return fail("max_events", "ws.max_events must be greater than 0");
    }
    if ws.connection_init.as_ref().is_some_and(|v| !v.is_object()) {
        return fail("connection_init", "ws.connection_init must be an object");
    }
    validate_graphql_request(ws.graphql.as_ref(), path)
}

pub(super) fn validate_graphql_sse(sse: &SseStepConfig, path: &str) -> Result<(), ConfigError> {
    let fail = |field: &str, message: &str| {
        Err(ConfigError::SemanticValidation {
            instance_path: format!("{path}/{field}"),
            message: message.to_string(),
        })
    };
    match sse.preset {
        None if sse.graphql.is_some() => {
            fail("graphql", "only valid with sse.preset 'graphql-sse'")
        }
        None => Ok(()),
        Some(SsePreset::GraphQlSse) if !sse.collect_events => fail(
            "collect_events",
            "'graphql-sse' needs collect_events so responses can be checked",
        ),
        Some(SsePreset::GraphQlSse) => {
            if sse.json.is_some() || sse.body.is_some() {
                return fail(
                    "preset",
                    "'graphql-sse' builds the body from 'graphql'; remove 'json'/'body'",
                );
            }
            if sse.method.as_deref() == Some("GET") {
                return fail("method", "'graphql-sse' requires method 'POST'");
            }
            validate_graphql_request(sse.graphql.as_ref(), path)
        }
    }
}
