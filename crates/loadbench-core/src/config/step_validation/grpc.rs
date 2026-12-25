//! gRPC method syntax and streaming-mode validation for scenario steps.

use super::super::ConfigError;
use super::super::types::{GrpcMode, GrpcStepConfig, MAX_STREAM_FEEDER_MESSAGES, parse_duration};

pub(super) fn validate_grpc_streaming(
    grpc: &GrpcStepConfig,
    path: &str,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    let fail = |field: &str, message: &str| {
        Err(ConfigError::SemanticValidation {
            instance_path: format!("{path}/{field}"),
            message: message.to_string(),
        })
    };
    if grpc.max_messages == Some(0) {
        return fail("max_messages", "grpc.max_messages must be greater than 0");
    }
    if grpc.mode == GrpcMode::Unary && grpc.max_messages.is_some() {
        return fail(
            "max_messages",
            "grpc.max_messages requires a streaming mode",
        );
    }
    if !grpc.mode.streams_requests() {
        for (field, present) in [
            ("messages", !grpc.messages.is_empty()),
            ("stream_feeder", grpc.stream_feeder.is_some()),
            ("send_interval", grpc.send_interval.is_some()),
        ] {
            if present {
                return fail(
                    field,
                    "only valid when grpc.mode is 'client_streaming' or 'bidi_streaming'",
                );
            }
        }
        return Ok(());
    }

    match (&grpc.stream_feeder, grpc.messages.is_empty()) {
        (Some(_), false) => {
            return fail(
                "messages",
                "grpc step cannot specify both 'messages' and 'stream_feeder'",
            );
        }
        (Some(_), true) => {
            if grpc.json.is_none() {
                return fail(
                    "json",
                    "grpc.stream_feeder requires a 'json' message template",
                );
            }
            match grpc.max_messages {
                None => {
                    return fail("max_messages", "grpc.stream_feeder requires 'max_messages'");
                }
                Some(n) if n > MAX_STREAM_FEEDER_MESSAGES => {
                    return fail(
                        "max_messages",
                        &format!(
                            "grpc.max_messages must not exceed {MAX_STREAM_FEEDER_MESSAGES} with 'stream_feeder'"
                        ),
                    );
                }
                Some(_) => {}
            }
        }
        (None, true) => {
            return fail(
                "messages",
                "client/bidi streaming requires non-empty 'messages' or 'stream_feeder'",
            );
        }
        (None, false) => {
            if grpc.json.is_some() {
                return fail(
                    "json",
                    "client/bidi streaming uses 'messages'; 'json' is only a 'stream_feeder' template",
                );
            }
            if grpc.mode == GrpcMode::ClientStreaming && grpc.max_messages.is_some() {
                return fail(
                    "max_messages",
                    "client streaming returns one message; 'max_messages' only applies with 'stream_feeder'",
                );
            }
        }
    }

    if let Some(interval) = &grpc.send_interval
        && !(allow_unresolved_placeholders && interval.contains("${"))
        && parse_duration(interval, &format!("{path}/send_interval"))?.is_zero()
    {
        return fail("send_interval", "grpc.send_interval must be greater than 0");
    }
    Ok(())
}

pub(super) fn validate_grpc_method(method: &str, instance_path: &str) -> Result<(), ConfigError> {
    if method.starts_with("//") {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "invalid gRPC method '{method}'; expected '<package.Service>/<Method>' or '/<package.Service>/<Method>'"
            ),
        });
    }
    let trimmed = method.strip_prefix('/').unwrap_or(method);
    let Some((service, rpc_method)) = trimmed.split_once('/') else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "invalid gRPC method '{method}'; expected '<package.Service>/<Method>' or '/<package.Service>/<Method>'"
            ),
        });
    };
    if service.is_empty()
        || rpc_method.is_empty()
        || rpc_method.contains('/')
        || rpc_method.contains('.')
        || service.chars().any(char::is_whitespace)
        || rpc_method.chars().any(char::is_whitespace)
        || service.split('.').any(str::is_empty)
    {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "invalid gRPC method '{method}'; expected '<package.Service>/<Method>' with non-empty segments and no whitespace"
            ),
        });
    }
    Ok(())
}
