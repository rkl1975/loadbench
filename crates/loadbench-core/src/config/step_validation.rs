//! Protocol-aware semantic validation for scenario and lifecycle steps.

use base64::Engine as _;

use super::ConfigError;
use super::checks::{compile_jsonpath, validate_check};
use super::lifecycle::validate_hooks;
use super::llm_validation::validate_llm_profile;
use super::types::{
    ExtractSource, GraphQlRequestConfig, GrpcMode, GrpcStepConfig, MAX_STREAM_FEEDER_MESSAGES,
    SpecKind, SsePreset, SseStepConfig, StepConfig, WsStepConfig, parse_duration,
};

/// Validate a single HTTP step's method, body mutual-exclusion, extractors, hooks, and checks.
// allow-public-api: re-exported at loadbench_core::config::validate_step
pub fn validate_step(step: &StepConfig, instance_path: &str) -> Result<(), ConfigError> {
    validate_step_for_kind(SpecKind::Http, step, instance_path)
}

/// Validate a single scenario step according to the workload [`SpecKind`].
pub fn validate_step_for_kind(
    kind: SpecKind,
    step: &StepConfig,
    instance_path: &str,
) -> Result<(), ConfigError> {
    validate_step_for_kind_with_options(kind, step, instance_path, false)
}

pub(super) fn validate_step_for_kind_with_options(
    kind: SpecKind,
    step: &StepConfig,
    instance_path: &str,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    if kind == SpecKind::Mixed {
        let step_kind = step.resolve_kind(kind, instance_path)?;
        return validate_resolved_step(
            step_kind,
            step,
            instance_path,
            allow_unresolved_placeholders,
        );
    }
    if step.target.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/target"),
            message: "step 'target' is only valid on scenario steps when kind is 'mixed'"
                .to_string(),
        });
    }
    if step.protocol.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/protocol"),
            message: "step 'protocol' is only valid on scenario steps when kind is 'mixed'"
                .to_string(),
        });
    }
    validate_resolved_step(kind, step, instance_path, allow_unresolved_placeholders)
}

fn validate_resolved_step(
    kind: SpecKind,
    step: &StepConfig,
    instance_path: &str,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    let http_count = [
        step.get.as_ref(),
        step.post.as_ref(),
        step.put.as_ref(),
        step.patch.as_ref(),
        step.delete.as_ref(),
        step.head.as_ref(),
    ]
    .into_iter()
    .filter(|m| m.is_some())
    .count();

    match kind {
        SpecKind::Mixed => {
            return Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "mixed step protocol was not resolved".to_string(),
            });
        }
        SpecKind::Replay => {
            return Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "kind 'replay' does not take scenario steps; use the 'replay' block with `loadbench replay`".to_string(),
            });
        }
        SpecKind::Http | SpecKind::Http3 => {
            if step.grpc.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/grpc"),
                    message: "grpc step block is only valid when kind is 'grpc'".to_string(),
                });
            }
            if step.ws.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws"),
                    message: "ws step block is only valid when kind is 'ws'".to_string(),
                });
            }
            if step.sse.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse"),
                    message: "sse step block is only valid when kind is 'sse'".to_string(),
                });
            }

            step.http_method_and_path(instance_path)?;

            if step.json.is_some() && step.body.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "step cannot specify both 'json' and 'body'".to_string(),
                });
            }

            for (idx, check) in step.checks.iter().enumerate() {
                let chk_path = format!("{instance_path}/checks/{idx}");
                validate_check(check, &chk_path)?;
                if check.grpc_status.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/grpc_status"),
                        message: "grpc_status check is only valid when kind is 'grpc'".to_string(),
                    });
                }
                if check.min_events.is_some() || check.max_events.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: chk_path,
                        message: "min_events/max_events checks are only valid when kind is 'sse'"
                            .to_string(),
                    });
                }
            }
        }
        SpecKind::Grpc => {
            if http_count > 0 {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "HTTP method keys (get/post/put/patch/delete/head) are not valid when kind is 'grpc'; use 'grpc' block".to_string(),
                });
            }
            if step.ws.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws"),
                    message: "ws step block is only valid when kind is 'ws'".to_string(),
                });
            }
            if step.sse.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse"),
                    message: "sse step block is only valid when kind is 'sse'".to_string(),
                });
            }
            reject_http_payload_fields_on_non_http(
                step,
                instance_path,
                "grpc",
                "grpc.json",
                "grpc.metadata",
            )?;

            let Some(grpc) = &step.grpc else {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "step must define 'grpc' block when kind is 'grpc'".to_string(),
                });
            };

            if !(allow_unresolved_placeholders && grpc.method.contains("${")) {
                validate_grpc_method(&grpc.method, &format!("{instance_path}/grpc/method"))?;
            }
            if grpc.calls_per_connection == Some(0) {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/grpc/calls_per_connection"),
                    message: "grpc.calls_per_connection must be greater than 0".to_string(),
                });
            }
            validate_grpc_streaming(
                grpc,
                &format!("{instance_path}/grpc"),
                allow_unresolved_placeholders,
            )?;

            for (idx, check) in step.checks.iter().enumerate() {
                let chk_path = format!("{instance_path}/checks/{idx}");
                validate_check(check, &chk_path)?;
                if check.status.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/status"),
                        message:
                            "HTTP 'status' check is not valid when kind is 'grpc'; use 'grpc_status'"
                                .to_string(),
                    });
                }
                if check.graphql_no_errors == Some(true) {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/graphql_no_errors"),
                        message: "graphql_no_errors: true is not valid on grpc steps".to_string(),
                    });
                }
                if !grpc.mode.is_streaming()
                    && (check.min_messages.is_some() || check.max_messages.is_some())
                {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: chk_path,
                        message: "min_messages/max_messages checks require a streaming grpc mode"
                            .to_string(),
                    });
                }
                if check.min_events.is_some() || check.max_events.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: chk_path,
                        message: "min_events/max_events checks are only valid when kind is 'sse'"
                            .to_string(),
                    });
                }
            }
        }
        SpecKind::Ws => {
            if http_count > 0 {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "HTTP method keys (get/post/put/patch/delete/head) are not valid when kind is 'ws'; use 'ws' block".to_string(),
                });
            }
            if step.grpc.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/grpc"),
                    message: "grpc step block is only valid when kind is 'grpc'".to_string(),
                });
            }
            if step.sse.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse"),
                    message: "sse step block is only valid when kind is 'sse'".to_string(),
                });
            }
            reject_http_payload_fields_on_non_http(
                step,
                instance_path,
                "ws",
                "ws.send_text' or 'ws.send_binary_base64",
                "ws.headers",
            )?;

            let Some(ws) = &step.ws else {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "step must define 'ws' block when kind is 'ws'".to_string(),
                });
            };

            validate_graphql_ws(ws, &format!("{instance_path}/ws"))?;
            if ws.send_text.is_some() && ws.send_binary_base64.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws"),
                    message: "ws step cannot specify both 'send_text' and 'send_binary_base64'"
                        .to_string(),
                });
            }
            if let Some(b64) = &ws.send_binary_base64
                && !b64.contains("{{")
                && !(allow_unresolved_placeholders && b64.contains("${"))
                && base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .is_err()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws/send_binary_base64"),
                    message: "ws.send_binary_base64 is not valid base64".to_string(),
                });
            }
            if ws.frames == Some(0) {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws/frames"),
                    message: "ws.frames must be greater than 0".to_string(),
                });
            }
            if let Some(ping) = &ws.ping_interval
                && !(allow_unresolved_placeholders && ping.contains("${"))
            {
                let dur = parse_duration(ping, &format!("{instance_path}/ws/ping_interval"))?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/ws/ping_interval"),
                        message: "ws.ping_interval must be greater than 0".to_string(),
                    });
                }
            }
            if let Some(send) = &ws.send_interval
                && !(allow_unresolved_placeholders && send.contains("${"))
            {
                let dur = parse_duration(send, &format!("{instance_path}/ws/send_interval"))?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/ws/send_interval"),
                        message: "ws.send_interval must be greater than 0".to_string(),
                    });
                }
            }

            for (idx, check) in step.checks.iter().enumerate() {
                let chk_path = format!("{instance_path}/checks/{idx}");
                validate_check(check, &chk_path)?;
                if check.status.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/status"),
                        message: "HTTP 'status' check is not valid when kind is 'ws'".to_string(),
                    });
                }
                if check.grpc_status.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/grpc_status"),
                        message: "grpc_status check is only valid when kind is 'grpc'".to_string(),
                    });
                }
                if ws.subprotocol.is_none()
                    && (check.min_events.is_some() || check.max_events.is_some())
                {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: chk_path,
                        message: "min_events/max_events checks are only valid when kind is 'sse' or on a ws step with a subprotocol"
                            .to_string(),
                    });
                }
            }
        }
        SpecKind::Sse | SpecKind::Llm => {
            let kind_name = if kind == SpecKind::Llm { "llm" } else { "sse" };
            if http_count > 0 {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: format!(
                        "HTTP method keys (get/post/put/patch/delete/head) are not valid when kind is '{kind_name}'; use 'sse' block"
                    ),
                });
            }
            if step.grpc.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/grpc"),
                    message: "grpc step block is only valid when kind is 'grpc'".to_string(),
                });
            }
            if step.ws.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/ws"),
                    message: "ws step block is only valid when kind is 'ws'".to_string(),
                });
            }
            reject_http_payload_fields_on_non_http(
                step,
                instance_path,
                kind_name,
                "sse.json' or 'sse.body",
                "sse.headers",
            )?;

            let Some(sse) = &step.sse else {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: format!("step must define 'sse' block when kind is '{kind_name}'"),
                });
            };
            validate_llm_profile(kind, sse, &format!("{instance_path}/sse"))?;

            if sse.path.trim().is_empty() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse/path"),
                    message: "sse.path must not be empty".to_string(),
                });
            }
            validate_graphql_sse(sse, &format!("{instance_path}/sse"))?;
            let method = sse.method.as_deref().unwrap_or(match sse.preset {
                Some(SsePreset::GraphQlSse) => "POST",
                None if kind == SpecKind::Llm || sse.profile.is_some() => "POST",
                None => "GET",
            });
            if !matches!(method, "GET" | "POST") {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse/method"),
                    message: format!("invalid sse.method '{method}'; expected 'GET' or 'POST'"),
                });
            }
            if sse.json.is_some() && sse.body.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse"),
                    message: "sse step cannot specify both 'json' and 'body'".to_string(),
                });
            }
            if (sse.json.is_some() || sse.body.is_some()) && method == "GET" {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/sse"),
                    message: "sse GET requests cannot specify 'json' or 'body'; use method 'POST'"
                        .to_string(),
                });
            }

            for (idx, check) in step.checks.iter().enumerate() {
                let chk_path = format!("{instance_path}/checks/{idx}");
                validate_check(check, &chk_path)?;
                if check.grpc_status.is_some() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{chk_path}/grpc_status"),
                        message: "grpc_status check is only valid when kind is 'grpc'".to_string(),
                    });
                }
            }
        }
    }

    if kind != SpecKind::Grpc {
        for (idx, check) in step.checks.iter().enumerate() {
            if check.min_messages.is_some() || check.max_messages.is_some() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/checks/{idx}"),
                    message: "min_messages/max_messages checks are only valid on grpc steps"
                        .to_string(),
                });
            }
        }
    }

    if let Some(hooks) = &step.hooks {
        validate_hooks(hooks, &format!("{instance_path}/hooks"))?;
    }

    for (var_name, extract) in &step.extract {
        let extract_path = format!("{instance_path}/extract/{var_name}");
        match &extract.source {
            ExtractSource::JsonPath(path) => {
                compile_jsonpath(path, &extract_path)?;
            }
            ExtractSource::Header(name) => {
                if kind == SpecKind::Grpc {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{extract_path}/header"),
                        message:
                            "'header' extraction is not valid on grpc steps; use 'grpc_metadata'"
                                .to_string(),
                    });
                }
                if !(allow_unresolved_placeholders && name.contains("${")) {
                    validate_extract_name(name, &format!("{extract_path}/header"))?;
                }
            }
            ExtractSource::GrpcMetadata(name) => {
                if kind != SpecKind::Grpc {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("{extract_path}/grpc_metadata"),
                        message: "'grpc_metadata' extraction is only valid on grpc steps"
                            .to_string(),
                    });
                }
                if !(allow_unresolved_placeholders && name.contains("${")) {
                    validate_extract_name(name, &format!("{extract_path}/grpc_metadata"))?;
                }
            }
        }
    }

    Ok(())
}

fn validate_grpc_streaming(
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

fn validate_graphql_ws(ws: &WsStepConfig, path: &str) -> Result<(), ConfigError> {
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

fn validate_graphql_sse(sse: &SseStepConfig, path: &str) -> Result<(), ConfigError> {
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

fn validate_extract_name(name: &str, instance_path: &str) -> Result<(), ConfigError> {
    http::HeaderName::from_bytes(name.as_bytes())
        .map(|_| ())
        .map_err(|_| ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid header/metadata name '{name}'"),
        })
}

fn reject_http_payload_fields_on_non_http(
    step: &StepConfig,
    instance_path: &str,
    kind_name: &str,
    payload_hint: &str,
    headers_hint: &str,
) -> Result<(), ConfigError> {
    if step.json.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/json"),
            message: format!(
                "step-level 'json' is not valid on {kind_name} steps; use '{payload_hint}'"
            ),
        });
    }
    if step.body.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/body"),
            message: format!(
                "step-level 'body' is not valid on {kind_name} steps; use '{payload_hint}'"
            ),
        });
    }
    if !step.headers.is_empty() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/headers"),
            message: format!(
                "step-level 'headers' is not valid on {kind_name} steps; use '{headers_hint}'"
            ),
        });
    }
    Ok(())
}

fn validate_grpc_method(method: &str, instance_path: &str) -> Result<(), ConfigError> {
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
