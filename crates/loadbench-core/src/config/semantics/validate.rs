//! Full semantic validation and cross-reference checks for deserialized [`Spec`] values.

use super::super::features::check_spec_features;
use super::super::lifecycle;
use super::super::loader::ConfigError;
use super::super::step_validation;
use super::super::types::{ExecutorKind, Spec, SpecKind, StepConfig, parse_duration};
use super::queries::{
    scenario_steps, spec_has_grpc_steps, spec_has_grpc_tool_handlers, spec_kind_name,
};
use super::targets::{
    validate_http_url, validate_mixed_step_target, validate_step_targets_with_options,
    validate_target_url,
};
use crate::util::text::escape_json_pointer;

/// Run feature-gate checks and full semantic validation on a deserialized [`Spec`].
pub fn validate_spec(spec: &Spec) -> Result<(), ConfigError> {
    check_spec_features(spec)?;
    validate_spec_semantics(spec)
}

/// Run semantic validation on a deserialized [`Spec`] independent of compiled Cargo features.
pub fn validate_spec_semantics(spec: &Spec) -> Result<(), ConfigError> {
    validate_spec_semantics_inner(spec, false)
}

pub(in crate::config) fn validate_spec_semantics_inner(
    spec: &Spec,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    if !(allow_unresolved_placeholders && spec.target.contains("${")) {
        validate_target_url(spec.kind, &spec.target, "/target")?;
    }

    for (name, feeder) in &spec.feeders {
        if let Some(os) = &feeder.object_store
            && let Err((field, message)) =
                os.validate_for_path(&feeder.path, allow_unresolved_placeholders)
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!(
                    "/feeders/{}/object_store{field}",
                    escape_json_pointer(name)
                ),
                message,
            });
        }
    }

    if spec.kind == SpecKind::Replay {
        if !spec.scenarios.is_empty() || !spec.phases.is_empty() {
            return Err(ConfigError::SemanticValidation {
                instance_path: if spec.scenarios.is_empty() {
                    "/phases".to_string()
                } else {
                    "/scenarios".to_string()
                },
                message: "kind 'replay' takes a 'replay' block, not 'phases' or 'scenarios'"
                    .to_string(),
            });
        }
    } else if spec.phases.is_empty() || spec.scenarios.is_empty() {
        return Err(ConfigError::SemanticValidation {
            instance_path: if spec.phases.is_empty() {
                "/phases".to_string()
            } else {
                "/scenarios".to_string()
            },
            message: format!(
                "kind '{}' requires at least one entry in 'phases' and 'scenarios'",
                spec_kind_name(spec.kind)
            ),
        });
    }

    if !(allow_unresolved_placeholders && spec.timeouts.connect.contains("${")) {
        spec.timeouts.connect_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.tls.contains("${")) {
        spec.timeouts.tls_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.request.contains("${")) {
        spec.timeouts.request_duration()?;
    }
    if !(allow_unresolved_placeholders && spec.timeouts.graceful_stop.contains("${")) {
        spec.timeouts.graceful_stop_duration()?;
    }

    if let Some(abort_on) = &spec.safety.abort_on {
        if !(0.0..=1.0).contains(&abort_on.error_rate) {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/safety/abort_on/error_rate".to_string(),
                message: "error_rate must be between 0.0 and 1.0".to_string(),
            });
        }
        if !(allow_unresolved_placeholders && abort_on.window.contains("${")) {
            let window = parse_duration(&abort_on.window, "/safety/abort_on/window")?;
            if window.is_zero() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/safety/abort_on/window".to_string(),
                    message: "abort_on.window must be greater than 0".to_string(),
                });
            }
        }
    }

    match (spec.kind, &spec.grpc) {
        (SpecKind::Grpc, None) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "kind 'grpc' requires top-level 'grpc' configuration".to_string(),
            });
        }
        (SpecKind::Mixed, None) if spec_has_grpc_steps(spec) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "kind 'mixed' with grpc steps requires top-level 'grpc' configuration"
                    .to_string(),
            });
        }
        (SpecKind::Mixed, Some(_))
            if !spec_has_grpc_steps(spec) && !spec_has_grpc_tool_handlers(spec) =>
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "'grpc' block requires at least one grpc step when kind is 'mixed'"
                    .to_string(),
            });
        }
        (kind, Some(grpc_cfg))
            if matches!(kind, SpecKind::Grpc | SpecKind::Mixed)
                || spec_has_grpc_tool_handlers(spec) =>
        {
            for (idx, p) in grpc_cfg.proto_files.iter().enumerate() {
                if p.trim().is_empty() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("/grpc/proto_files/{idx}"),
                        message: "grpc.proto_files entries must not be empty".to_string(),
                    });
                }
            }
            for (idx, inc) in grpc_cfg.include_paths.iter().enumerate() {
                if inc.trim().is_empty() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: format!("/grpc/include_paths/{idx}"),
                        message: "grpc.include_paths entries must not be empty".to_string(),
                    });
                }
            }
            if let Some(desc) = &grpc_cfg.descriptor_set
                && desc.trim().is_empty()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/grpc/descriptor_set".to_string(),
                    message: "grpc.descriptor_set must not be empty".to_string(),
                });
            }
            let has_descriptor = grpc_cfg
                .descriptor_set
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if grpc_cfg.proto_files.is_empty() && !has_descriptor && !grpc_cfg.reflection {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/grpc".to_string(),
                    message: "grpc configuration must specify non-empty 'proto_files', 'descriptor_set', or 'reflection: true'".to_string(),
                });
            }
        }
        (_, Some(_)) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "'grpc' block is only valid when kind is 'grpc' or 'mixed', or when an agentic_loop has gRPC tool_handlers".to_string(),
            });
        }
        (_, None) => {}
    }

    if let Some(tel) = &spec.telemetry {
        if !(allow_unresolved_placeholders && tel.region.contains("${"))
            && tel.region.trim().is_empty()
        {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/telemetry/region".to_string(),
                message: "telemetry.region must not be empty".to_string(),
            });
        }
        if let Some(rw) = &tel.prometheus_remote_write {
            if !(allow_unresolved_placeholders && rw.endpoint.contains("${")) {
                validate_http_url(&rw.endpoint, "/telemetry/prometheus_remote_write/endpoint")?;
            }
            if !(allow_unresolved_placeholders && rw.timeout.contains("${")) {
                let dur =
                    parse_duration(&rw.timeout, "/telemetry/prometheus_remote_write/timeout")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/prometheus_remote_write/timeout".to_string(),
                        message: "telemetry.prometheus_remote_write.timeout must be greater than 0"
                            .to_string(),
                    });
                }
            }
            if !(allow_unresolved_placeholders && rw.interval.contains("${")) {
                let dur =
                    parse_duration(&rw.interval, "/telemetry/prometheus_remote_write/interval")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/prometheus_remote_write/interval".to_string(),
                        message:
                            "telemetry.prometheus_remote_write.interval must be greater than 0"
                                .to_string(),
                    });
                }
            }
        }
        if let Some(otlp) = &tel.otlp {
            if !(allow_unresolved_placeholders && otlp.endpoint.contains("${")) {
                validate_http_url(&otlp.endpoint, "/telemetry/otlp/endpoint")?;
            }
            if !(allow_unresolved_placeholders && otlp.timeout.contains("${")) {
                let dur = parse_duration(&otlp.timeout, "/telemetry/otlp/timeout")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/otlp/timeout".to_string(),
                        message: "telemetry.otlp.timeout must be greater than 0".to_string(),
                    });
                }
            }
            if !(allow_unresolved_placeholders && otlp.interval.contains("${")) {
                let dur = parse_duration(&otlp.interval, "/telemetry/otlp/interval")?;
                if dur.is_zero() {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: "/telemetry/otlp/interval".to_string(),
                        message: "telemetry.otlp.interval must be greater than 0".to_string(),
                    });
                }
            }
        }
        if let Some(ms) = &tel.metrics_server {
            if !(allow_unresolved_placeholders && ms.bind.contains("${"))
                && ms.bind.parse::<std::net::SocketAddr>().is_err()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server/bind".to_string(),
                    message: format!(
                        "invalid SocketAddr '{}' for telemetry.metrics_server.bind",
                        ms.bind
                    ),
                });
            }
            if let Some(tok) = &ms.auth_token
                && !(allow_unresolved_placeholders && tok.contains("${"))
                && tok.trim().is_empty()
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server/auth_token".to_string(),
                    message: "telemetry.metrics_server.auth_token must not be empty".to_string(),
                });
            }
        }
    }

    if let Some(hooks) = &spec.hooks {
        lifecycle::validate_hooks(hooks, "/hooks")?;
    }

    lifecycle::validate_lifecycle_with_options(
        &spec.setup,
        &spec.teardown,
        spec.auth.as_ref(),
        allow_unresolved_placeholders,
    )?;

    for (idx, phase) in spec.phases.iter().enumerate() {
        if !(allow_unresolved_placeholders && phase.duration.contains("${")) {
            let dur = parse_duration(&phase.duration, &format!("/phases/{idx}/duration"))?;
            if dur.is_zero() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}/duration"),
                    message: "phase duration must be greater than 0".to_string(),
                });
            }
        }
        match phase.executor {
            ExecutorKind::ConstantArrivalRate if phase.rate.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-arrival-rate phase requires 'rate'".to_string(),
                });
            }
            ExecutorKind::RampingArrivalRate
                if phase.start_rate.is_none() || phase.end_rate.is_none() =>
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-arrival-rate phase requires 'start_rate' and 'end_rate'"
                        .to_string(),
                });
            }
            ExecutorKind::ConstantVus if phase.vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-vus phase requires 'vus'".to_string(),
                });
            }
            ExecutorKind::RampingVus if phase.start_vus.is_none() || phase.end_vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-vus phase requires 'start_vus' and 'end_vus'".to_string(),
                });
            }
            _ => {}
        }
    }

    for (s_idx, scenario) in spec.scenarios.iter().enumerate() {
        for (st_idx, step) in scenario.steps.iter().enumerate() {
            let path = format!("/scenarios/{s_idx}/steps/{st_idx}");
            step_validation::validate_step_for_kind_with_options(
                spec.kind,
                step,
                &path,
                allow_unresolved_placeholders,
            )?;
            if let Some(feeder) = step.grpc.as_ref().and_then(|g| g.stream_feeder.as_ref())
                && !spec.feeders.contains_key(feeder)
                && !(allow_unresolved_placeholders && feeder.contains("${"))
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/grpc/stream_feeder"),
                    message: format!("stream_feeder '{feeder}' is not declared in 'feeders'"),
                });
            }
            if spec.kind == SpecKind::Mixed {
                validate_mixed_step_target(spec, step, &path, allow_unresolved_placeholders)?;
            }
        }
    }

    if !spec.safety.allow_hosts.is_empty() {
        let allow_hosts_policy = crate::safety::SsrfPolicy {
            allow_hosts: spec.safety.allow_hosts.clone(),
            allow_loopback: Some(Vec::new()),
            allow_private_cidrs: true,
            allow_metadata: true,
            ..Default::default()
        };
        validate_step_targets_with_options(
            spec,
            &allow_hosts_policy,
            allow_unresolved_placeholders,
        )?;
    }

    validate_stream_feeder_references(spec)?;
    validate_prompt_dataset_references(spec)?;
    validate_tool_handler_grpc_config(spec)?;
    Ok(())
}

/// gRPC `tool_handlers` reuse the spec-level `grpc` descriptor configuration (maintainer
/// decision D9), so that block must exist and name a descriptor source.
fn validate_tool_handler_grpc_config(spec: &Spec) -> Result<(), ConfigError> {
    for (path, step) in scenario_steps(spec) {
        let Some(agentic) = step.sse.as_ref().and_then(|s| s.agentic_loop.as_ref()) else {
            continue;
        };
        for (name, handler) in &agentic.tool_handlers {
            if handler.grpc.is_none() {
                continue;
            }
            let has_source = spec.grpc.as_ref().is_some_and(|g| {
                g.reflection || g.descriptor_set.is_some() || !g.proto_files.is_empty()
            });
            if !has_source {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!(
                        "{path}/sse/agentic_loop/tool_handlers/{}/grpc",
                        escape_json_pointer(name)
                    ),
                    message: "gRPC tool handlers use the top-level 'grpc' block for descriptors: set grpc.proto_files, grpc.descriptor_set or grpc.reflection: true".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// `sse.llm.prompt_dataset` must name a `feeders:` entry that is drawn once per iteration
/// (i.e. not a gRPC `stream_feeder`). SSE steps only exist in `scenarios`, so lifecycle steps
/// (HTTP-only) never reach here.
fn validate_prompt_dataset_references(spec: &Spec) -> Result<(), ConfigError> {
    let dataset_of = |step: &StepConfig| {
        step.sse
            .as_ref()
            .and_then(|s| s.llm.as_ref())
            .and_then(|l| l.prompt_dataset.clone())
    };
    for (path, step) in scenario_steps(spec) {
        let Some(name) = dataset_of(step) else {
            continue;
        };
        let instance_path = format!("{path}/sse/llm/prompt_dataset");
        if !spec.feeders.contains_key(&name) {
            return Err(ConfigError::SemanticValidation {
                instance_path,
                message: format!(
                    "sse.llm.prompt_dataset '{name}' does not name an entry in 'feeders'"
                ),
            });
        }
        let is_stream_feeder = scenario_steps(spec).any(|(_, st)| {
            st.grpc.as_ref().and_then(|g| g.stream_feeder.as_deref()) == Some(name.as_str())
        });
        if is_stream_feeder {
            return Err(ConfigError::SemanticValidation {
                instance_path,
                message: format!(
                    "feeder '{name}' is a grpc.stream_feeder and cannot be a prompt_dataset"
                ),
            });
        }
    }
    Ok(())
}

/// A feeder named as a `stream_feeder` is drawn per message by that step, so its columns exist
/// only inside that step's `grpc.json` template.
fn validate_stream_feeder_references(spec: &Spec) -> Result<(), ConfigError> {
    let stream_feeders: Vec<&str> = scenario_steps(spec)
        .filter_map(|(_, st)| st.grpc.as_ref()?.stream_feeder.as_deref())
        .collect();
    if stream_feeders.is_empty() {
        return Ok(());
    }
    let lifecycle = spec
        .setup
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("/setup/{i}"), s))
        .chain(
            spec.teardown
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("/teardown/{i}"), s)),
        )
        .chain(
            spec.auth
                .iter()
                .filter_map(|a| a.step.as_ref())
                .map(|st| ("/auth/step".to_string(), st)),
        );
    for (path, step) in scenario_steps(spec).chain(lifecycle) {
        let mut visible = step.clone();
        if let Some(grpc) = visible.grpc.as_mut()
            && grpc.stream_feeder.is_some()
        {
            grpc.json = None;
        }
        let text = serde_json::to_string(&visible).unwrap_or_default();
        for feeder in &stream_feeders {
            let used = text.match_indices("{{").any(|(at, _)| {
                text[at + 2..]
                    .trim_start()
                    .strip_prefix(feeder)
                    .is_some_and(|rest| rest.starts_with('.'))
            });
            if used {
                return Err(ConfigError::SemanticValidation {
                    instance_path: path,
                    message: format!(
                        "feeder '{feeder}' is a grpc.stream_feeder; its columns are only available in that step's grpc.json"
                    ),
                });
            }
        }
    }
    Ok(())
}
