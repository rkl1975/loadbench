//! Semantic spec validation, step/target URL policy checks, and cross-reference validation.

use super::features::check_spec_features;
use super::lifecycle;
use super::loader::ConfigError;
use super::step_validation;
use super::tool_handlers;
use super::types::{ExecutorKind, Spec, SpecKind, StepConfig, parse_duration};
use crate::util::text::escape_json_pointer;

/// Iterate over every scenario step with its JSON pointer.
pub(super) fn scenario_steps(spec: &Spec) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.scenarios.iter().enumerate().flat_map(|(s_idx, sc)| {
        sc.steps
            .iter()
            .enumerate()
            .map(move |(st_idx, step)| (format!("/scenarios/{s_idx}/steps/{st_idx}"), step))
    })
}

/// Returns `true` if any scenario step defines a `grpc` block.
#[must_use]
pub fn spec_has_grpc_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.grpc.is_some())
}

/// Returns `true` if any scenario step's `sse.agentic_loop` has a gRPC tool handler (these reuse
/// the spec-level `grpc` descriptor configuration).
#[must_use]
pub fn spec_has_grpc_tool_handlers(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| {
        step.sse
            .as_ref()
            .and_then(|s| s.agentic_loop.as_ref())
            .is_some_and(|a| a.tool_handlers.values().any(|h| h.grpc.is_some()))
    })
}

/// Returns `true` if any scenario step defines a `ws` block.
#[must_use]
pub fn spec_has_ws_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.ws.is_some())
}

/// Returns `true` when executing `spec` requires gRPC descriptors (`kind: grpc`, or `kind: mixed`
/// with at least one `grpc` step).
#[must_use]
pub fn spec_requires_grpc(spec: &Spec) -> bool {
    spec.kind == SpecKind::Grpc || (spec.kind == SpecKind::Mixed && spec_has_grpc_steps(spec))
}

/// Returns `true` when executing `spec` opens WebSockets (`kind: ws`, or `kind: mixed` with at
/// least one `ws` step).
#[must_use]
pub fn spec_requires_ws(spec: &Spec) -> bool {
    spec.kind == SpecKind::Ws || (spec.kind == SpecKind::Mixed && spec_has_ws_steps(spec))
}

/// Distinct base URLs dialed by gRPC steps, in first-use order.
#[must_use]
pub fn grpc_step_targets(spec: &Spec) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, step) in scenario_steps(spec).filter(|(_, step)| step.grpc.is_some()) {
        let target = step.effective_target(spec.kind, SpecKind::Grpc, &spec.target);
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// Distinct base URLs dialed by scenario steps, in first-use order.
#[must_use]
pub fn scenario_targets(spec: &Spec) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (path, step) in scenario_steps(spec) {
        let Ok(kind) = step.resolve_kind(spec.kind, &path) else {
            continue;
        };
        let target = step.effective_target(spec.kind, kind, &spec.target);
        if !out.iter().any(|(_, t)| *t == target) {
            let pointer = if step.target.is_some() {
                format!("{path}/target")
            } else {
                "/target".to_string()
            };
            out.push((pointer, target));
        }
    }
    out
}

/// Iterate over `setup`, `teardown`, `auth`, and scenario steps with their JSON pointers.
pub(crate) fn all_spec_steps(spec: &Spec) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.setup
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
        )
        .chain(scenario_steps(spec))
}

fn step_full_url_fields<'a>(pointer: &str, step: &'a StepConfig) -> Vec<(String, &'a str)> {
    let mut urls = Vec::new();
    for (field, val) in [
        ("get", step.get.as_deref()),
        ("post", step.post.as_deref()),
        ("put", step.put.as_deref()),
        ("patch", step.patch.as_deref()),
        ("delete", step.delete.as_deref()),
        ("head", step.head.as_deref()),
        ("ws/path", step.ws.as_ref().and_then(|w| w.path.as_deref())),
        ("sse/path", step.sse.as_ref().map(|s| s.path.as_str())),
    ] {
        if let Some(raw) = val
            && crate::engine::lifecycle::is_full_url(raw)
        {
            urls.push((format!("{pointer}/{field}"), raw));
        }
    }
    urls
}

fn should_skip_templated_url(raw: &str, allow_unresolved_placeholders: bool) -> bool {
    let has_env = allow_unresolved_placeholders && raw.contains("${");
    let has_tmpl = raw.contains("{{");
    if !has_env && !has_tmpl {
        return false;
    }
    match url::Url::parse(raw) {
        Ok(parsed) => parsed
            .host_str()
            .is_none_or(|h| (has_env && h.contains("${")) || (has_tmpl && h.contains("{{"))),
        Err(_) => true,
    }
}

fn validate_url_against_policy(
    raw: &str,
    instance_path: &str,
    policy: &crate::safety::SsrfPolicy,
    allow_unresolved_placeholders: bool,
    check_ip_cidr: bool,
) -> Result<(), ConfigError> {
    if should_skip_templated_url(raw, allow_unresolved_placeholders) {
        return Ok(());
    }
    let invalid = |message: String| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message,
    };
    let url = url::Url::parse(raw).map_err(|e| invalid(format!("invalid URL '{raw}': {e}")))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid(format!("URL '{raw}' must include a host")))?;
    policy
        .validate_host(host)
        .map_err(|e| invalid(e.to_string()))?;
    if check_ip_cidr {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            let default_port = match url.scheme() {
                "https" | "wss" | "grpcs" => 443,
                _ => 80,
            };
            policy
                .validate_ip(ip, url.port().unwrap_or(default_port))
                .map_err(|e| invalid(e.to_string()))?;
        }
    }
    Ok(())
}

/// Validate `spec.target`, every step's `target` override, and any full-URL step path
/// (`get`/`post`/`put`/`patch`/`delete`/`head`/`ws.path`/`sse.path`) across `setup`, `teardown`,
/// `auth`, and `scenarios` against `policy` before DNS.
pub fn validate_step_targets(
    spec: &Spec,
    policy: &crate::safety::SsrfPolicy,
) -> Result<(), ConfigError> {
    validate_step_targets_with_options(spec, policy, false)
}

fn validate_step_targets_with_options(
    spec: &Spec,
    policy: &crate::safety::SsrfPolicy,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    if policy.has_host_restrictions() {
        validate_url_against_policy(
            &spec.target,
            "/target",
            policy,
            allow_unresolved_placeholders,
            false,
        )?;
    }
    for (pointer, step) in all_spec_steps(spec) {
        if let Some(target) = &step.target {
            validate_url_against_policy(
                target,
                &format!("{pointer}/target"),
                policy,
                allow_unresolved_placeholders,
                true,
            )?;
        }
        // Live `agentic_loop` tool handlers: their origins are static YAML and must pass the
        // same SSRF policy (host allowlist and IP-literal CIDR rules) before any load.
        if let Some(agentic) = step.sse.as_ref().and_then(|s| s.agentic_loop.as_ref()) {
            let base = format!("{pointer}/sse/agentic_loop");
            for (field_path, raw_url) in tool_handlers::tool_handler_urls(agentic, &base) {
                validate_url_against_policy(
                    raw_url,
                    &field_path,
                    policy,
                    allow_unresolved_placeholders,
                    true,
                )?;
            }
        }
        if policy.has_host_restrictions() {
            for (field_path, raw_url) in step_full_url_fields(&pointer, step) {
                validate_url_against_policy(
                    raw_url,
                    &field_path,
                    policy,
                    allow_unresolved_placeholders,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

/// Run feature-gate checks and full semantic validation on a deserialized [`Spec`].
pub fn validate_spec(spec: &Spec) -> Result<(), ConfigError> {
    check_spec_features(spec)?;
    validate_spec_semantics(spec)
}

/// Run semantic validation on a deserialized [`Spec`] independent of compiled Cargo features.
pub fn validate_spec_semantics(spec: &Spec) -> Result<(), ConfigError> {
    validate_spec_semantics_inner(spec, false)
}

pub(super) fn validate_spec_semantics_inner(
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

fn validate_mixed_step_target(
    spec: &Spec,
    step: &StepConfig,
    path: &str,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    let step_kind = step.resolve_kind(spec.kind, path)?;
    let target = step.effective_target(spec.kind, step_kind, &spec.target);
    if allow_unresolved_placeholders && target.contains("${") {
        return Ok(());
    }
    let instance_path = if step.target.is_some() {
        format!("{path}/target")
    } else {
        "/target".to_string()
    };
    validate_target_url(step_kind, &target, &instance_path)?;
    if step.target.is_some() && !spec.safety.allow_hosts.is_empty() {
        let policy = crate::safety::SsrfPolicy {
            allow_hosts: spec.safety.allow_hosts.clone(),
            ..Default::default()
        };
        if let Some(host) = url::Url::parse(&target)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            policy
                .validate_host(&host)
                .map_err(|e| ConfigError::SemanticValidation {
                    instance_path,
                    message: e.to_string(),
                })?;
        }
    }
    Ok(())
}

fn spec_kind_name(kind: SpecKind) -> &'static str {
    match kind {
        SpecKind::Http => "http",
        SpecKind::Grpc => "grpc",
        SpecKind::Ws => "ws",
        SpecKind::Sse => "sse",
        SpecKind::Http3 => "http3",
        SpecKind::Mixed => "mixed",
        SpecKind::Replay => "replay",
        SpecKind::Llm => "llm",
    }
}

fn validate_target_url(
    kind: SpecKind,
    target: &str,
    instance_path: &str,
) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(target).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid target URL '{target}': {err}"),
    })?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("target URL '{target}' must include a host"),
        });
    }
    let scheme = parsed.scheme();
    let allowed = match kind {
        SpecKind::Http | SpecKind::Sse | SpecKind::Llm | SpecKind::Mixed | SpecKind::Replay => {
            matches!(scheme, "http" | "https")
        }
        SpecKind::Http3 => scheme == "https",
        SpecKind::Ws => matches!(scheme, "ws" | "wss"),
        SpecKind::Grpc => matches!(scheme, "http" | "https" | "grpc" | "grpcs"),
    };
    if !allowed {
        let expected = match kind {
            SpecKind::Http | SpecKind::Sse | SpecKind::Llm | SpecKind::Mixed | SpecKind::Replay => {
                "'http' or 'https'"
            }
            SpecKind::Http3 => "'https'",
            SpecKind::Ws => "'ws' or 'wss'",
            SpecKind::Grpc => "'http', 'https', 'grpc', or 'grpcs'",
        };
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "unsupported target URL scheme '{scheme}' for kind '{}'; expected {expected}",
                spec_kind_name(kind)
            ),
        });
    }
    Ok(())
}

fn validate_http_url(raw: &str, instance_path: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(raw).map_err(|err| ConfigError::SemanticValidation {
        instance_path: instance_path.to_string(),
        message: format!("invalid URL '{raw}': {err}"),
    })?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("URL '{raw}' must include a host"),
        });
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!(
                "unsupported URL scheme '{}' at [{instance_path}]; expected 'http' or 'https'",
                parsed.scheme()
            ),
        });
    }
    Ok(())
}
