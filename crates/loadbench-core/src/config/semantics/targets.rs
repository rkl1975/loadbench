//! Target and step URL scheme/host/SSRF policy validation.

use super::super::loader::ConfigError;
use super::super::tool_handlers;
use super::super::types::{Spec, SpecKind, StepConfig};
use super::queries::{all_spec_steps, spec_kind_name};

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

pub(super) fn validate_step_targets_with_options(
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

pub(super) fn validate_mixed_step_target(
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

pub(super) fn validate_target_url(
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

pub(super) fn validate_http_url(raw: &str, instance_path: &str) -> Result<(), ConfigError> {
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
