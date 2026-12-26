//! SSRF validation helpers for telemetry collector endpoints and remote feeder URLs.

use std::borrow::Cow;

use loadbench_core::config::types::FeederObjectStoreConfig;
use loadbench_core::feeders::{
    FeederError, resolve_object_store_uri, resolve_object_uri, validate_object_store_endpoint,
    validate_s3_region,
};
use loadbench_core::safety::{Redactor, SsrfPolicy};

use super::SandboxError;

fn is_unresolved_port_placeholder(port_part: &str) -> bool {
    let Some(rest) = port_part.strip_prefix(':') else {
        return false;
    };
    if !rest.contains("${") {
        return false;
    }
    let mut i = 0;
    let bytes = rest.as_bytes();
    while i < bytes.len() {
        if bytes[i..].starts_with(b"${") {
            let Some(close_rel) = rest[i + 2..].find('}') else {
                return false;
            };
            if close_rel == 0 {
                return false;
            }
            let inner = &rest[i + 2..i + 2 + close_rel];
            if inner.contains('{') {
                return false;
            }
            i += 2 + close_rel + 1;
        } else if bytes[i].is_ascii_digit() {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

fn is_valid_url_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_scheme_template(scheme: &str) -> bool {
    !scheme.is_empty()
        && scheme.contains("${")
        && !scheme.contains(['/', '\\', '?', '#'])
        && !scheme.chars().any(char::is_whitespace)
}

fn prepare_unresolved_telemetry_url(raw_url: &str) -> Option<Cow<'_, str>> {
    // Let WHATWG `url::Url` be the single source of truth whenever the URL already parses cleanly.
    // Only defer validation if the parsed scheme or host itself contains an unresolved `${...}`.
    if let Ok(parsed) = url::Url::parse(raw_url) {
        if !parsed.scheme().contains("${") && !parsed.host_str().is_some_and(|h| h.contains("${")) {
            return Some(Cow::Borrowed(raw_url));
        }
        return None;
    }

    let trimmed = raw_url.trim_matches(|c: char| c.is_ascii_control() || c == ' ');
    let Some((scheme, after_colon)) = trimmed.split_once(':') else {
        let head = trimmed
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or(trimmed);
        return (!head.contains("${")).then_some(Cow::Borrowed(raw_url));
    };

    if is_scheme_template(scheme) {
        return None;
    }

    if !is_valid_url_scheme(scheme) {
        let head = trimmed
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or(trimmed);
        return (!head.contains("${")).then_some(Cow::Borrowed(raw_url));
    }

    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Some(Cow::Borrowed(raw_url));
    }

    // WHATWG special schemes (`http` / `https`) ignore any leading `/` or `\` after `:` and
    // terminate authority at `/`, `\`, `?`, or `#`.
    let auth_rel = after_colon.trim_start_matches(['/', '\\']);
    let auth_offset = trimmed.len() - auth_rel.len();
    let auth_end = auth_rel
        .find(['/', '\\', '?', '#'])
        .map_or(trimmed.len(), |i| auth_offset + i);
    let authority = &trimmed[auth_offset..auth_end];
    let host_port_start = authority
        .rfind('@')
        .map_or(auth_offset, |at| auth_offset + at + 1);
    let host_port = &trimmed[host_port_start..auth_end];

    let (host_part, port_part) = if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            (&host_port[..=close], &host_port[close + 1..])
        } else {
            (host_port, "")
        }
    } else if let Some(colon) = host_port.find(':') {
        (&host_port[..colon], &host_port[colon..])
    } else {
        (host_port, "")
    };

    if host_part.contains("${") {
        return None;
    }

    if is_unresolved_port_placeholder(port_part) {
        let port_start = host_port_start + host_part.len();
        let candidate = format!("{}:1{}", &trimmed[..port_start], &trimmed[auth_end..]);
        if url::Url::parse(&candidate).is_ok() {
            return Some(Cow::Owned(candidate));
        }
    }

    Some(Cow::Borrowed(raw_url))
}

pub(super) fn validate_telemetry_endpoint(
    raw_url: &str,
    policy: &SsrfPolicy,
    redactor: &Redactor,
    has_unresolved_env: bool,
) -> Result<(), SandboxError> {
    let effective_url: Cow<'_, str> = if has_unresolved_env && raw_url.contains("${") {
        match prepare_unresolved_telemetry_url(raw_url) {
            Some(url) => url,
            None => return Ok(()),
        }
    } else {
        Cow::Borrowed(raw_url)
    };
    #[cfg(feature = "telemetry")]
    {
        loadbench_core::telemetry::validate_collector_url(effective_url.as_ref(), policy)
            .map(|_| ())
            .map_err(|err| SandboxError::TelemetrySsrf(redactor.scrub_str(&err.to_string())))
    }
    #[cfg(not(feature = "telemetry"))]
    {
        let parsed = url::Url::parse(effective_url.as_ref()).map_err(|err| {
            SandboxError::TelemetrySsrf(
                redactor.scrub_str(&format!("invalid telemetry URL '{raw_url}': {err}")),
            )
        })?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(SandboxError::TelemetrySsrf(redactor.scrub_str(&format!(
                    "unsupported scheme '{other}' in telemetry URL '{raw_url}' (expected http or https)"
                ))));
            }
        }
        policy
            .validate_url_pre_dns(&parsed)
            .map_err(|err| SandboxError::TelemetrySsrf(redactor.scrub_str(&err.to_string())))
    }
}

pub(super) fn has_http_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

pub(super) fn validate_remote_feeder_url(
    raw_url: &str,
    policy: &SsrfPolicy,
    has_unresolved_env: bool,
) -> Result<(), SandboxError> {
    let trimmed = raw_url.trim();
    let effective_url: Cow<'_, str> = if has_unresolved_env && trimmed.contains("${") {
        match prepare_unresolved_telemetry_url(trimmed) {
            Some(url) => url,
            None => return Ok(()),
        }
    } else {
        Cow::Borrowed(trimmed)
    };
    let port_was_placeholder = matches!(effective_url, Cow::Owned(_));
    let parsed = url::Url::parse(effective_url.as_ref()).map_err(|err| {
        SandboxError::Feeder(FeederError::InvalidConfig(format!(
            "invalid remote feeder URL '{raw_url}': {err}"
        )))
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SandboxError::Feeder(FeederError::InvalidConfig(format!(
                "unsupported scheme '{other}' in remote feeder URL '{raw_url}' (expected http or https)"
            ))));
        }
    }
    if let Err(err) = policy.validate_url_pre_dns(&parsed) {
        if port_was_placeholder
            && matches!(
                err,
                loadbench_core::safety::SsrfError::BlockedIp {
                    reason: loadbench_core::safety::SsrfBlockReason::LoopbackPortNotAllowed,
                    ..
                }
            )
        {
            return Ok(());
        }
        return Err(SandboxError::Feeder(FeederError::Ssrf(err)));
    }
    Ok(())
}

fn json_contains_env_placeholder(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s.contains("${"),
        serde_json::Value::Array(items) => items.iter().any(json_contains_env_placeholder),
        serde_json::Value::Object(map) => map.values().any(json_contains_env_placeholder),
        _ => false,
    }
}

fn validate_endpoint_if_present(
    endpoint_raw: Option<&str>,
    policy: &SsrfPolicy,
    has_unresolved_env: bool,
) -> Result<(), SandboxError> {
    if let Some(ep) = endpoint_raw {
        if !(has_unresolved_env && ep.contains("${")) {
            validate_object_store_endpoint(ep).map_err(SandboxError::Feeder)?;
        }
        validate_remote_feeder_url(ep, policy, has_unresolved_env)?;
    }
    Ok(())
}

pub(super) fn validate_spec_remote_feeder(
    path: &str,
    object_store: Option<&FeederObjectStoreConfig>,
    policy: &SsrfPolicy,
    has_unresolved_env: bool,
) -> Result<(), SandboxError> {
    let endpoint_raw = object_store.and_then(|o| o.endpoint_url.as_deref());
    if has_http_scheme(path) {
        validate_remote_feeder_url(path, policy, has_unresolved_env)?;
        return validate_endpoint_if_present(endpoint_raw, policy, has_unresolved_env);
    }

    let region_raw = object_store.and_then(|o| o.region.as_deref());
    let endpoint_unresolved = has_unresolved_env && endpoint_raw.is_some_and(|e| e.contains("${"));
    let region_unresolved = has_unresolved_env && region_raw.is_some_and(|r| r.contains("${"));

    if !(has_unresolved_env && path.contains("${")) {
        if endpoint_unresolved || (endpoint_raw.is_none() && region_unresolved) {
            resolve_object_uri(path).map_err(SandboxError::Feeder)?;
            if let Some(region) = region_raw
                && !region_unresolved
            {
                validate_s3_region(region).map_err(SandboxError::Feeder)?;
            }
        } else {
            let resolved = match object_store {
                Some(os_cfg) if endpoint_raw.is_some() && region_unresolved => {
                    let mut effective = os_cfg.clone();
                    effective.region = None;
                    resolve_object_store_uri(path, &effective)
                }
                Some(os_cfg) => resolve_object_store_uri(path, os_cfg),
                None => resolve_object_uri(path),
            }
            .map_err(SandboxError::Feeder)?;
            validate_remote_feeder_url(&resolved.to_string(), policy, has_unresolved_env)?;
        }
    } else if let Some(region) = region_raw
        && !region_unresolved
    {
        validate_s3_region(region).map_err(SandboxError::Feeder)?;
    }

    validate_endpoint_if_present(endpoint_raw, policy, has_unresolved_env)
}

pub(super) fn validate_document_remote_feeder(
    path: &str,
    object_store_val: Option<&serde_json::Value>,
    policy: &SsrfPolicy,
    has_unresolved_env: bool,
) -> Result<(), SandboxError> {
    let Some(os_val) = object_store_val.filter(|v| !v.is_null()) else {
        return validate_spec_remote_feeder(path, None, policy, has_unresolved_env);
    };
    if has_http_scheme(path) {
        validate_remote_feeder_url(path, policy, has_unresolved_env)?;
        let ep = os_val
            .get("endpoint_url")
            .and_then(serde_json::Value::as_str);
        return validate_endpoint_if_present(ep, policy, has_unresolved_env);
    }

    match serde_json::from_value::<FeederObjectStoreConfig>(os_val.clone()) {
        Ok(os_cfg) => validate_spec_remote_feeder(path, Some(&os_cfg), policy, has_unresolved_env),
        Err(err) => {
            if !(has_unresolved_env && json_contains_env_placeholder(os_val)) {
                return Err(SandboxError::Feeder(FeederError::InvalidConfig(format!(
                    "invalid feeder object_store configuration: {err}"
                ))));
            }
            let Some(obj) = os_val.as_object() else {
                return Err(SandboxError::Feeder(FeederError::InvalidConfig(format!(
                    "invalid feeder object_store configuration: {err}"
                ))));
            };
            let opt_str = |key: &str| -> Result<Option<String>, SandboxError> {
                match obj.get(key) {
                    None | Some(serde_json::Value::Null) => Ok(None),
                    Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
                    Some(_) => Err(SandboxError::Feeder(FeederError::InvalidConfig(format!(
                        "invalid feeder object_store.{key}: expected string"
                    )))),
                }
            };
            let endpoint_url = opt_str("endpoint_url")?;
            let region = opt_str("region")?;
            let (path_style, path_style_unresolved) = match obj.get("path_style") {
                None | Some(serde_json::Value::Null) => (None, false),
                Some(serde_json::Value::Bool(b)) => (Some(*b), false),
                Some(serde_json::Value::String(s)) if s.contains("${") => (None, true),
                Some(_) => {
                    return Err(SandboxError::Feeder(FeederError::InvalidConfig(
                        "invalid feeder object_store.path_style: expected boolean".to_string(),
                    )));
                }
            };
            if !path_style_unresolved {
                let partial = FeederObjectStoreConfig {
                    endpoint_url,
                    region,
                    path_style,
                    credentials_file: None,
                    credentials: None,
                };
                return validate_spec_remote_feeder(
                    path,
                    Some(&partial),
                    policy,
                    has_unresolved_env,
                );
            }
            if !(has_unresolved_env && path.contains("${")) {
                resolve_object_uri(path).map_err(SandboxError::Feeder)?;
            }
            if let Some(ref r) = region
                && !(has_unresolved_env && r.contains("${"))
            {
                validate_s3_region(r).map_err(SandboxError::Feeder)?;
            }
            validate_endpoint_if_present(endpoint_url.as_deref(), policy, has_unresolved_env)
        }
    }
}
