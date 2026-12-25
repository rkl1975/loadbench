//! Postman URL resolution, `{{var}}` substitution, and form-encoding helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::Value;

use crate::common::sanitize_env_name;

use super::PostmanImportError;
use super::schema::PostmanUrl;

pub(super) fn resolve_url_string(
    url: Option<&PostmanUrl>,
    variables: &BTreeMap<String, String>,
    env_vars: &mut BTreeSet<String>,
) -> Result<String, PostmanImportError> {
    let Some(u) = url else {
        return Err(PostmanImportError::InvalidUrl(
            String::new(),
            "missing URL in Postman request",
        ));
    };

    match u {
        PostmanUrl::Raw(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(PostmanImportError::InvalidUrl(
                    String::new(),
                    "empty URL in Postman request",
                ));
            }
            Ok(substitute_postman_vars(trimmed, variables, env_vars))
        }
        PostmanUrl::Object(obj) => {
            if let Some(raw) = obj.raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                return Ok(substitute_postman_vars(raw, variables, env_vars));
            }

            let raw_protocol = obj
                .protocol
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https");
            let resolved_protocol = substitute_postman_vars(raw_protocol, variables, env_vars);
            let protocol = if resolved_protocol.trim().is_empty() {
                "https"
            } else {
                resolved_protocol.trim()
            };

            let raw_host = obj
                .host
                .as_ref()
                .map(|h| h.join_with("."))
                .unwrap_or_default();
            let resolved_host = substitute_postman_vars(raw_host.trim(), variables, env_vars);
            let resolved_host = resolved_host.trim();
            if resolved_host.is_empty() {
                return Err(PostmanImportError::InvalidUrl(
                    String::new(),
                    "missing host in Postman URL object",
                ));
            }

            let mut out = if resolved_host.contains("://") {
                resolved_host.to_string()
            } else {
                format!("{protocol}://{resolved_host}")
            };
            while out.ends_with('/') {
                out.pop();
            }

            if let Some(port) = obj.port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let resolved_port = substitute_postman_vars(port, variables, env_vars);
                let resolved_port = resolved_port.trim();
                if !resolved_port.is_empty() {
                    let _ = write!(out, ":{resolved_port}");
                }
            }

            let raw_path = obj
                .path
                .as_ref()
                .map(|p| p.join_with("/"))
                .unwrap_or_default();
            let resolved_path = substitute_postman_vars(&raw_path, variables, env_vars);
            let trimmed_path = resolved_path.trim_start_matches('/');
            if trimmed_path.is_empty() {
                out.push('/');
            } else {
                out.push('/');
                out.push_str(trimmed_path);
            }

            let query_parts: Vec<String> = obj
                .query
                .iter()
                .filter(|q| q.disabled != Some(true) && !q.key.trim().is_empty())
                .map(|q| {
                    let resolved_key = substitute_postman_vars(q.key.trim(), variables, env_vars);
                    let val = q.value.as_deref().unwrap_or("");
                    let resolved_val =
                        if crate::curl::sensitive_query_env_var(&resolved_key).is_some() {
                            // `build_path_and_query` will replace the value with `${CANONICAL_VAR}`,
                            // so do not record unused placeholder env vars for the raw value.
                            let mut discarded_env = BTreeSet::new();
                            substitute_postman_vars(val, variables, &mut discarded_env)
                        } else {
                            substitute_postman_vars(val, variables, env_vars)
                        };
                    let escaped_key = resolved_key
                        .replace('&', "%26")
                        .replace('=', "%3D")
                        .replace('#', "%23");
                    let escaped_val = resolved_val.replace('&', "%26").replace('#', "%23");
                    format!("{escaped_key}={escaped_val}")
                })
                .collect();
            if !query_parts.is_empty() {
                out.push('?');
                out.push_str(&query_parts.join("&"));
            }
            Ok(out)
        }
    }
}

pub(super) fn substitute_postman_vars(
    input: &str,
    variables: &BTreeMap<String, String>,
    env_vars: &mut BTreeSet<String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let var_name = after_open[..end].trim();
        if is_secret_var_name(var_name) {
            let env_name = sanitize_env_name(var_name, "SECRET");
            env_vars.insert(env_name.clone());
            let _ = write!(out, "${{{env_name}}}");
        } else if let Some(val) = variables.get(var_name) {
            out.push_str(val);
        } else {
            let env_name = sanitize_env_name(var_name, "SECRET");
            env_vars.insert(env_name.clone());
            let _ = write!(out, "${{{env_name}}}");
        }
        rest = &after_open[end + 2..];
    }

    out.push_str(rest);
    out
}

pub(super) fn encode_form_component_preserving_env(
    input: &str,
    env_vars: &mut BTreeSet<String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        let prefix = &rest[..start];
        if !prefix.is_empty() {
            out.extend(url::form_urlencoded::byte_serialize(prefix.as_bytes()));
        }
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find('}') {
            let candidate = &after_open[..end];
            if is_valid_env_var_name(candidate) {
                env_vars.insert(candidate.to_string());
                out.push_str("${");
                out.push_str(candidate);
                out.push('}');
                rest = &after_open[end + 1..];
                continue;
            }
        }
        out.extend(url::form_urlencoded::byte_serialize(b"${"));
        rest = after_open;
    }
    if !rest.is_empty() {
        out.extend(url::form_urlencoded::byte_serialize(rest.as_bytes()));
    }
    out
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_secret_var_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("auth")
}

pub(super) fn value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
