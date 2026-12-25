//! OpenAPI security scheme parsing and fail-closed requirement application.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::common::sanitize_env_name;
use crate::curl::upsert_header;

use super::OpenApiImportError;
use super::schema_synth::resolve_ref_checked;

#[derive(Debug, Clone)]
pub(super) enum SecurityKind {
    Bearer,
    Basic,
    ApiKeyHeader { name: String, env_var: String },
    ApiKeyQuery { name: String, env_var: String },
    ApiKeyCookie { name: String, env_var: String },
}

pub(super) enum SchemeEntry {
    Supported(SecurityKind),
    Unsupported,
    Unresolved(String),
}

fn parse_security_kind(scheme: &Value) -> SchemeEntry {
    let field = |k: &str| scheme.get(k).and_then(Value::as_str);
    let Some(kind) = field("type") else {
        return SchemeEntry::Unsupported;
    };
    match kind.to_ascii_lowercase().as_str() {
        "http" => match field("scheme").unwrap_or("").to_ascii_lowercase().as_str() {
            "bearer" => SchemeEntry::Supported(SecurityKind::Bearer),
            "basic" => SchemeEntry::Supported(SecurityKind::Basic),
            _ => SchemeEntry::Unsupported,
        },
        "apikey" => {
            let name = field("name").unwrap_or("X-API-Key").to_string();
            let loc = field("in").unwrap_or("header").to_ascii_lowercase();
            let env_var = api_key_env_var(&name);
            SchemeEntry::Supported(match loc.as_str() {
                "query" => SecurityKind::ApiKeyQuery { name, env_var },
                "cookie" => SecurityKind::ApiKeyCookie { name, env_var },
                _ => SecurityKind::ApiKeyHeader { name, env_var },
            })
        }
        _ => SchemeEntry::Unsupported,
    }
}

pub(super) fn extract_security_schemes(root: &Value) -> BTreeMap<String, SchemeEntry> {
    let mut out = BTreeMap::new();
    let Some(schemes) = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .and_then(Value::as_object)
    else {
        return out;
    };
    for (name, raw_scheme) in schemes {
        let entry = match resolve_ref_checked(root, raw_scheme) {
            Ok(scheme) => parse_security_kind(scheme),
            Err(reason) => SchemeEntry::Unresolved(reason),
        };
        out.insert(name.clone(), entry);
    }
    out
}

fn api_key_env_var(param_name: &str) -> String {
    match param_name.to_ascii_lowercase().as_str() {
        "x-api-key" | "api-key" | "api_key" | "apikey" | "key" => "API_KEY".to_string(),
        "x-auth-token" | "x-access-token" | "auth_token" => "AUTH_TOKEN".to_string(),
        "token" => "TOKEN".to_string(),
        _ => {
            let norm = sanitize_env_name(param_name, "");
            if norm.is_empty() {
                "API_KEY".to_string()
            } else {
                norm
            }
        }
    }
}

pub(super) fn parse_security_requirements(val: Option<&Value>) -> Option<Vec<Vec<String>>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for req in arr {
        if let Some(obj) = req.as_object() {
            out.push(obj.keys().cloned().collect());
        }
    }
    Some(out)
}

pub(super) fn apply_security(
    op_label: &str,
    effective_security: Option<&[Vec<String>]>,
    schemes: &BTreeMap<String, SchemeEntry>,
    headers: &mut Vec<(String, String)>,
    query_pairs: &mut Vec<String>,
    env_vars: &mut BTreeSet<String>,
) -> Result<(), OpenApiImportError> {
    // If `security` is explicitly `[]`, no auth is required.
    // If `security` is omitted entirely, fall back to all defined schemes.
    let selected_names: Vec<&str> = match effective_security {
        Some([]) => return Ok(()),
        Some(reqs) => {
            for name in reqs.iter().flatten() {
                match schemes.get(name) {
                    Some(SchemeEntry::Unresolved(reason)) => {
                        return Err(OpenApiImportError::InvalidSpec(format!(
                            "operation {op_label} requires unresolved security scheme '{name}': {reason}"
                        )));
                    }
                    None => {
                        return Err(OpenApiImportError::InvalidSpec(format!(
                            "operation {op_label} requires undefined security scheme '{name}' (missing from components.securitySchemes)"
                        )));
                    }
                    Some(SchemeEntry::Supported(_) | SchemeEntry::Unsupported) => {}
                }
            }
            let is_supported =
                |n: &String| matches!(schemes.get(n), Some(SchemeEntry::Supported(_)));
            let chosen = reqs
                .iter()
                .find(|req| !req.is_empty() && req.iter().all(is_supported))
                .or_else(|| reqs.iter().find(|req| !req.is_empty()));
            let Some(req) = chosen else {
                return Ok(());
            };
            req.iter().map(String::as_str).collect()
        }
        None => {
            if let Some((name, SchemeEntry::Unresolved(reason))) = schemes
                .iter()
                .find(|(_, entry)| matches!(entry, SchemeEntry::Unresolved(_)))
            {
                return Err(OpenApiImportError::InvalidSpec(format!(
                    "operation {op_label} inherits unresolved security scheme '{name}': {reason}"
                )));
            }
            schemes.keys().map(String::as_str).collect()
        }
    };

    for name in selected_names {
        let Some(SchemeEntry::Supported(kind)) = schemes.get(name) else {
            continue;
        };
        match kind {
            SecurityKind::Bearer => {
                upsert_header(
                    headers,
                    "Authorization".to_string(),
                    "Bearer ${AUTH_TOKEN}".to_string(),
                );
                env_vars.insert("AUTH_TOKEN".to_string());
            }
            SecurityKind::Basic => {
                upsert_header(
                    headers,
                    "Authorization".to_string(),
                    "Basic ${BASIC_AUTH}".to_string(),
                );
                env_vars.insert("BASIC_AUTH".to_string());
            }
            SecurityKind::ApiKeyHeader { name, env_var } => {
                upsert_header(headers, name.clone(), format!("${{{env_var}}}"));
                env_vars.insert(env_var.clone());
            }
            SecurityKind::ApiKeyQuery { name, env_var } => {
                query_pairs.push(format!("{name}=${{{env_var}}}"));
                env_vars.insert(env_var.clone());
            }
            SecurityKind::ApiKeyCookie { name, env_var } => {
                append_cookie_header(headers, format!("{name}=${{{env_var}}}"));
                env_vars.insert(env_var.clone());
            }
        }
    }
    Ok(())
}

pub(super) fn append_cookie_header(headers: &mut Vec<(String, String)>, pair: String) {
    let mut parts: Vec<&str> = Vec::new();
    for part in pair.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        return;
    }

    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("Cookie"))
    {
        for part in parts {
            if existing.split(';').map(str::trim).any(|p| p == part) {
                continue;
            }
            if existing.trim().is_empty() {
                existing.push_str(part);
            } else {
                existing.push_str("; ");
                existing.push_str(part);
            }
        }
    } else {
        headers.push(("Cookie".to_string(), parts.join("; ")));
    }
}
