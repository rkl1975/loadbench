//! URL parsing, header utilities, and sensitive parameter/header rewriting helpers.

use std::collections::BTreeSet;

use loadbench_core::safety::{is_sensitive_header_name, is_sensitive_query_param};

use super::CurlImportError;

pub(crate) fn upsert_header(headers: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(existing_name, _)| existing_name.eq_ignore_ascii_case(&name))
    {
        *existing = value;
    } else {
        headers.push((name, value));
    }
}

pub(crate) fn header_is_json(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("Content-Type")
            && value.to_ascii_lowercase().contains("application/json")
    })
}

pub(crate) fn rewrite_sensitive_header(
    name: &str,
    value: &mut String,
    env_vars: &mut BTreeSet<String>,
) {
    match name.to_ascii_lowercase().as_str() {
        "authorization" => {
            let lower = value.to_ascii_lowercase();
            if lower.starts_with("bearer ") {
                *value = "Bearer ${AUTH_TOKEN}".to_string();
                env_vars.insert("AUTH_TOKEN".to_string());
            } else if lower.starts_with("basic ") {
                *value = "Basic ${BASIC_AUTH}".to_string();
                env_vars.insert("BASIC_AUTH".to_string());
            } else {
                *value = "${AUTH_TOKEN}".to_string();
                env_vars.insert("AUTH_TOKEN".to_string());
            }
        }
        "cookie" => {
            *value = "${COOKIE}".to_string();
            env_vars.insert("COOKIE".to_string());
        }
        "x-api-key" => {
            *value = "${API_KEY}".to_string();
            env_vars.insert("API_KEY".to_string());
        }
        "proxy-authorization" => {
            *value = "${PROXY_AUTH_TOKEN}".to_string();
            env_vars.insert("PROXY_AUTH_TOKEN".to_string());
        }
        "x-auth-token" | "x-access-token" => {
            *value = "${AUTH_TOKEN}".to_string();
            env_vars.insert("AUTH_TOKEN".to_string());
        }
        _ => {}
    }
}

pub(crate) struct ParsedUrl {
    pub(crate) target: String,
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
}

pub(crate) fn parse_url(raw: &str) -> Result<ParsedUrl, CurlImportError> {
    let without_fragment = raw.split('#').next().unwrap_or(raw).trim();
    if without_fragment.is_empty() {
        return Err(CurlImportError::MissingUrl);
    }

    let (scheme, rest) = if let Some((s, r)) = without_fragment.split_once("://") {
        let scheme = s.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(CurlImportError::InvalidUrl(
                raw.to_string(),
                "only http and https schemes are supported",
            ));
        }
        (scheme, r)
    } else {
        ("https".to_string(), without_fragment)
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(CurlImportError::InvalidUrl(
            raw.to_string(),
            "missing host in URL",
        ));
    }

    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = extract_host(authority);
    if host.is_empty() {
        return Err(CurlImportError::InvalidUrl(
            raw.to_string(),
            "empty host in URL",
        ));
    }

    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q.to_string())),
        None => (path_and_query, None),
    };

    Ok(ParsedUrl {
        target: format!("{scheme}://{host_port}"),
        host: host.to_string(),
        path: path.to_string(),
        query,
    })
}

fn extract_host(authority: &str) -> &str {
    // Strip optional userinfo@ if present.
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            return &host_port[1..end];
        }
        return host_port;
    }
    host_port.split_once(':').map_or(host_port, |(h, _)| h)
}

pub(crate) fn build_path_and_query(
    path: &str,
    query: Option<&str>,
    extra_query: Option<&str>,
    env_vars: &mut BTreeSet<String>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    for raw_q in [query, extra_query].into_iter().flatten() {
        if raw_q.is_empty() {
            continue;
        }
        for pair in raw_q.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if let Some(env_name) = sensitive_query_env_var(k) {
                    env_vars.insert(env_name.to_string());
                    parts.push(format!("{k}=${{{env_name}}}"));
                } else {
                    parts.push(format!("{k}={v}"));
                }
            } else {
                parts.push(pair.to_string());
            }
        }
    }

    if parts.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", parts.join("&"))
    }
}

pub(crate) fn sensitive_query_env_var(param: &str) -> Option<String> {
    let canonical = match param.to_ascii_lowercase().as_str() {
        "api_key" | "apikey" | "key" => Some("API_KEY"),
        "token" => Some("TOKEN"),
        "access_token" => Some("ACCESS_TOKEN"),
        "auth_token" => Some("AUTH_TOKEN"),
        "sig" | "signature" => Some("SIG"),
        "secret" => Some("SECRET"),
        "client_secret" => Some("CLIENT_SECRET"),
        _ => None,
    };
    canonical
        .map(str::to_string)
        .or_else(|| sensitive_import_query_env_var(param))
}

fn sensitive_import_query_env_var(param: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(param)
        .decode_utf8_lossy()
        .replace('+', " ");
    (is_sensitive_query_param(param)
        || is_sensitive_header_name(param)
        || is_sensitive_query_param(&decoded)
        || is_sensitive_header_name(&decoded)
        || has_sensitive_marker_with_boundary(&decoded))
    .then(|| env_var_name(&decoded))
}

fn has_sensitive_marker_with_boundary(param: &str) -> bool {
    const MARKERS: [&str; 6] = ["token", "jwt", "secret", "password", "key", "cookie"];
    let lower = param.trim().to_ascii_lowercase();
    lower
        .split(|c: char| matches!(c, '_' | '-' | '.') || c.is_whitespace())
        .any(|part| MARKERS.contains(&part))
        || MARKERS
            .iter()
            .any(|marker| ends_with_camel_marker(param.trim(), marker))
}

fn ends_with_camel_marker(param: &str, marker: &str) -> bool {
    if param.len() <= marker.len() || !param.to_ascii_lowercase().ends_with(marker) {
        return false;
    }
    let boundary = param.len() - marker.len();
    param.as_bytes()[boundary].is_ascii_uppercase()
}

/// Convert an arbitrary identifier into a valid `${ENV_VAR}` name.
pub(crate) fn env_var_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if !out.starts_with(|c: char| c.is_ascii_uppercase() || c == '_') {
        out.insert(0, '_');
    }
    out
}
