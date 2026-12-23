//! Offline `cURL` command importer with automatic secret extraction.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::Value;
use thiserror::Error;

use loadbench_core::safety::{is_sensitive_header_name, is_sensitive_query_param};

/// Errors returned when parsing or converting a `curl` command.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CurlImportError {
    #[error("empty cURL command")]
    EmptyCommand,
    #[error("unclosed quote in cURL command")]
    UnclosedQuote,
    #[error("trailing escape '\\' in cURL command")]
    TrailingEscape,
    #[error("flag '{0}' requires a value")]
    MissingFlagValue(String),
    #[error("missing target URL in cURL command")]
    MissingUrl,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("unsupported HTTP method '{0}' (supported: GET, POST, PUT, PATCH, DELETE, HEAD)")]
    UnsupportedMethod(String),
}

/// Result of importing a `curl` command into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

impl HttpMethod {
    pub(crate) fn parse(raw: &str) -> Result<Self, CurlImportError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            "HEAD" => Ok(Self::Head),
            other => Err(CurlImportError::UnsupportedMethod(other.to_string())),
        }
    }

    pub(crate) fn yaml_key(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Head => "head",
        }
    }
}

/// Convert a `curl` command string into a schema-valid `loadbench.yaml` document,
/// rewriting captured secrets into `${ENV_VAR}` placeholders.
pub fn import_curl(command: &str) -> Result<CurlImportResult, CurlImportError> {
    let tokens = tokenize_shell(command)?;
    if tokens.is_empty() {
        return Err(CurlImportError::EmptyCommand);
    }

    let mut idx = 0usize;
    if tokens[0] == "curl" {
        idx = 1;
    }
    if idx >= tokens.len() {
        return Err(CurlImportError::MissingUrl);
    }

    let mut explicit_method: Option<HttpMethod> = None;
    let mut force_get = false;
    let mut is_json_flag = false;
    let mut url_arg: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut data_parts: Vec<String> = Vec::new();
    let mut basic_auth = false;
    let mut cookie_seen = false;
    let mut env_vars = BTreeSet::new();

    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "--" {
            idx += 1;
            if idx < tokens.len() && url_arg.is_none() {
                url_arg = Some(tokens[idx].clone());
            }
            break;
        }

        if let Some(val) = take_flag_value(&tokens, &mut idx, "-X", "--request")? {
            explicit_method = Some(HttpMethod::parse(&val)?);
        } else if let Some(val) = take_flag_value(&tokens, &mut idx, "-H", "--header")? {
            if let Some((name, value)) = parse_header(&val) {
                upsert_header(&mut headers, name, value);
            }
        } else if let Some(_val) = take_flag_value(&tokens, &mut idx, "-b", "--cookie")? {
            cookie_seen = true;
        } else if let Some(val) = take_flag_value(&tokens, &mut idx, "-A", "--user-agent")? {
            upsert_header(&mut headers, "User-Agent".to_string(), val);
        } else if let Some(_val) = take_flag_value(&tokens, &mut idx, "-u", "--user")? {
            basic_auth = true;
        } else if let Some(val) = take_flag_value(&tokens, &mut idx, "-d", "--data")? {
            data_parts.push(val);
        } else if let Some(val) = take_long_flag_value(&tokens, &mut idx, "--data-raw")? {
            data_parts.push(val);
        } else if let Some(val) = take_long_flag_value(&tokens, &mut idx, "--data-binary")? {
            data_parts.push(val);
        } else if let Some(val) = take_long_flag_value(&tokens, &mut idx, "--data-urlencode")? {
            data_parts.push(val);
        } else if let Some(val) = take_long_flag_value(&tokens, &mut idx, "--json")? {
            is_json_flag = true;
            data_parts.push(val);
        } else if let Some(val) = take_long_flag_value(&tokens, &mut idx, "--url")? {
            url_arg = Some(val);
        } else if tok == "-G" || tok == "--get" {
            force_get = true;
            idx += 1;
        } else if tok == "-I" || tok == "--head" {
            explicit_method = Some(HttpMethod::Head);
            idx += 1;
        } else if is_ignored_valued_flag(tok) {
            idx += 1;
            if idx >= tokens.len() {
                return Err(CurlImportError::MissingFlagValue(tok.clone()));
            }
            idx += 1;
        } else if tok.starts_with('-') {
            // Skip common boolean flags (e.g., -s, -v, -L, -k, --compressed) or --flag=val.
            idx += 1;
        } else {
            if url_arg.is_none() {
                url_arg = Some(tok.clone());
            }
            idx += 1;
        }
    }

    let raw_url = url_arg.ok_or(CurlImportError::MissingUrl)?;

    if is_json_flag {
        if !has_header(&headers, "Content-Type") {
            upsert_header(
                &mut headers,
                "Content-Type".to_string(),
                "application/json".to_string(),
            );
        }
        if !has_header(&headers, "Accept") {
            upsert_header(
                &mut headers,
                "Accept".to_string(),
                "application/json".to_string(),
            );
        }
    }

    if basic_auth && !has_header(&headers, "Authorization") {
        upsert_header(
            &mut headers,
            "Authorization".to_string(),
            "Basic ${BASIC_AUTH}".to_string(),
        );
        env_vars.insert("BASIC_AUTH".to_string());
    }

    if cookie_seen {
        upsert_header(&mut headers, "Cookie".to_string(), "${COOKIE}".to_string());
        env_vars.insert("COOKIE".to_string());
    }

    // Rewrite sensitive headers in place.
    for (name, value) in &mut headers {
        rewrite_sensitive_header(name, value, &mut env_vars);
    }

    let (method, body_str) = if force_get {
        (HttpMethod::Get, None)
    } else if !data_parts.is_empty() {
        let joined = data_parts.join("&");
        (explicit_method.unwrap_or(HttpMethod::Post), Some(joined))
    } else {
        (explicit_method.unwrap_or(HttpMethod::Get), None)
    };

    let parsed_url = parse_url(&raw_url)?;
    let extra_query = if force_get && !data_parts.is_empty() {
        Some(data_parts.join("&"))
    } else {
        None
    };

    let path_and_query = build_path_and_query(
        &parsed_url.path,
        parsed_url.query.as_deref(),
        extra_query.as_deref(),
        &mut env_vars,
    );

    let json_body = body_str.as_deref().and_then(|raw| {
        let content_type_is_json = is_json_flag || header_is_json(&headers);
        if content_type_is_json {
            serde_json::from_str::<Value>(raw)
                .ok()
                .filter(|v| matches!(v, Value::Object(_) | Value::Array(_)))
        } else {
            None
        }
    });

    let yaml = render_yaml(
        &parsed_url.target,
        &parsed_url.host,
        method,
        &path_and_query,
        &headers,
        json_body.as_ref(),
        if json_body.is_none() {
            body_str.as_deref()
        } else {
            None
        },
    );

    Ok(CurlImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
    })
}

fn tokenize_shell(input: &str) -> Result<Vec<String>, CurlImportError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek().copied() {
                Some('\n') => {
                    chars.next();
                }
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                Some(next) => {
                    chars.next();
                    current.push(next);
                    in_token = true;
                }
                None => return Err(CurlImportError::TrailingEscape),
            },
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => current.push(ch),
                        None => return Err(CurlImportError::UnclosedQuote),
                    }
                }
            }
            '"' => {
                in_token = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('\n') => {}
                            Some('\r') => {
                                if chars.peek() == Some(&'\n') {
                                    chars.next();
                                }
                            }
                            Some(escaped @ ('"' | '\\' | '$' | '`')) => current.push(escaped),
                            Some(other) => {
                                current.push('\\');
                                current.push(other);
                            }
                            None => return Err(CurlImportError::UnclosedQuote),
                        },
                        Some(ch) => current.push(ch),
                        None => return Err(CurlImportError::UnclosedQuote),
                    }
                }
            }
            '$' if chars.peek() == Some(&'\'') => {
                chars.next();
                in_token = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some('\\') => match chars.next() {
                            Some('n') => current.push('\n'),
                            Some('r') => current.push('\r'),
                            Some('t') => current.push('\t'),
                            Some('\\') => current.push('\\'),
                            Some('\'') => current.push('\''),
                            Some(other) => {
                                current.push('\\');
                                current.push(other);
                            }
                            None => return Err(CurlImportError::UnclosedQuote),
                        },
                        Some(ch) => current.push(ch),
                        None => return Err(CurlImportError::UnclosedQuote),
                    }
                }
            }
            ch => {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

fn take_flag_value(
    tokens: &[String],
    idx: &mut usize,
    short: &str,
    long: &str,
) -> Result<Option<String>, CurlImportError> {
    let tok = &tokens[*idx];
    if tok == short || tok == long {
        *idx += 1;
        if *idx >= tokens.len() {
            return Err(CurlImportError::MissingFlagValue(tok.clone()));
        }
        let val = tokens[*idx].clone();
        *idx += 1;
        return Ok(Some(val));
    }
    if let Some(rest) = tok.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
        *idx += 1;
        return Ok(Some(rest.to_string()));
    }
    if tok.starts_with(short) && tok.len() > short.len() {
        let rest = &tok[short.len()..];
        *idx += 1;
        return Ok(Some(rest.to_string()));
    }
    Ok(None)
}

fn take_long_flag_value(
    tokens: &[String],
    idx: &mut usize,
    long: &str,
) -> Result<Option<String>, CurlImportError> {
    let tok = &tokens[*idx];
    if tok == long {
        *idx += 1;
        if *idx >= tokens.len() {
            return Err(CurlImportError::MissingFlagValue(tok.clone()));
        }
        let val = tokens[*idx].clone();
        *idx += 1;
        return Ok(Some(val));
    }
    if let Some(rest) = tok.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
        *idx += 1;
        return Ok(Some(rest.to_string()));
    }
    Ok(None)
}

fn is_ignored_valued_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-m" | "--max-time"
            | "--connect-timeout"
            | "--retry"
            | "--retry-delay"
            | "-o"
            | "--output"
            | "-e"
            | "--referer"
            | "--resolve"
            | "--cacert"
            | "--cert"
            | "--key"
    )
}

fn parse_header(raw: &str) -> Option<(String, String)> {
    let (name, value) = raw.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), value.trim().to_string()))
}

fn has_header(headers: &[(String, String)], target: &str) -> bool {
    headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(target))
}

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

pub(crate) fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s.replace('"', "\\\"")))
}

fn render_yaml(
    target: &str,
    host: &str,
    method: HttpMethod,
    path_and_query: &str,
    headers: &[(String, String)],
    json_body: Option<&Value>,
    raw_body: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"http\"");
    let _ = writeln!(out, "target: {}", yaml_quote(target));
    let _ = writeln!(out);
    let _ = writeln!(out, "safety:");
    let _ = writeln!(out, "  allow_hosts: [{}]", yaml_quote(host));
    let _ = writeln!(out);
    let _ = writeln!(out, "phases:");
    let _ = writeln!(out, "  - name: \"default\"");
    let _ = writeln!(out, "    executor: \"constant-arrival-rate\"");
    let _ = writeln!(out, "    rate: 10");
    let _ = writeln!(out, "    duration: \"30s\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "scenarios:");
    let _ = writeln!(out, "  - name: \"imported_curl\"");
    let _ = writeln!(out, "    steps:");
    let _ = writeln!(out, "      - name: \"request_1\"");
    let _ = writeln!(
        out,
        "        {}: {}",
        method.yaml_key(),
        yaml_quote(path_and_query)
    );

    if !headers.is_empty() {
        let _ = writeln!(out, "        headers:");
        for (k, v) in headers {
            let _ = writeln!(out, "          {}: {}", yaml_quote(k), yaml_quote(v));
        }
    }

    if let Some(json_val) = json_body {
        let _ = writeln!(out, "        json:");
        write_yaml_value(&mut out, json_val, 10);
    } else if let Some(body) = raw_body {
        let _ = writeln!(out, "        body: {}", yaml_quote(body));
    }

    out
}

pub(crate) fn write_yaml_value(out: &mut String, val: &Value, indent: usize) {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => {
            let _ = writeln!(out, "{pad}null");
        }
        Value::Bool(b) => {
            let _ = writeln!(out, "{pad}{b}");
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{pad}{n}");
        }
        Value::String(s) => {
            let _ = writeln!(out, "{pad}{}", yaml_quote(s));
        }
        Value::Array(items) => {
            if items.is_empty() {
                let _ = writeln!(out, "{pad}[]");
            } else {
                for item in items {
                    match item {
                        Value::Object(_) | Value::Array(_) => {
                            let _ = writeln!(out, "{pad}-");
                            write_yaml_value(out, item, indent + 2);
                        }
                        scalar => {
                            let _ = writeln!(out, "{pad}- {}", format_scalar(scalar));
                        }
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                let _ = writeln!(out, "{pad}{{}}");
            } else {
                for (k, v) in map {
                    match v {
                        Value::Object(m) if !m.is_empty() => {
                            let _ = writeln!(out, "{pad}{}:", yaml_quote(k));
                            write_yaml_value(out, v, indent + 2);
                        }
                        Value::Array(a) if !a.is_empty() => {
                            let _ = writeln!(out, "{pad}{}:", yaml_quote(k));
                            write_yaml_value(out, v, indent + 2);
                        }
                        Value::Object(_) => {
                            let _ = writeln!(out, "{pad}{}: {{}}", yaml_quote(k));
                        }
                        Value::Array(_) => {
                            let _ = writeln!(out, "{pad}{}: []", yaml_quote(k));
                        }
                        scalar => {
                            let _ =
                                writeln!(out, "{pad}{}: {}", yaml_quote(k), format_scalar(scalar));
                        }
                    }
                }
            }
        }
    }
}

fn format_scalar(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => yaml_quote(s),
        _ => unreachable!("format_scalar called with non-scalar"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_core::config;

    #[test]
    fn sensitive_query_env_var_covers_boundary_names_without_hash_false_positive() {
        for (param, expected) in [
            ("session_token", Some("SESSION_TOKEN")),
            ("sessionToken", Some("SESSIONTOKEN")),
            ("session%5Ftoken", Some("SESSION_TOKEN")),
            ("password", Some("PASSWORD")),
            ("q%23key", None),
            ("q#key", None),
            ("page", None),
        ] {
            assert_eq!(
                sensitive_query_env_var(param).as_deref(),
                expected,
                "param={param}"
            );
        }
    }

    #[test]
    fn issue_4_ac_rewrites_auth_cookie_and_api_key_and_validates() {
        let cmd = r#"curl -H "Authorization: Bearer tok_123" -H "Cookie: sid=abc" "https://api.example.com/v1/items?api_key=xyz""#;
        let res = import_curl(cmd).expect("import should succeed");

        assert!(res.yaml.contains("${AUTH_TOKEN}"));
        assert!(res.yaml.contains("${COOKIE}"));
        assert!(res.yaml.contains("${API_KEY}"));
        assert!(!res.yaml.contains("tok_123"));
        assert!(!res.yaml.contains("sid=abc"));
        assert!(!res.yaml.contains("xyz"));
        assert_eq!(
            res.required_env_vars,
            vec![
                "API_KEY".to_string(),
                "AUTH_TOKEN".to_string(),
                "COOKIE".to_string()
            ]
        );

        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn supports_post_json_flag_and_x_api_key_and_user_agent() {
        let cmd = r#"curl -X POST https://api.example.com/v1/orders \
            -H 'X-API-Key: super_secret_key' \
            -A 'loadbench-test/1.0' \
            --json '{"item":"widget","qty":2}'"#;
        let res = import_curl(cmd).expect("import should succeed");

        assert!(res.yaml.contains("post: \"/v1/orders\""));
        assert!(res.yaml.contains("\"${API_KEY}\""));
        assert!(!res.yaml.contains("super_secret_key"));
        assert!(res.yaml.contains("User-Agent"));
        assert!(res.yaml.contains("loadbench-test/1.0"));
        assert!(res.yaml.contains("json:"));
        assert!(res.yaml.contains("\"item\": \"widget\""));
        assert!(res.yaml.contains("\"qty\": 2"));
        assert_eq!(res.required_env_vars, vec!["API_KEY".to_string()]);

        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn supports_data_raw_data_binary_and_implies_post() {
        let cmd = r#"curl --data-raw 'hello=world&n=1' https://example.com/submit"#;
        let res = import_curl(cmd).expect("import should succeed");
        assert!(res.yaml.contains("post: \"/submit\""));
        assert!(res.yaml.contains("body: \"hello=world&n=1\""));
        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");

        let cmd_bin = r#"curl -X PUT --data-binary '{"ok":true}' -H 'Content-Type: application/json' https://example.com/put"#;
        let res_bin = import_curl(cmd_bin).expect("import should succeed");
        assert!(res_bin.yaml.contains("put: \"/put\""));
        assert!(res_bin.yaml.contains("json:"));
        config::validate_str(&res_bin.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn supports_cookie_flag_basic_auth_and_sensitive_query_params() {
        let cmd = r#"curl -u alice:secretpass -b 'session=s123' 'https://example.com/search?q=rust&key=k1&token=t1&sig=s1'"#;
        let res = import_curl(cmd).expect("import should succeed");

        assert!(res.yaml.contains("Basic ${BASIC_AUTH}"));
        assert!(res.yaml.contains("${COOKIE}"));
        assert!(res.yaml.contains("q=rust"));
        assert!(res.yaml.contains("key=${API_KEY}"));
        assert!(res.yaml.contains("token=${TOKEN}"));
        assert!(res.yaml.contains("sig=${SIG}"));
        assert!(!res.yaml.contains("alice:secretpass"));
        assert!(!res.yaml.contains("s123"));
        assert!(!res.yaml.contains("k1"));
        assert!(!res.yaml.contains("t1"));
        assert!(!res.yaml.contains("=s1"));
        assert_eq!(
            res.required_env_vars,
            vec![
                "API_KEY".to_string(),
                "BASIC_AUTH".to_string(),
                "COOKIE".to_string(),
                "SIG".to_string(),
                "TOKEN".to_string(),
            ]
        );

        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn supports_get_flag_with_data_params() {
        let cmd = r#"curl -G -d "page=2" -d "api_key=rawkey" https://example.com/list"#;
        let res = import_curl(cmd).expect("import should succeed");

        assert!(
            res.yaml
                .contains("get: \"/list?page=2&api_key=${API_KEY}\"")
        );
        assert!(!res.yaml.contains("rawkey"));
        assert!(!res.yaml.contains("body:"));
        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn supports_inline_short_flags_and_head_and_delete() {
        let cmd = r#"curl -XDELETE -H"X-API-Key: sec" -I https://example.com:8443/item/1"#;
        let res = import_curl(cmd).expect("import should succeed");
        assert!(res.yaml.contains("target: \"https://example.com:8443\""));
        assert!(res.yaml.contains("allow_hosts: [\"example.com\"]"));
        assert!(res.yaml.contains("head: \"/item/1\""));
        assert!(!res.yaml.contains("sec"));
        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");
    }

    #[test]
    fn rejects_invalid_inputs_cleanly() {
        assert_eq!(import_curl("   "), Err(CurlImportError::EmptyCommand));
        assert_eq!(
            import_curl("curl 'https://example.com"),
            Err(CurlImportError::UnclosedQuote)
        );
        assert_eq!(
            import_curl("curl -X"),
            Err(CurlImportError::MissingFlagValue("-X".to_string()))
        );
        assert_eq!(import_curl("curl -s -v"), Err(CurlImportError::MissingUrl));
        assert_eq!(
            import_curl("curl -X OPTIONS https://example.com"),
            Err(CurlImportError::UnsupportedMethod("OPTIONS".to_string()))
        );
    }

    #[test]
    fn import_curl_strips_userinfo_from_target_and_preserves_at_in_path_and_query() {
        let cmd =
            "curl 'https://user:s3cr3t@api.example.com:8443/users/@alice?contact=bob@example.com'";
        let res = import_curl(cmd).expect("import should succeed");
        assert!(
            res.yaml
                .contains("target: \"https://api.example.com:8443\"")
        );
        assert!(res.yaml.contains("allow_hosts: [\"api.example.com\"]"));
        assert!(
            res.yaml
                .contains("get: \"/users/@alice?contact=bob@example.com\"")
        );
        assert!(!res.yaml.contains("user:s3cr3t"));
        assert!(!res.yaml.contains("s3cr3t"));
        config::validate_str(&res.yaml).expect("generated YAML must pass schema validation");

        let cmd_no_port = "curl 'https://user:s3cr3t@api.example.com/v1'";
        let res_no_port = import_curl(cmd_no_port).expect("import without port should succeed");
        assert!(
            res_no_port
                .yaml
                .contains("target: \"https://api.example.com\"")
        );
        assert!(!res_no_port.yaml.contains("s3cr3t"));
        config::validate_str(&res_no_port.yaml).expect("no-port YAML must pass validation");

        let cmd_ipv6 = "curl 'http://user:s3cr3t@[::1]:8080/v1/@me?at=x@y'";
        let res_ipv6 = import_curl(cmd_ipv6).expect("import IPv6 should succeed");
        assert!(res_ipv6.yaml.contains("target: \"http://[::1]:8080\""));
        assert!(res_ipv6.yaml.contains("allow_hosts: [\"::1\"]"));
        assert!(res_ipv6.yaml.contains("get: \"/v1/@me?at=x@y\""));
        assert!(!res_ipv6.yaml.contains("s3cr3t"));
        config::validate_str(&res_ipv6.yaml).expect("IPv6 YAML must pass validation");
    }
}
