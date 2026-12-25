//! Flag and request parser for tokenized `cURL` commands.

use std::collections::BTreeSet;

use serde_json::Value;

use super::tokenizer::tokenize_shell;
use super::url_secrets::{
    build_path_and_query, header_is_json, parse_url, rewrite_sensitive_header, upsert_header,
};
use super::yaml_emit::render_yaml;
use super::{CurlImportError, CurlImportResult, HttpMethod};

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
