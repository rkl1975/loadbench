//! Spec assembly and secret-redacting body conversion for collection importers.

use std::collections::BTreeSet;

use serde_json::Value;

use loadbench_core::safety::is_sensitive_field_name;

use super::types::{
    Auth, Body, CollectionImportError, CollectionImportResult, MAX_IMPORTED_STEPS, Request,
};
use super::url_templates::{
    convert_templates, decode_query_component, encode, rewrite_named, split_url,
};
use crate::common::{
    ImportedBody, ImportedScenario, ImportedStep, collect_env_vars, render_http_spec,
    rewrite_secret_header, rewrite_secret_json, unique_name,
};
use crate::curl::{HttpMethod, build_path_and_query, env_var_name, upsert_header};

/// Build a `kind: http` spec from collection requests.
pub(crate) fn build_spec(
    scenario: &str,
    requests: Vec<Request>,
    mut notes: Vec<String>,
) -> Result<CollectionImportResult, CollectionImportError> {
    let mut env_vars = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    let mut base_target: Option<String> = None;
    let mut used = BTreeSet::new();
    let mut steps = Vec::new();
    let total = requests.len();
    let mut dynamic_host = false;

    for request in requests.into_iter().take(MAX_IMPORTED_STEPS) {
        let Ok(method) = HttpMethod::parse(&request.method) else {
            notes.push(format!("skipped '{}': unsupported method", request.name));
            continue;
        };
        let url = convert_templates(&request.url, &mut env_vars);
        let (target, host, path, url_query) = match split_url(&url) {
            Ok(parts) => parts,
            Err(_) => {
                notes.push(format!("skipped '{}': unsupported URL", request.name));
                continue;
            }
        };
        match host {
            Some(host) => {
                hosts.insert(host);
            }
            None => dynamic_host = true,
        }

        let mut pairs: Vec<(String, String)> = request
            .query
            .iter()
            .map(|(k, v)| (k.clone(), convert_templates(v, &mut env_vars)))
            .collect();
        if let Some(Auth::ApiKeyQuery(key)) = &request.auth {
            let var = env_var_name(key);
            pairs.push((key.clone(), format!("${{{var}}}")));
            env_vars.insert(var);
        }
        let mut query_parts: Vec<String> = Vec::new();
        for pair in url_query.as_deref().unwrap_or("").split('&') {
            match pair.split_once('=') {
                Some((k, v)) => {
                    let k = decode_query_component(k);
                    let v = decode_query_component(v);
                    let v = rewrite_named(&k, v, &mut env_vars);
                    query_parts.push(format!("{}={}", encode(&k), encode(&v)));
                }
                None if !pair.is_empty() => {
                    query_parts.push(encode(&decode_query_component(pair)));
                }
                None => {}
            }
        }
        for (k, v) in pairs {
            let v = rewrite_named(&k, v, &mut env_vars);
            let part = format!("{}={}", encode(&k), encode(&v));
            if !query_parts.contains(&part) {
                query_parts.push(part);
            }
        }
        let query = query_parts.join("&");
        let path = build_path_and_query(&path, Some(&query), None, &mut env_vars);

        let mut headers = Vec::new();
        match &request.auth {
            Some(Auth::Bearer) => headers.push(("Authorization".into(), "Bearer x".to_string())),
            Some(Auth::Basic) => headers.push(("Authorization".into(), "Basic x".to_string())),
            Some(Auth::ApiKeyHeader(name)) => {
                let var = env_var_name(name);
                headers.push((name.clone(), format!("${{{var}}}")));
            }
            Some(Auth::ApiKeyQuery(_)) | None => {}
        }
        for (name, value) in &request.headers {
            let value = convert_templates(value, &mut env_vars);
            upsert_header(&mut headers, name.clone(), value);
        }
        let (body, content_type) = build_body(request.body, &mut env_vars);
        if let Some(content_type) = content_type
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("Content-Type".to_string(), content_type));
        }
        for (name, value) in &mut headers {
            rewrite_secret_header(name, value, &mut env_vars);
            collect_env_vars(value, &mut env_vars);
        }

        let base = base_target.get_or_insert_with(|| target.clone());
        let path = if *base == target {
            path
        } else {
            format!("{target}{path}")
        };
        steps.push(ImportedStep {
            name: unique_name(&request.name, "request", &mut used),
            method,
            path,
            headers,
            body,
            checks: Vec::new(),
        });
    }
    if total > MAX_IMPORTED_STEPS {
        notes.push(format!(
            "{} of {total} requests omitted",
            total - MAX_IMPORTED_STEPS
        ));
    }
    let target = base_target.ok_or(CollectionImportError::NoRequests)?;
    if steps.is_empty() {
        return Err(CollectionImportError::NoRequests);
    }
    if dynamic_host {
        // A literal allow-list would reject hosts that are only known once variables resolve.
        hosts.clear();
    }
    let scenarios = [ImportedScenario {
        name: scenario.to_string(),
        weight: None,
        steps,
    }];
    let yaml = render_http_spec(&target, &hosts, &notes, &scenarios);
    // Skipped requests may have contributed variables that the spec never uses.
    let mut referenced = BTreeSet::new();
    collect_env_vars(&yaml, &mut referenced);
    Ok(CollectionImportResult {
        yaml,
        required_env_vars: referenced.into_iter().collect(),
    })
}

const PLACEHOLDER_MARK: &str = "__loadbench_placeholder__";

/// Parse JSON whose bare `${VAR}` values are not quoted, by quoting them with a marker.
fn parse_with_placeholders(text: &str) -> Option<Value> {
    let mut quoted = String::with_capacity(text.len());
    let mut rest = text;
    let mut in_string = false;
    let mut escaped = false;
    while let Some(c) = rest.chars().next() {
        if !in_string && rest.starts_with("${") {
            let end = rest.find('}')?;
            quoted.push('"');
            quoted.push_str(PLACEHOLDER_MARK);
            quoted.push_str(&rest[..=end]);
            quoted.push('"');
            rest = &rest[end + 1..];
            continue;
        }
        if in_string && c == '\\' && !escaped {
            escaped = true;
        } else {
            if c == '"' && !escaped {
                in_string = !in_string;
            }
            escaped = false;
        }
        quoted.push(c);
        rest = &rest[c.len_utf8()..];
    }
    serde_json::from_str(&quoted).ok()
}

fn unquote_placeholders(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut rest = json;
    let needle = format!("\"{PLACEHOLDER_MARK}");
    while let Some(at) = rest.find(&needle) {
        out.push_str(&rest[..at]);
        let after = &rest[at + needle.len()..];
        let Some(end) = after.find("}\"") else { break };
        out.push_str(&after[..=end]);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Last resort for bodies that are not JSON even after quoting placeholders: replace the value of
/// any `"<sensitive key>": "<literal>"` pair.
fn redact_raw_secrets(text: &str, env_vars: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let Some(len) = rest[start + 1..].find('"') else {
            break;
        };
        let key = &rest[start + 1..start + 1 + len];
        let after_key = &rest[start + len + 2..];
        let trimmed = after_key.trim_start();
        out.push_str(&rest[..start + len + 2]);
        if let Some(value_part) = trimmed.strip_prefix(':').map(str::trim_start)
            && value_part.starts_with('"')
            && is_sensitive_field_name(key)
            && let Some(vlen) = value_part[1..].find('"')
            && !value_part[1..1 + vlen].starts_with("${")
        {
            let var = env_var_name(key);
            env_vars.insert(var.clone());
            out.push_str(&format!(": \"${{{var}}}\""));
            rest = &value_part[vlen + 2..];
            continue;
        }
        rest = after_key;
    }
    out.push_str(rest);
    out
}

pub(super) fn build_body(
    body: Body,
    env_vars: &mut BTreeSet<String>,
) -> (Option<ImportedBody>, Option<String>) {
    let json_type = Some("application/json".to_string());
    match body {
        Body::None => (None, None),
        Body::Json(raw) => {
            let text = convert_templates(&raw, env_vars);
            match serde_json::from_str::<Value>(&text) {
                Ok(mut value) => {
                    rewrite_secret_json(&mut value, env_vars);
                    (Some(ImportedBody::Json(value)), json_type)
                }
                // Not valid JSON, e.g. an unquoted `${VAR}`: parse with the placeholders quoted,
                // rewrite secrets, then unquote them again.
                Err(_) => match parse_with_placeholders(&text) {
                    Some(mut value) => {
                        rewrite_secret_json(&mut value, env_vars);
                        let raw = unquote_placeholders(&value.to_string());
                        (Some(ImportedBody::Raw(raw)), json_type)
                    }
                    None => (
                        Some(ImportedBody::Raw(redact_raw_secrets(&text, env_vars))),
                        json_type,
                    ),
                },
            }
        }
        Body::Text { content_type, text } => (
            Some(ImportedBody::Raw(convert_templates(&text, env_vars))),
            content_type,
        ),
        Body::Form(fields) => {
            let encoded: Vec<String> = fields
                .into_iter()
                .map(|(k, v)| {
                    let v = convert_templates(&v, env_vars);
                    let v = rewrite_named(&k, v, env_vars);
                    format!("{}={}", encode(&k), encode(&v))
                })
                .collect();
            (
                Some(ImportedBody::Raw(encoded.join("&"))),
                Some("application/x-www-form-urlencoded".to_string()),
            )
        }
        Body::GraphQl {
            query,
            variables,
            operation_name,
        } => {
            let mut payload = serde_json::Map::new();
            let query = convert_templates(&query, env_vars);
            payload.insert("query".to_string(), Value::String(query));
            if let Some(name) = operation_name.filter(|n| !n.trim().is_empty()) {
                let name = convert_templates(&name, env_vars);
                payload.insert("operationName".to_string(), Value::String(name));
            }
            if let Some(raw) = variables.filter(|v| !v.trim().is_empty()) {
                let text = convert_templates(&raw, env_vars);
                match serde_json::from_str::<Value>(&text) {
                    Ok(mut vars @ Value::Object(_)) => {
                        rewrite_secret_json(&mut vars, env_vars);
                        payload.insert("variables".to_string(), vars);
                    }
                    Ok(_) => {}
                    Err(_) => match parse_with_placeholders(&text) {
                        Some(mut vars @ Value::Object(_)) => {
                            rewrite_secret_json(&mut vars, env_vars);
                            payload.insert("variables".to_string(), vars);
                            let raw_body =
                                unquote_placeholders(&Value::Object(payload).to_string());
                            return (Some(ImportedBody::Raw(raw_body)), json_type);
                        }
                        Some(_) => {}
                        None => {
                            let redacted = redact_raw_secrets(&text, env_vars);
                            let mut base = Value::Object(payload).to_string();
                            if redacted.trim_start().starts_with('{') && base.ends_with('}') {
                                base.pop();
                                let raw_body = format!("{base},\"variables\":{redacted}}}");
                                return (Some(ImportedBody::Raw(raw_body)), json_type);
                            }
                            return (Some(ImportedBody::Raw(base)), json_type);
                        }
                    },
                }
            }
            (Some(ImportedBody::Json(Value::Object(payload))), json_type)
        }
    }
}
