//! Request model shared by the Insomnia and Bruno collection importers.

use std::collections::BTreeSet;

use serde_json::Value;
use thiserror::Error;

use super::common::{
    ImportedBody, ImportedScenario, ImportedStep, collect_env_vars, env_var_name, render_http_spec,
    rewrite_secret_header, rewrite_secret_json, strip_userinfo, unique_name,
};
use super::curl::{HttpMethod, build_path_and_query, parse_url, upsert_header};
use loadbench_core::safety::{is_sensitive_field_name, is_sensitive_header_name};

/// Maximum steps written from one collection.
pub const MAX_IMPORTED_STEPS: usize = 200;
/// Maximum size of one collection file.
pub const MAX_COLLECTION_BYTES: u64 = 16 * 1024 * 1024;

/// Errors returned when importing an API collection.
#[derive(Debug, Error)]
pub enum CollectionImportError {
    #[error("failed to read '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("'{path}' exceeds {MAX_COLLECTION_BYTES} bytes")]
    TooLarge { path: String },
    #[error("invalid collection: {0}")]
    Invalid(String),
    #[error("collection contains no importable HTTP requests")]
    NoRequests,
}

/// Result of importing an API collection into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

/// Credentials attached to a request. Values are never copied into the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Auth {
    Bearer,
    Basic,
    ApiKeyHeader(String),
    ApiKeyQuery(String),
}

#[derive(Debug, Clone, Default)]
pub(crate) enum Body {
    #[default]
    None,
    Json(String),
    Text {
        content_type: Option<String>,
        text: String,
    },
    Form(Vec<(String, String)>),
    GraphQl {
        query: String,
        variables: Option<String>,
        operation_name: Option<String>,
    },
}

/// One request read from a collection, before secret rewriting.
#[derive(Debug, Clone, Default)]
pub(crate) struct Request {
    pub(crate) name: String,
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) auth: Option<Auth>,
    pub(crate) body: Body,
}

/// Read a collection file with a size cap.
pub(crate) fn read_capped(path: &std::path::Path) -> Result<String, CollectionImportError> {
    let io = |source| CollectionImportError::Io {
        path: path.display().to_string(),
        source,
    };
    if std::fs::metadata(path).map_err(io)?.len() > MAX_COLLECTION_BYTES {
        return Err(CollectionImportError::TooLarge {
            path: path.display().to_string(),
        });
    }
    std::fs::read_to_string(path).map_err(io)
}

/// Convert `{{ var }}` / `{% tag %}` collection templates into `${ENV_VAR}` placeholders.
///
/// Collection variable *values* are never inlined: they routinely hold credentials under
/// innocuous names.
fn convert_templates(raw: &str, env_vars: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        let next = [("{{", "}}"), ("{%", "%}")]
            .into_iter()
            .filter_map(|(open, close)| rest.find(open).map(|at| (at, open, close)))
            .min();
        let Some((at, open, close)) = next else { break };
        let inner_start = at + open.len();
        let Some(len) = rest[inner_start..].find(close) else {
            break;
        };
        out.push_str(&rest[..at]);
        let inner = rest[inner_start..inner_start + len].trim();
        let name = inner
            .strip_prefix("_.")
            .unwrap_or(inner)
            .trim_start_matches('$')
            .split(|c: char| c.is_whitespace() || c == '|')
            .next()
            .unwrap_or_default();
        let var = if name.is_empty() {
            "VALUE".to_string()
        } else {
            env_var_name(name)
        };
        out.push_str(&format!("${{{var}}}"));
        env_vars.insert(var);
        rest = &rest[inner_start + len + close.len()..];
    }
    // An unterminated `{{` would otherwise be parsed as a loadbench template.
    out.push_str(&rest.replace("{{", "{ {"));
    out
}

/// Split a converted URL into `(target, host, path, query)`, dropping userinfo.
fn split_url(
    url: &str,
) -> Result<(String, Option<String>, String, Option<String>), CollectionImportError> {
    let url = url.split('#').next().unwrap_or(url).trim();
    if let Some(after) = url.strip_prefix("${") {
        let end = after
            .find('}')
            .ok_or_else(|| CollectionImportError::Invalid("malformed URL template".to_string()))?;
        let (target, rest) = url.split_at(2 + end + 1);
        // `${HOST}:8080/x` or `${A}${B}/x`: everything before the path belongs to the target.
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (suffix, tail) = rest.split_at(split);
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (tail, None),
        };
        let path = if path.is_empty() { "/" } else { path };
        return Ok((format!("{target}{suffix}"), None, path.to_string(), query));
    }
    let parsed = parse_url(url).map_err(|e| CollectionImportError::Invalid(e.to_string()))?;
    let target = strip_userinfo(&parsed.target);
    let host = (!parsed.host.contains("${")).then_some(parsed.host);
    Ok((target, host, parsed.path, parsed.query))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_query_component(raw: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some(rel_end) = bytes[i + 2..].iter().position(|&b| b == b'}')
        {
            let end = i + 2 + rel_end;
            out.extend_from_slice(&bytes[i..=end]);
            i = end + 1;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode(raw: &str) -> String {
    // Keep `${VAR}` placeholders intact; encode everything around them.
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.extend(url::form_urlencoded::byte_serialize(
            &rest.as_bytes()[..start],
        ));
        let Some(end) = rest[start..].find('}') else {
            // Unterminated `${`: the prefix is already written, encode the remainder once.
            rest = &rest[start..];
            break;
        };
        out.push_str(&rest[start..=start + end]);
        rest = &rest[start + end + 1..];
    }
    out.extend(url::form_urlencoded::byte_serialize(rest.as_bytes()));
    out
}

/// Rewrite a named value to a placeholder when its name looks sensitive.
fn rewrite_named(name: &str, value: String, env_vars: &mut BTreeSet<String>) -> String {
    let sensitive = is_sensitive_field_name(name) || is_sensitive_header_name(name);
    if sensitive && !value.is_empty() && !value.starts_with("${") {
        let var = env_var_name(name);
        env_vars.insert(var.clone());
        return format!("${{{var}}}");
    }
    value
}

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

fn build_body(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_become_env_placeholders() {
        let mut env = BTreeSet::new();
        for (raw, want) in [
            ("{{ base_url }}/a", "${BASE_URL}/a"),
            ("{{_.api.key}}", "${API_KEY}"),
            ("{{$guid}}", "${GUID}"),
            ("a {% uuid 'v4' %} b", "a ${UUID} b"),
            ("{{}}", "${VALUE}"),
            ("{{open", "{ {open"),
            ("plain", "plain"),
        ] {
            assert_eq!(convert_templates(raw, &mut env), want);
        }
        assert!(env.contains("BASE_URL") && env.contains("API_KEY"));
    }

    #[test]
    fn unparseable_json_bodies_still_hide_secrets() {
        let mut env = BTreeSet::new();
        let raw = r#"{"user":"admin","password":"hunter2","otp": {{otp}}, "note":"a \"q\" b"}"#;
        let (body, _) = build_body(Body::Json(raw.to_string()), &mut env);
        let Some(ImportedBody::Raw(text)) = body else {
            panic!("expected raw body")
        };
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains(r#""otp":${OTP}"#), "{text}");
        assert!(text.contains(r#""password":"${PASSWORD}""#), "{text}");
        assert!(text.contains(r#"a \"q\" b"#), "{text}");

        // Not JSON even with placeholders quoted: fall back to key/value redaction.
        let broken = r#"{"token": "abc123", "x": [1, {{a}}"#;
        let (body, _) = build_body(Body::Json(broken.to_string()), &mut env);
        let Some(ImportedBody::Raw(text)) = body else {
            panic!("expected raw body")
        };
        assert!(!text.contains("abc123"), "{text}");
        assert!(env.contains("PASSWORD") && env.contains("TOKEN"));
    }

    #[test]
    fn urls_split_without_leaking_userinfo() {
        let parts = split_url("https://user:pw@a.example.com:8443/x?y=1#frag").unwrap();
        assert_eq!(parts.0, "https://a.example.com:8443");
        assert_eq!(parts.1.as_deref(), Some("a.example.com"));
        assert_eq!((parts.2.as_str(), parts.3.as_deref()), ("/x", Some("y=1")));
        let parts = split_url("${BASE}:80/v1?a=b").unwrap();
        assert_eq!(parts.0, "${BASE}:80");
        assert_eq!((parts.1, parts.2.as_str()), (None, "/v1"));
        assert_eq!(split_url("${BASE}").unwrap().2, "/");
        assert!(split_url("ftp://a.example.com").is_err());
        assert_eq!(encode("a b ${X}&"), "a+b+${X}%26");
        assert_eq!(encode("a${b"), "a%24%7Bb");
    }

    #[test]
    fn graphql_templates_and_url_query_encoding_are_consistent() {
        let mut env = BTreeSet::new();
        let (body, ct) = build_body(
            Body::GraphQl {
                query: "query {{op_name}}($id: ID!) { user(id: $id) { id } }".to_string(),
                operation_name: Some("{{op_name}}".to_string()),
                variables: Some(r#"{"id": {{user_id}}, "password": "secret-pw"}"#.to_string()),
            },
            &mut env,
        );
        assert_eq!(ct.as_deref(), Some("application/json"));
        let Some(ImportedBody::Raw(text)) = body else {
            panic!("expected raw body for unquoted placeholder variables");
        };
        assert!(!text.contains("secret-pw"), "{text}");
        assert!(text.contains(r#""operationName":"${OP_NAME}""#), "{text}");
        assert!(text.contains(r#""id":${USER_ID}"#), "{text}");
        assert!(text.contains(r#""password":"${PASSWORD}""#), "{text}");
        assert!(env.contains("OP_NAME") && env.contains("USER_ID") && env.contains("PASSWORD"));

        let res = build_spec(
            "s",
            vec![Request {
                name: "search".to_string(),
                method: "GET".to_string(),
                url: "https://api.example.com/search?q=hello world&enc=a%20b&var={{tok}}&flag"
                    .to_string(),
                query: vec![("q".to_string(), "hello world".to_string())],
                ..Default::default()
            }],
            Vec::new(),
        )
        .unwrap();
        assert!(
            res.yaml
                .contains("get: \"/search?q=hello+world&enc=a+b&var=${TOK}&flag\""),
            "{}",
            res.yaml
        );
        assert_eq!(res.yaml.matches("q=hello+world").count(), 1, "{}", res.yaml);
    }
}
