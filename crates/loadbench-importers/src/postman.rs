//! Offline Postman v2.1 collection importer with nested folder support,
//! GraphQL body handling, and automatic `${ENV_VAR}` secret extraction.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use super::curl::{
    CurlImportError, HttpMethod, build_path_and_query, header_is_json, parse_url,
    rewrite_sensitive_header, upsert_header, write_yaml_value, yaml_quote,
};
use super::graphql::{GraphQlImportError, build_graphql_payload};

/// Errors returned when parsing or converting a Postman v2.1 collection.
#[derive(Debug, Error)]
pub enum PostmanImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid Postman collection JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Postman collection contains no supported HTTP/HTTPS requests")]
    EmptyCollection,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("unsupported HTTP method '{0}' (supported: GET, POST, PUT, PATCH, DELETE, HEAD)")]
    UnsupportedMethod(String),
    #[error("invalid GraphQL request in '{item}': {source}")]
    InvalidGraphQl {
        item: String,
        #[source]
        source: GraphQlImportError,
    },
}

impl From<CurlImportError> for PostmanImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::UnsupportedMethod(m) => Self::UnsupportedMethod(m),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing URL in Postman request")
            }
            _ => Self::EmptyCollection,
        }
    }
}

/// Result of importing a Postman v2.1 collection into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostmanImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
    /// Number of HTTP steps imported from the Postman collection.
    pub imported_steps: usize,
}

#[derive(Debug, Deserialize)]
struct PostmanCollection {
    #[serde(default)]
    info: Option<PostmanInfo>,
    #[serde(default)]
    item: Vec<PostmanItem>,
    #[serde(default)]
    auth: Option<PostmanAuth>,
    #[serde(default)]
    variable: Vec<PostmanVariable>,
}

#[derive(Debug, Deserialize)]
struct PostmanInfo {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PostmanVariable {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PostmanItem {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    item: Vec<PostmanItem>,
    #[serde(default)]
    request: Option<PostmanRequest>,
    #[serde(default)]
    auth: Option<PostmanAuth>,
}

#[derive(Debug, Deserialize)]
struct PostmanRequest {
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    url: Option<PostmanUrl>,
    #[serde(default)]
    header: Vec<PostmanHeader>,
    #[serde(default)]
    body: Option<PostmanBody>,
    #[serde(default)]
    auth: Option<PostmanAuth>,
}

fn default_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PostmanUrl {
    Raw(String),
    Object(PostmanUrlObject),
}

#[derive(Debug, Deserialize)]
struct PostmanUrlObject {
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    host: Option<PostmanStringOrList>,
    #[serde(default)]
    port: Option<String>,
    #[serde(default)]
    path: Option<PostmanStringOrList>,
    #[serde(default)]
    query: Vec<PostmanQueryParam>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PostmanStringOrList {
    Single(String),
    List(Vec<String>),
}

impl PostmanStringOrList {
    fn join_with(&self, sep: &str) -> String {
        match self {
            Self::Single(s) => s.clone(),
            Self::List(parts) => parts.join(sep),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PostmanQueryParam {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PostmanHeader {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PostmanBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    graphql: Option<PostmanGraphQl>,
    #[serde(default)]
    urlencoded: Vec<PostmanKeyValue>,
    #[serde(default)]
    options: Option<PostmanBodyOptions>,
}

#[derive(Debug, Deserialize)]
struct PostmanBodyOptions {
    #[serde(default)]
    raw: Option<PostmanRawOptions>,
}

#[derive(Debug, Deserialize)]
struct PostmanRawOptions {
    #[serde(default)]
    language: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PostmanGraphQl {
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    variables: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct PostmanAuth {
    #[serde(rename = "type")]
    auth_type: String,
    #[serde(default)]
    apikey: Vec<PostmanKeyValue>,
}

#[derive(Debug, Deserialize, Clone)]
struct PostmanKeyValue {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    disabled: Option<bool>,
}

struct ImportedStep {
    name: String,
    method: HttpMethod,
    target_or_path: String,
    headers: Vec<(String, String)>,
    json_body: Option<Value>,
    raw_body: Option<String>,
}

struct ImportContext<'a> {
    variables: &'a BTreeMap<String, String>,
    env_vars: &'a mut BTreeSet<String>,
    allow_hosts: &'a mut BTreeSet<String>,
    primary_target: &'a mut Option<String>,
    used_names: &'a mut HashSet<String>,
    steps: &'a mut Vec<ImportedStep>,
}

/// Convert a Postman v2.1 collection JSON string into a schema-valid `loadbench.yaml` document,
/// rewriting `bearer`, `basic`, and `apikey` auth schemes as well as sensitive headers and query
/// parameters into `${ENV_VAR}` placeholders.
pub fn import_postman_str(input: &str) -> Result<PostmanImportResult, PostmanImportError> {
    let collection: PostmanCollection = serde_json::from_str(input)?;
    let variables = collect_variables(&collection.variable);

    let mut env_vars = BTreeSet::new();
    let mut allow_hosts = BTreeSet::new();
    let mut primary_target = None;
    let mut used_names = HashSet::new();
    let mut steps = Vec::new();

    let mut ctx = ImportContext {
        variables: &variables,
        env_vars: &mut env_vars,
        allow_hosts: &mut allow_hosts,
        primary_target: &mut primary_target,
        used_names: &mut used_names,
        steps: &mut steps,
    };

    visit_items(&collection.item, &[], collection.auth.as_ref(), &mut ctx)?;

    let Some(target) = primary_target else {
        return Err(PostmanImportError::EmptyCollection);
    };

    let scenario_name = collection
        .info
        .and_then(|i| i.name)
        .map(|n| sanitize_identifier(&n))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "imported_postman".to_string());

    let yaml = render_postman_yaml(&target, &allow_hosts, &scenario_name, &steps);
    Ok(PostmanImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
        imported_steps: steps.len(),
    })
}

/// Load a Postman v2.1 collection JSON file from disk and convert it into `loadbench.yaml`.
pub fn import_postman_file(path: &Path) -> Result<PostmanImportResult, PostmanImportError> {
    let contents = std::fs::read_to_string(path)?;
    import_postman_str(&contents)
}

fn collect_variables(vars: &[PostmanVariable]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for v in vars {
        if v.disabled == Some(true) || v.key.trim().is_empty() {
            continue;
        }
        if let Some(val) = v.value.as_ref().and_then(value_to_string)
            && !val.is_empty()
        {
            map.insert(v.key.trim().to_string(), val);
        }
    }
    map
}

fn visit_items(
    items: &[PostmanItem],
    folder_path: &[String],
    inherited_auth: Option<&PostmanAuth>,
    ctx: &mut ImportContext<'_>,
) -> Result<(), PostmanImportError> {
    for item in items {
        let item_name = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let effective_folder_auth = merge_auth(inherited_auth, item.auth.as_ref());

        if !item.item.is_empty() {
            let mut next_path = folder_path.to_vec();
            if let Some(name) = &item_name {
                next_path.push(name.clone());
            }
            visit_items(&item.item, &next_path, effective_folder_auth, ctx)?;
        }

        if let Some(req) = &item.request {
            import_request(
                req,
                item_name.as_deref(),
                folder_path,
                effective_folder_auth,
                ctx,
            )?;
        }
    }
    Ok(())
}

fn merge_auth<'a>(
    parent: Option<&'a PostmanAuth>,
    child: Option<&'a PostmanAuth>,
) -> Option<&'a PostmanAuth> {
    match child {
        Some(c) if c.auth_type.eq_ignore_ascii_case("noauth") => None,
        Some(c) => Some(c),
        None => parent.filter(|p| !p.auth_type.eq_ignore_ascii_case("noauth")),
    }
}

fn import_request(
    req: &PostmanRequest,
    item_name: Option<&str>,
    folder_path: &[String],
    inherited_auth: Option<&PostmanAuth>,
    ctx: &mut ImportContext<'_>,
) -> Result<(), PostmanImportError> {
    if req.method.trim().eq_ignore_ascii_case("OPTIONS") {
        return Ok(());
    }

    let method = HttpMethod::parse(&req.method)?;
    let mut url_env_vars = BTreeSet::new();
    let substituted_url = resolve_url_string(req.url.as_ref(), ctx.variables, &mut url_env_vars)?;
    let parsed = parse_url(&substituted_url)?;

    ctx.allow_hosts.insert(parsed.host.clone());
    let base_target = ctx
        .primary_target
        .get_or_insert_with(|| parsed.target.clone());

    let mut headers = Vec::new();
    for h in &req.header {
        if h.disabled == Some(true) || is_ignored_header(&h.key) {
            continue;
        }
        let mut val = substitute_postman_vars(&h.value, ctx.variables, ctx.env_vars);
        rewrite_sensitive_header(&h.key, &mut val, ctx.env_vars);
        upsert_header(&mut headers, h.key.clone(), val);
    }

    let mut extra_query_parts: Vec<String> = Vec::new();
    let effective_auth = merge_auth(inherited_auth, req.auth.as_ref());
    if let Some(auth) = effective_auth {
        apply_postman_auth(auth, &mut headers, &mut extra_query_parts, ctx.env_vars);
    }

    let extra_query = if extra_query_parts.is_empty() {
        None
    } else {
        Some(extra_query_parts.join("&"))
    };
    let path_and_query = build_path_and_query(
        &parsed.path,
        parsed.query.as_deref(),
        extra_query.as_deref(),
        ctx.env_vars,
    );
    // Only keep URL-derived env vars that survive `build_path_and_query` / fragment stripping
    // (e.g., sensitive query params in raw URLs are rewritten to canonical `${TOKEN}` / `${API_KEY}`).
    for var in url_env_vars {
        let placeholder = format!("${{{var}}}");
        if parsed.target.contains(&placeholder) || path_and_query.contains(&placeholder) {
            ctx.env_vars.insert(var);
        }
    }
    let target_or_path = if &parsed.target == base_target {
        path_and_query
    } else {
        format!("{}{}", parsed.target, path_and_query)
    };

    let step_label = build_step_label(folder_path, item_name, ctx.steps.len() + 1);
    let step_name = deduplicate_name(&step_label, ctx.used_names);

    let (json_body, raw_body) = extract_body(
        req.body.as_ref(),
        &mut headers,
        &step_name,
        ctx.variables,
        ctx.env_vars,
    )?;

    ctx.steps.push(ImportedStep {
        name: step_name,
        method,
        target_or_path,
        headers,
        json_body,
        raw_body,
    });
    Ok(())
}

fn resolve_url_string(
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
                        if super::curl::sensitive_query_env_var(&resolved_key).is_some() {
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

fn apply_postman_auth(
    auth: &PostmanAuth,
    headers: &mut Vec<(String, String)>,
    extra_query_parts: &mut Vec<String>,
    env_vars: &mut BTreeSet<String>,
) {
    match auth.auth_type.to_ascii_lowercase().as_str() {
        "bearer" => {
            env_vars.insert("AUTH_TOKEN".to_string());
            upsert_header(
                headers,
                "Authorization".to_string(),
                "Bearer ${AUTH_TOKEN}".to_string(),
            );
        }
        "basic" => {
            env_vars.insert("BASIC_AUTH".to_string());
            upsert_header(
                headers,
                "Authorization".to_string(),
                "Basic ${BASIC_AUTH}".to_string(),
            );
        }
        "apikey" => {
            let key_name = auth_kv_string(&auth.apikey, "key")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "X-API-Key".to_string());
            let location = auth_kv_string(&auth.apikey, "in").unwrap_or_else(|| "header".into());
            let env_name = if key_name.eq_ignore_ascii_case("x-api-key")
                || key_name.eq_ignore_ascii_case("api_key")
                || key_name.eq_ignore_ascii_case("apikey")
            {
                "API_KEY".to_string()
            } else {
                sanitize_env_name(&key_name)
            };
            env_vars.insert(env_name.clone());

            if location.eq_ignore_ascii_case("query") {
                extra_query_parts.push(format!("{key_name}=${{{env_name}}}"));
            } else {
                upsert_header(headers, key_name, format!("${{{env_name}}}"));
            }
        }
        _ => {}
    }
}

fn auth_kv_string(items: &[PostmanKeyValue], target_key: &str) -> Option<String> {
    items
        .iter()
        .find(|kv| kv.disabled != Some(true) && kv.key.eq_ignore_ascii_case(target_key))
        .and_then(|kv| kv.value.as_ref())
        .and_then(value_to_string)
}

fn extract_body(
    body: Option<&PostmanBody>,
    headers: &mut Vec<(String, String)>,
    step_name: &str,
    variables: &BTreeMap<String, String>,
    env_vars: &mut BTreeSet<String>,
) -> Result<(Option<Value>, Option<String>), PostmanImportError> {
    let Some(b) = body else {
        return Ok((None, None));
    };

    let mode = b
        .mode
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();

    match mode.as_str() {
        "graphql" => {
            let Some(gql) = b.graphql.as_ref() else {
                return Ok((None, None));
            };
            let query = gql.query.as_deref().unwrap_or("");
            let vars = gql
                .variables
                .as_deref()
                .map(|v| substitute_postman_vars(v, variables, env_vars));
            let payload = build_graphql_payload(query, vars.as_deref(), None).map_err(|err| {
                PostmanImportError::InvalidGraphQl {
                    item: step_name.to_string(),
                    source: err,
                }
            })?;
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            {
                upsert_header(
                    headers,
                    "Content-Type".to_string(),
                    "application/json".to_string(),
                );
            }
            Ok((Some(payload), None))
        }
        "urlencoded" => {
            let pairs: Vec<(String, String)> = b
                .urlencoded
                .iter()
                .filter(|kv| kv.disabled != Some(true) && !kv.key.is_empty())
                .map(|kv| {
                    let key = substitute_postman_vars(&kv.key, variables, env_vars);
                    let val = kv
                        .value
                        .as_ref()
                        .and_then(value_to_string)
                        .unwrap_or_default();
                    let resolved = substitute_postman_vars(&val, variables, env_vars);
                    (key, resolved)
                })
                .collect();
            if pairs.is_empty() {
                return Ok((None, None));
            }
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            {
                upsert_header(
                    headers,
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                );
            }
            let encoded: String = pairs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        encode_form_component_preserving_env(k, env_vars),
                        encode_form_component_preserving_env(v, env_vars)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            Ok((None, Some(encoded)))
        }
        _ => {
            let Some(raw) = b.raw.as_deref() else {
                return Ok((None, None));
            };
            if raw.trim().is_empty() {
                return Ok((None, None));
            }
            let substituted = substitute_postman_vars(raw, variables, env_vars);
            let raw_is_json = b
                .options
                .as_ref()
                .and_then(|o| o.raw.as_ref())
                .and_then(|r| r.language.as_deref())
                .is_some_and(|l| l.eq_ignore_ascii_case("json"))
                || header_is_json(headers);

            if (raw_is_json || substituted.trim_start().starts_with('{'))
                && let Some(val) = serde_json::from_str::<Value>(&substituted)
                    .ok()
                    .filter(|v| matches!(v, Value::Object(_) | Value::Array(_)))
            {
                return Ok((Some(val), None));
            }
            Ok((None, Some(substituted)))
        }
    }
}

fn substitute_postman_vars(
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
            let env_name = sanitize_env_name(var_name);
            env_vars.insert(env_name.clone());
            let _ = write!(out, "${{{env_name}}}");
        } else if let Some(val) = variables.get(var_name) {
            out.push_str(val);
        } else {
            let env_name = sanitize_env_name(var_name);
            env_vars.insert(env_name.clone());
            let _ = write!(out, "${{{env_name}}}");
        }
        rest = &after_open[end + 2..];
    }

    out.push_str(rest);
    out
}

fn encode_form_component_preserving_env(input: &str, env_vars: &mut BTreeSet<String>) -> String {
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

fn is_ignored_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(':')
        || matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "accept-encoding" | "transfer-encoding"
        )
}

fn value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn build_step_label(folder_path: &[String], item_name: Option<&str>, index: usize) -> String {
    let mut parts: Vec<String> = folder_path
        .iter()
        .map(|p| sanitize_identifier(p))
        .filter(|p| !p.is_empty())
        .collect();
    if let Some(name) = item_name.map(sanitize_identifier).filter(|s| !s.is_empty()) {
        parts.push(name);
    }
    if parts.is_empty() {
        format!("step_{index}")
    } else {
        parts.join("_")
    }
}

fn deduplicate_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn sanitize_env_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "SECRET".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_postman_yaml(
    target: &str,
    allow_hosts: &BTreeSet<String>,
    scenario_name: &str,
    steps: &[ImportedStep],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"http\"");
    let _ = writeln!(out, "target: {}", yaml_quote(target));
    let _ = writeln!(out);
    let _ = writeln!(out, "safety:");
    let hosts: Vec<String> = allow_hosts.iter().map(|h| yaml_quote(h)).collect();
    let _ = writeln!(out, "  allow_hosts: [{}]", hosts.join(", "));
    let _ = writeln!(out);
    let _ = writeln!(out, "phases:");
    let _ = writeln!(out, "  - name: \"default\"");
    let _ = writeln!(out, "    executor: \"constant-arrival-rate\"");
    let _ = writeln!(out, "    rate: 10");
    let _ = writeln!(out, "    duration: \"30s\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "scenarios:");
    let _ = writeln!(out, "  - name: {}", yaml_quote(scenario_name));
    let _ = writeln!(out, "    steps:");

    for step in steps {
        let _ = writeln!(out, "      - name: {}", yaml_quote(&step.name));
        let _ = writeln!(
            out,
            "        {}: {}",
            step.method.yaml_key(),
            yaml_quote(&step.target_or_path)
        );
        if !step.headers.is_empty() {
            let _ = writeln!(out, "        headers:");
            for (k, v) in &step.headers {
                let _ = writeln!(out, "          {}: {}", yaml_quote(k), yaml_quote(v));
            }
        }
        if let Some(json_val) = &step.json_body {
            let _ = writeln!(out, "        json:");
            write_yaml_value(&mut out, json_val, 10);
        } else if let Some(body) = &step.raw_body {
            let _ = writeln!(out, "        body: {}", yaml_quote(body));
        }
    }

    out
}

#[cfg(test)]
#[path = "postman_tests.rs"]
mod tests;
