//! Offline OpenAPI 3.0/3.1 (YAML and JSON) importer with automatic
//! security scheme extraction into `${ENV_VAR}` placeholders.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use super::curl::{
    CurlImportError, HttpMethod, build_path_and_query, parse_url, rewrite_sensitive_header,
    upsert_header, write_yaml_value, yaml_quote,
};

/// Errors returned when parsing or converting an OpenAPI 3.x specification.
#[derive(Debug, Error)]
pub enum OpenApiImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid OpenAPI JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid OpenAPI YAML: {0}")]
    Yaml(String),
    #[error("invalid OpenAPI specification: {0}")]
    InvalidSpec(String),
    #[error("unsupported OpenAPI version '{0}' (expected 3.0.x or 3.1.x)")]
    UnsupportedVersion(String),
    #[error(
        "OpenAPI specification contains no supported path operations (get, post, put, patch, delete)"
    )]
    NoOperations,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
}

impl From<CurlImportError> for OpenApiImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing server URL in OpenAPI spec")
            }
            other => Self::InvalidSpec(other.to_string()),
        }
    }
}

/// Result of importing an OpenAPI 3.x specification into a `loadbench.yaml` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
    /// Number of HTTP steps imported from the OpenAPI specification.
    pub imported_steps: usize,
}

#[derive(Debug, Clone)]
enum SecurityKind {
    Bearer,
    Basic,
    ApiKeyHeader { name: String, env_var: String },
    ApiKeyQuery { name: String, env_var: String },
    ApiKeyCookie { name: String, env_var: String },
}

struct ImportedStep {
    name: String,
    method: HttpMethod,
    path_and_query: String,
    headers: Vec<(String, String)>,
    json_body: Option<Value>,
    raw_body: Option<String>,
}

const SUPPORTED_METHODS: [(&str, HttpMethod); 5] = [
    ("get", HttpMethod::Get),
    ("post", HttpMethod::Post),
    ("put", HttpMethod::Put),
    ("patch", HttpMethod::Patch),
    ("delete", HttpMethod::Delete),
];

/// Convert an OpenAPI 3.0 or 3.1 YAML/JSON string into a schema-valid `loadbench.yaml`
/// document, extracting `components.securitySchemes` into `${ENV_VAR}` placeholders.
pub fn import_openapi_str(input: &str) -> Result<OpenApiImportResult, OpenApiImportError> {
    let root = parse_openapi_value(input)?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| OpenApiImportError::InvalidSpec("root must be an object".to_string()))?;

    let version = root_obj
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            OpenApiImportError::InvalidSpec("missing required 'openapi' version field".to_string())
        })?;
    if !version.starts_with("3.") {
        return Err(OpenApiImportError::UnsupportedVersion(version.to_string()));
    }

    let (target, host, base_path) = extract_server_target(root_obj)?;
    let security_schemes = extract_security_schemes(&root);
    let global_security = parse_security_requirements(root_obj.get("security"));

    let mut env_vars = BTreeSet::new();
    let mut used_names = HashSet::new();
    let mut steps = Vec::new();

    let paths = root_obj
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(OpenApiImportError::NoOperations)?;

    for (raw_path, path_item) in paths {
        let Some(path_obj) = path_item.as_object() else {
            continue;
        };
        let path_params = path_obj.get("parameters").and_then(Value::as_array);

        for (method_key, http_method) in SUPPORTED_METHODS {
            let Some(op_val) = path_obj.get(method_key) else {
                continue;
            };
            let Some(op_obj) = op_val.as_object() else {
                continue;
            };

            let step_num = steps.len() + 1;
            let base_name = op_obj
                .get("operationId")
                .and_then(Value::as_str)
                .map(sanitize_identifier)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("step_{step_num}"));
            let step_name = deduplicate_name(&base_name, &mut used_names);

            let mut headers: Vec<(String, String)> = Vec::new();
            let mut query_pairs: Vec<String> = Vec::new();
            let mut path_param_values: BTreeMap<String, String> = BTreeMap::new();

            // Apply security schemes (operation-level overrides root-level; `security: []` opts out).
            let op_security = parse_security_requirements(op_obj.get("security"));
            let effective_security = match (&op_security, &global_security) {
                (Some(op_sec), _) => Some(op_sec.as_slice()),
                (None, Some(glob_sec)) => Some(glob_sec.as_slice()),
                (None, None) => None,
            };
            let op_label = format!(
                "{step_name} ({} {raw_path})",
                method_key.to_ascii_uppercase()
            );
            apply_security(
                &op_label,
                effective_security,
                &security_schemes,
                &mut headers,
                &mut query_pairs,
                &mut env_vars,
            )?;

            // Apply path-level and operation-level parameters (path, query & header).
            collect_parameters(
                &root,
                path_params,
                op_obj.get("parameters").and_then(Value::as_array),
                &mut headers,
                &mut query_pairs,
                &mut path_param_values,
                &mut env_vars,
            );

            let raw_full_path = join_base_and_path(&base_path, raw_path);
            let full_path = resolve_path_template(&raw_full_path, &path_param_values);
            let extra_query = if query_pairs.is_empty() {
                None
            } else {
                Some(query_pairs.join("&"))
            };
            let path_and_query =
                build_path_and_query(&full_path, None, extra_query.as_deref(), &mut env_vars);

            let (json_body, raw_body) =
                extract_request_body(&root, op_obj.get("requestBody"), &mut headers);

            steps.push(ImportedStep {
                name: step_name,
                method: http_method,
                path_and_query,
                headers,
                json_body,
                raw_body,
            });
        }
    }

    if steps.is_empty() {
        return Err(OpenApiImportError::NoOperations);
    }

    let scenario_name = root_obj
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .map(sanitize_identifier)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "imported_openapi".to_string());

    let yaml = render_openapi_yaml(&target, &host, &scenario_name, &steps);
    Ok(OpenApiImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
        imported_steps: steps.len(),
    })
}

/// Load an OpenAPI 3.0/3.1 YAML or JSON file from disk and convert it into a
/// schema-valid `loadbench.yaml` document.
pub fn import_openapi_file(path: &Path) -> Result<OpenApiImportResult, OpenApiImportError> {
    let contents = std::fs::read_to_string(path)?;
    import_openapi_str(&contents)
}

pub(crate) fn parse_openapi_value(input: &str) -> Result<Value, OpenApiImportError> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(input)?);
    }

    let docs =
        MarkedYaml::load_from_str(input).map_err(|e| OpenApiImportError::Yaml(e.to_string()))?;
    if docs.len() != 1 {
        return Err(OpenApiImportError::Yaml(format!(
            "expected exactly 1 YAML document, found {}",
            docs.len()
        )));
    }
    yaml_to_json(&docs[0], 0)
}

fn yaml_to_json(node: &MarkedYaml<'_>, depth: usize) -> Result<Value, OpenApiImportError> {
    if depth > 64 {
        return Err(OpenApiImportError::Yaml(
            "maximum YAML nesting depth exceeded".to_string(),
        ));
    }

    match &node.data {
        YamlData::Value(scalar) => match scalar {
            Scalar::Null => Ok(Value::Null),
            Scalar::Boolean(b) => Ok(Value::Bool(*b)),
            Scalar::Integer(i) => Ok(Value::Number((*i).into())),
            Scalar::FloatingPoint(f) => Number::from_f64(f.into_inner())
                .map(Value::Number)
                .ok_or_else(|| {
                    OpenApiImportError::Yaml("non-finite floating point value".to_string())
                }),
            Scalar::String(s) => Ok(Value::String(s.to_string())),
        },
        YamlData::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(yaml_to_json(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        YamlData::Mapping(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = match &k.data {
                    YamlData::Value(Scalar::String(s)) => s.to_string(),
                    YamlData::Value(Scalar::Integer(i)) => i.to_string(),
                    YamlData::Value(Scalar::Boolean(b)) => b.to_string(),
                    _ => {
                        return Err(OpenApiImportError::Yaml(
                            "mapping keys must be strings, integers, or booleans".to_string(),
                        ));
                    }
                };
                map.insert(key_str, yaml_to_json(v, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        YamlData::Tagged(_, inner) => yaml_to_json(inner, depth + 1),
        YamlData::Representation(raw, _, _) => Ok(Value::String(raw.to_string())),
        YamlData::Alias(_) => Err(OpenApiImportError::Yaml(
            "unresolved YAML alias".to_string(),
        )),
        YamlData::BadValue => Err(OpenApiImportError::Yaml(
            "invalid YAML scalar value".to_string(),
        )),
    }
}

fn extract_server_target(
    root_obj: &Map<String, Value>,
) -> Result<(String, String, String), OpenApiImportError> {
    let Some(servers) = root_obj.get("servers").and_then(Value::as_array) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    let Some(first) = servers.first().and_then(Value::as_object) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    let Some(raw_url) = first.get("url").and_then(Value::as_str).map(str::trim) else {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    };

    if raw_url.is_empty() {
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            String::new(),
        ));
    }

    // Substitute OpenAPI server variables with their defaults if present.
    let mut resolved_url = raw_url.to_string();
    if let Some(vars) = first.get("variables").and_then(Value::as_object) {
        for (var_name, var_def) in vars {
            if let Some(default_val) = var_def.get("default").and_then(Value::as_str) {
                resolved_url = resolved_url.replace(&format!("{{{var_name}}}"), default_val);
            }
        }
    }

    if resolved_url.starts_with('/') {
        let base_path = resolved_url.trim_end_matches('/').to_string();
        return Ok((
            "https://api.example.com".to_string(),
            "api.example.com".to_string(),
            base_path,
        ));
    }

    let parsed = parse_url(&resolved_url)?;
    let base_path = if parsed.path == "/" {
        String::new()
    } else {
        parsed.path.trim_end_matches('/').to_string()
    };
    Ok((parsed.target, parsed.host, base_path))
}

enum SchemeEntry {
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

fn extract_security_schemes(root: &Value) -> BTreeMap<String, SchemeEntry> {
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
            let norm = sanitize_env_name(param_name);
            if norm.is_empty() {
                "API_KEY".to_string()
            } else {
                norm
            }
        }
    }
}

fn parse_security_requirements(val: Option<&Value>) -> Option<Vec<Vec<String>>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for req in arr {
        if let Some(obj) = req.as_object() {
            out.push(obj.keys().cloned().collect());
        }
    }
    Some(out)
}

fn apply_security(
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

fn append_cookie_header(headers: &mut Vec<(String, String)>, pair: String) {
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

fn collect_parameters(
    root: &Value,
    path_params: Option<&Vec<Value>>,
    op_params: Option<&Vec<Value>>,
    headers: &mut Vec<(String, String)>,
    query_pairs: &mut Vec<String>,
    path_param_values: &mut BTreeMap<String, String>,
    env_vars: &mut BTreeSet<String>,
) {
    for param_val in path_params
        .into_iter()
        .flatten()
        .chain(op_params.into_iter().flatten())
    {
        let param = resolve_ref(root, param_val).unwrap_or(param_val);
        let Some(obj) = param.as_object() else {
            continue;
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            continue;
        };
        let location = obj
            .get("in")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let required = obj
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let example = extract_param_example(root, obj);

        match location.as_str() {
            "path" => {
                if let Some(val) = example {
                    path_param_values.insert(name.to_string(), val);
                }
            }
            "query" if required || example.is_some() => {
                let val = example.unwrap_or_else(|| "example".to_string());
                query_pairs.push(format!("{name}={val}"));
            }
            "header" if required || example.is_some() => {
                let mut val = example.unwrap_or_else(|| "example".to_string());
                rewrite_sensitive_header(name, &mut val, env_vars);
                if name.eq_ignore_ascii_case("Cookie") {
                    append_cookie_header(headers, val);
                } else {
                    upsert_header(headers, name.to_string(), val);
                }
            }
            _ => {}
        }
    }
}

fn extract_param_example(root: &Value, param_obj: &Map<String, Value>) -> Option<String> {
    if let Some(ex) = param_obj.get("example").and_then(scalar_to_string) {
        return Some(ex);
    }
    if let Some(schema) = param_obj.get("schema") {
        let resolved = resolve_ref(root, schema).unwrap_or(schema);
        if let Some(ex) = resolved
            .get("example")
            .or_else(|| resolved.get("default"))
            .and_then(scalar_to_string)
        {
            return Some(ex);
        }
    }
    None
}

fn scalar_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_request_body(
    root: &Value,
    raw_body: Option<&Value>,
    headers: &mut Vec<(String, String)>,
) -> (Option<Value>, Option<String>) {
    let Some(raw) = raw_body else {
        return (None, None);
    };
    let body = resolve_ref(root, raw).unwrap_or(raw);
    let Some(content) = body.get("content").and_then(Value::as_object) else {
        return (None, None);
    };

    if let Some(json_media) = content.get("application/json") {
        upsert_header(
            headers,
            "Content-Type".to_string(),
            "application/json".to_string(),
        );
        if let Some(example) = extract_media_example(root, json_media) {
            if matches!(example, Value::Object(_) | Value::Array(_)) {
                return (Some(example), None);
            }
            return (None, Some(example.to_string()));
        }
        return (Some(Value::Object(Map::new())), None);
    }

    if let Some((mime, media)) = content.iter().next() {
        upsert_header(headers, "Content-Type".to_string(), mime.clone());
        if let Some(example) = extract_media_example(root, media) {
            if let Some(s) = example.as_str() {
                return (None, Some(s.to_string()));
            }
            return (None, Some(example.to_string()));
        }
    }

    (None, None)
}

fn extract_media_example(root: &Value, media: &Value) -> Option<Value> {
    if let Some(ex) = media.get("example") {
        return Some(ex.clone());
    }
    if let Some(examples) = media.get("examples").and_then(Value::as_object) {
        for raw_ex in examples.values() {
            let ex = resolve_ref(root, raw_ex).unwrap_or(raw_ex);
            if let Some(val) = ex.get("value") {
                return Some(val.clone());
            }
        }
    }
    let schema = media.get("schema")?;
    synthesize_from_schema(root, schema, 0)
}

fn synthesize_from_schema(root: &Value, raw_schema: &Value, depth: usize) -> Option<Value> {
    if depth > 6 {
        return None;
    }
    let schema = resolve_ref(root, raw_schema).unwrap_or(raw_schema);
    let obj = schema.as_object()?;

    if let Some(ex) = obj.get("example").or_else(|| obj.get("default")) {
        return Some(ex.clone());
    }

    match obj.get("type").and_then(Value::as_str) {
        Some("object") => {
            let mut map = Map::new();
            if let Some(props) = obj.get("properties").and_then(Value::as_object) {
                for (k, prop_schema) in props {
                    if let Some(v) = synthesize_from_schema(root, prop_schema, depth + 1) {
                        map.insert(k.clone(), v);
                    }
                }
            }
            Some(Value::Object(map))
        }
        Some("array") => {
            if let Some(items) = obj.get("items")
                && let Some(item_val) = synthesize_from_schema(root, items, depth + 1)
            {
                return Some(Value::Array(vec![item_val]));
            }
            Some(Value::Array(Vec::new()))
        }
        Some("integer") => Some(Value::Number(1.into())),
        Some("number") => Number::from_f64(1.0).map(Value::Number),
        Some("boolean") => Some(Value::Bool(true)),
        Some("string") => Some(Value::String("example".to_string())),
        _ => None,
    }
}

fn resolve_ref<'a>(root: &'a Value, val: &'a Value) -> Option<&'a Value> {
    resolve_ref_checked(root, val).ok()
}

fn resolve_ref_checked<'a>(root: &'a Value, val: &'a Value) -> Result<&'a Value, String> {
    let mut current = val;
    for step in 0..=8 {
        let Some(ref_val) = current.get("$ref") else {
            return Ok(current);
        };
        let Some(ref_str) = ref_val.as_str() else {
            return Err("non-string '$ref' value".to_string());
        };
        if step == 8 {
            return Err(format!(
                "'$ref' '{ref_str}' is cyclic or exceeds max resolution depth"
            ));
        }
        let Some(pointer) = ref_str.strip_prefix('#') else {
            return Err(format!(
                "external '$ref' '{ref_str}' is unsupported (external fetching is disabled)"
            ));
        };
        current = root
            .pointer(pointer)
            .ok_or_else(|| format!("local '$ref' '{ref_str}' does not exist"))?;
    }
    unreachable!("loop returns at step == 8")
}

fn join_base_and_path(base_path: &str, op_path: &str) -> String {
    let op = if op_path.starts_with('/') {
        op_path.to_string()
    } else {
        format!("/{op_path}")
    };
    if base_path.is_empty() {
        op
    } else if op == "/" {
        base_path.to_string()
    } else {
        format!("{base_path}{op}")
    }
}

fn resolve_path_template(raw_path: &str, path_param_values: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(raw_path.len());
    let mut rest = raw_path;

    while !rest.is_empty() {
        if rest.starts_with("{{") {
            if let Some(end) = rest[2..].find("}}") {
                let total = 2 + end + 2;
                out.push_str(&rest[..total]);
                rest = &rest[total..];
                continue;
            }
            out.push_str("{{");
            rest = &rest[2..];
            continue;
        }

        if let Some(after_open) = rest.strip_prefix('{') {
            if let Some(close) = after_open.find('}') {
                let inner = &after_open[..close];
                if !inner.is_empty() && !inner.contains('{') && !inner.contains('/') {
                    let trimmed = inner.trim();
                    if let Some(val) = path_param_values
                        .get(inner)
                        .or_else(|| path_param_values.get(trimmed))
                    {
                        out.push_str(val);
                    } else {
                        out.push_str("{{");
                        out.push_str(trimmed);
                        out.push_str("}}");
                    }
                    rest = &after_open[close + 1..];
                    continue;
                }
            }
            out.push('{');
            rest = after_open;
            continue;
        }

        if let Some(next_brace) = rest.find('{') {
            out.push_str(&rest[..next_brace]);
            rest = &rest[next_brace..];
        } else {
            out.push_str(rest);
            break;
        }
    }

    out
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
    for ch in raw.trim().chars() {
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
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn render_openapi_yaml(
    target: &str,
    host: &str,
    scenario_name: &str,
    steps: &[ImportedStep],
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
    let _ = writeln!(out, "  - name: {}", yaml_quote(scenario_name));
    let _ = writeln!(out, "    steps:");

    for step in steps {
        let _ = writeln!(out, "      - name: {}", yaml_quote(&step.name));
        let _ = writeln!(
            out,
            "        {}: {}",
            step.method.yaml_key(),
            yaml_quote(&step.path_and_query)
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
mod tests {
    use super::*;
    use loadbench_core::config::{self, EnvOptions, ProcessEnv};

    #[test]
    fn openapi_yaml_30_imports_multi_step_and_security_schemes() {
        let spec = r#"
openapi: "3.0.3"
info:
  title: Orders API
  version: "1.0"
servers:
  - url: https://api.example.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
    basicAuth:
      type: http
      scheme: basic
security:
  - bearerAuth: []
    apiKeyAuth: []
paths:
  /orders:
    get:
      operationId: listOrders
      responses:
        "200":
          description: ok
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            example:
              item: widget
              qty: 2
      responses:
        "201":
          description: created
  /admin/audit:
    delete:
      operationId: purgeAudit
      security:
        - basicAuth: []
      responses:
        "204":
          description: deleted
"#;

        let res = import_openapi_str(spec).expect("OpenAPI YAML import should succeed");
        assert_eq!(res.imported_steps, 3);
        assert!(res.yaml.contains("target: \"https://api.example.com\""));
        assert!(res.yaml.contains("allow_hosts: [\"api.example.com\"]"));
        assert!(res.yaml.contains("get: \"/v1/orders\""));
        assert!(res.yaml.contains("post: \"/v1/orders\""));
        assert!(res.yaml.contains("delete: \"/v1/admin/audit\""));
        assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
        assert!(res.yaml.contains("Basic ${BASIC_AUTH}"));
        assert!(res.yaml.contains("\"${API_KEY}\""));
        assert!(res.yaml.contains("\"item\": \"widget\""));
        assert!(res.yaml.contains("\"qty\": 2"));
        assert_eq!(
            res.required_env_vars,
            vec![
                "API_KEY".to_string(),
                "AUTH_TOKEN".to_string(),
                "BASIC_AUTH".to_string(),
            ]
        );

        let validated = config::validate_str_with_env(
            &res.yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated YAML must pass schema validation with unresolved env");
        assert!(validated.has_unresolved_env);
    }

    #[test]
    fn openapi_json_31_imports_put_patch_and_query_apikey() {
        let spec = r##"{
  "openapi": "3.1.0",
  "info": { "title": "Inventory", "version": "2.0" },
  "servers": [{ "url": "https://inv.example.org" }],
  "components": {
    "securitySchemes": {
      "queryKey": {
        "type": "apiKey",
        "in": "query",
        "name": "api_key"
      }
    },
    "schemas": {
      "ItemPatch": {
        "type": "object",
        "properties": {
          "stock": { "type": "integer", "example": 42 }
        }
      }
    }
  },
  "security": [{ "queryKey": [] }],
  "paths": {
    "/items/{id}": {
      "put": {
        "operationId": "replaceItem",
        "requestBody": {
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/ItemPatch" }
            }
          }
        }
      },
      "patch": {
        "operationId": "updateItem",
        "requestBody": {
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/ItemPatch" }
            }
          }
        }
      }
    }
  }
}"##;

        let res = import_openapi_str(spec).expect("OpenAPI JSON import should succeed");
        assert_eq!(res.imported_steps, 2);
        assert!(res.yaml.contains("target: \"https://inv.example.org\""));
        assert!(
            res.yaml
                .contains("put: \"/items/{{id}}?api_key=${API_KEY}\"")
        );
        assert!(
            res.yaml
                .contains("patch: \"/items/{{id}}?api_key=${API_KEY}\"")
        );
        assert!(res.yaml.contains("\"stock\": 42"));
        assert_eq!(res.required_env_vars, vec!["API_KEY".to_string()]);

        let validated = config::validate_str_with_env(
            &res.yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated YAML must pass schema validation");
        if let Some(spec) = validated.spec {
            for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
                for (st_idx, st) in sc.steps.iter().enumerate() {
                    loadbench_core::engine::CompiledStep::compile(
                        st,
                        st_idx,
                        &format!("/scenarios/{sc_idx}/steps/{st_idx}"),
                    )
                    .expect("imported OpenAPI step must compile as CompiledStep");
                }
            }
        }
    }

    #[test]
    fn openapi_rejects_unsupported_version_and_empty_paths() {
        let swagger2 = r#"swagger: "2.0""#;
        let err = import_openapi_str(swagger2).unwrap_err();
        assert!(matches!(err, OpenApiImportError::InvalidSpec(_)));

        let old_openapi = r#"openapi: "2.0.0""#;
        let err = import_openapi_str(old_openapi).unwrap_err();
        assert!(matches!(err, OpenApiImportError::UnsupportedVersion(_)));

        let empty_paths = r#"
openapi: "3.0.0"
info:
  title: Empty
  version: "1.0"
paths: {}
"#;
        let err = import_openapi_str(empty_paths).unwrap_err();
        assert!(matches!(err, OpenApiImportError::NoOperations));
    }

    #[test]
    fn openapi_sanitizes_and_deduplicates_operation_ids_and_resolves_path_params() {
        let spec = r#"
openapi: "3.0.3"
info:
  title: Users API
  version: "1.0"
servers:
  - url: https://api.example.com
paths:
  /orgs/{orgId}/items/{itemId}:
    parameters:
      - name: orgId
        in: path
        required: true
        schema:
          type: string
          example: path_org
    get:
      operationId: "Get /Org-Item!"
      parameters:
        - name: orgId
          in: path
          required: true
          example: op_org
      responses:
        "200":
          description: ok
    post:
      operationId: "get_org_item"
      responses:
        "201":
          description: created
    delete:
      operationId: "!!!"
      responses:
        "204":
          description: deleted
"#;

        let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
        assert_eq!(res.imported_steps, 3);
        assert!(res.yaml.contains("- name: \"get_org_item\""));
        assert!(res.yaml.contains("- name: \"get_org_item_2\""));
        assert!(res.yaml.contains("- name: \"step_3\""));
        // Operation-level example overrides path-level example for orgId, while itemId
        // without an example becomes `{{itemId}}` for CompiledTemplate.
        assert!(res.yaml.contains("get: \"/orgs/op_org/items/{{itemId}}\""));
        assert!(
            res.yaml
                .contains("post: \"/orgs/path_org/items/{{itemId}}\"")
        );
        assert!(
            res.yaml
                .contains("delete: \"/orgs/path_org/items/{{itemId}}\"")
        );

        let validated =
            config::validate_str_with_env(&res.yaml, &ProcessEnv, EnvOptions::default())
                .expect("generated YAML must validate");
        let spec = validated.spec.expect("spec must deserialize");
        let compiled = loadbench_core::engine::CompiledStep::compile(
            &spec.scenarios[0].steps[0],
            0,
            "/scenarios/0/steps/0",
        )
        .expect("step with {{itemId}} must compile");
        let mut ctx = loadbench_core::feeders::TemplateContext::new();
        ctx.insert("itemId", "item_99");
        let (_, rendered_url) = compiled
            .render_request(&spec.target, &ctx)
            .expect("rendered step URL must succeed");
        assert_eq!(
            rendered_url,
            "https://api.example.com/orgs/op_org/items/item_99"
        );
    }

    #[test]
    fn openapi_selects_supported_security_and_appends_multiple_cookie_schemes() {
        let spec = r#"
openapi: "3.0.3"
info:
  title: Auth Matrix
  version: "1.0"
servers:
  - url: https://auth.example.com
components:
  securitySchemes:
    oauth2Flow:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes: {}
    bearerAuth:
      type: http
      scheme: bearer
    sessionCookie:
      type: apiKey
      in: cookie
      name: sid
    csrfCookie:
      type: apiKey
      in: cookie
      name: csrf_token
paths:
  /public:
    get:
      operationId: getPublic
      security:
        - {}
      responses:
        "200":
          description: ok
  /fallback-bearer:
    get:
      operationId: getFallbackBearer
      security:
        - {}
        - oauth2Flow: []
        - bearerAuth: []
      responses:
        "200":
          description: ok
  /cookies:
    get:
      operationId: getWithCookies
      security:
        - sessionCookie: []
          csrfCookie: []
      responses:
        "200":
          description: ok
"#;

        let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
        assert_eq!(res.imported_steps, 3);
        assert!(res.yaml.contains("Bearer ${AUTH_TOKEN}"));
        assert!(
            res.yaml
                .contains("\"Cookie\": \"csrf_token=${CSRF_TOKEN}; sid=${SID}\"")
        );
        assert_eq!(
            res.required_env_vars,
            vec![
                "AUTH_TOKEN".to_string(),
                "CSRF_TOKEN".to_string(),
                "SID".to_string(),
            ]
        );

        let validated = config::validate_str_with_env(
            &res.yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated YAML must validate");
        let parsed = validated.spec.expect("spec must deserialize");
        let step_by_name = |name: &str| {
            parsed.scenarios[0]
                .steps
                .iter()
                .find(|s| s.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing step '{name}'"))
        };
        assert!(step_by_name("getpublic").headers.is_empty());
        assert_eq!(
            step_by_name("getfallbackbearer")
                .headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer ${AUTH_TOKEN}")
        );
        assert_eq!(
            step_by_name("getwithcookies")
                .headers
                .get("Cookie")
                .map(String::as_str),
            Some("csrf_token=${CSRF_TOKEN}; sid=${SID}")
        );

        let mut cookie_headers = vec![("cookie".to_string(), "sid=${SID}".to_string())];
        append_cookie_header(
            &mut cookie_headers,
            "sid=${SID}; csrf_token=${CSRF_TOKEN}".to_string(),
        );
        append_cookie_header(&mut cookie_headers, "csrf_token=${CSRF_TOKEN}".to_string());
        assert_eq!(cookie_headers.len(), 1);
        assert_eq!(cookie_headers[0].1, "sid=${SID}; csrf_token=${CSRF_TOKEN}");
    }

    #[test]
    fn openapi_merges_api_key_cookies_with_cookie_header_parameter() {
        let spec = r#"
openapi: "3.0.3"
info:
  title: Cookie Merge API
  version: "1.0"
servers:
  - url: https://auth.example.com
components:
  securitySchemes:
    sidCookie:
      type: apiKey
      in: cookie
      name: sid
    csrfCookie:
      type: apiKey
      in: cookie
      name: csrf
paths:
  /multi-cookie-with-header-cookie:
    get:
      operationId: multiCookieWithHeaderCookie
      security:
        - sidCookie: []
          csrfCookie: []
      parameters:
        - name: Cookie
          in: header
          required: true
          example: "pre=1"
      responses:
        "200":
          description: ok
"#;

        let res = import_openapi_str(spec).expect("OpenAPI import should succeed");
        assert_eq!(res.imported_steps, 1);
        assert!(
            res.yaml
                .contains("\"Cookie\": \"csrf=${CSRF}; sid=${SID}; ${COOKIE}\""),
            "expected ApiKeyCookie pairs merged with header Cookie param:\n{}",
            res.yaml
        );
        assert_eq!(
            res.required_env_vars,
            vec!["COOKIE".to_string(), "CSRF".to_string(), "SID".to_string(),]
        );

        let validated = config::validate_str_with_env(
            &res.yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("generated YAML must validate");
        assert!(validated.has_unresolved_env);
        let parsed = validated.spec.expect("spec must deserialize");
        assert_eq!(
            parsed.scenarios[0].steps[0]
                .headers
                .get("Cookie")
                .map(String::as_str),
            Some("csrf=${CSRF}; sid=${SID}; ${COOKIE}")
        );
    }

    #[test]
    fn append_cookie_header_deduplicates_intra_call_pairs_when_empty() {
        let mut headers = Vec::new();
        append_cookie_header(&mut headers, "a=1; b=2; a=1; ; b=2".to_string());
        assert_eq!(
            headers,
            vec![("Cookie".to_string(), "a=1; b=2".to_string())]
        );
    }
}

#[cfg(test)]
#[path = "openapi_hardening_tests.rs"]
mod hardening_tests;
