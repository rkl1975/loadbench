//! Offline HAR 1.2 archive importer with automatic secret extraction into `${ENV_VAR}`
//! placeholders.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use super::common::{ImportedBody, ImportedScenario, ImportedStep, render_http_spec};
use super::curl::{
    CurlImportError, HttpMethod, build_path_and_query, header_is_json, parse_url,
    rewrite_sensitive_header, upsert_header,
};

/// Errors returned when parsing or converting a HAR 1.2 archive.
#[derive(Debug, Error)]
pub enum HarImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid HAR JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HAR archive contains no HTTP/HTTPS request entries")]
    EmptyArchive,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("unsupported HTTP method '{0}' (supported: GET, POST, PUT, PATCH, DELETE, HEAD)")]
    UnsupportedMethod(String),
}

impl From<CurlImportError> for HarImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::UnsupportedMethod(m) => Self::UnsupportedMethod(m),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing URL in HAR entry")
            }
            _ => Self::EmptyArchive,
        }
    }
}

/// Result of importing a `.har` archive into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
    /// Number of HTTP steps imported from the HAR archive.
    pub imported_steps: usize,
}

#[derive(Debug, Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Debug, Deserialize)]
struct HarLog {
    #[serde(default)]
    entries: Vec<HarEntry>,
}

#[derive(Debug, Deserialize)]
struct HarEntry {
    request: HarRequest,
}

#[derive(Debug, Deserialize)]
struct HarRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<HarHeader>,
    #[serde(rename = "postData", default)]
    post_data: Option<HarPostData>,
}

#[derive(Debug, Deserialize)]
struct HarHeader {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct HarPostData {
    #[serde(rename = "mimeType", default)]
    mime_type: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    params: Vec<HarParam>,
}

#[derive(Debug, Deserialize)]
struct HarParam {
    name: String,
    #[serde(default)]
    value: String,
}

fn is_ignored_har_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(':')
        || matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "accept-encoding" | "transfer-encoding"
        )
}

/// Convert a HAR 1.2 JSON string into a schema-valid `loadbench.yaml` document,
/// rewriting captured `Authorization`, `Cookie`, API key headers, and sensitive query
/// parameters into `${ENV_VAR}` placeholders.
pub fn import_har_str(input: &str) -> Result<HarImportResult, HarImportError> {
    let root: HarRoot = serde_json::from_str(input)?;
    let mut env_vars = BTreeSet::new();
    let mut allow_hosts = BTreeSet::new();
    let mut primary_target: Option<String> = None;
    let mut steps = Vec::new();

    for entry in root.log.entries {
        let raw_url = entry.request.url.trim();
        if !raw_url.starts_with("http://") && !raw_url.starts_with("https://") {
            continue;
        }
        if entry.request.method.trim().eq_ignore_ascii_case("OPTIONS") {
            continue;
        }

        let method = HttpMethod::parse(&entry.request.method)?;
        let parsed = parse_url(raw_url)?;
        allow_hosts.insert(parsed.host.clone());
        let base_target = primary_target.get_or_insert_with(|| parsed.target.clone());

        let mut headers = Vec::new();
        for h in entry.request.headers {
            if is_ignored_har_header(&h.name) {
                continue;
            }
            let mut val = h.value;
            rewrite_sensitive_header(&h.name, &mut val, &mut env_vars);
            upsert_header(&mut headers, h.name, val);
        }

        let path_and_query =
            build_path_and_query(&parsed.path, parsed.query.as_deref(), None, &mut env_vars);
        let target_or_path = if &parsed.target == base_target {
            path_and_query
        } else {
            format!("{}{}", parsed.target, path_and_query)
        };

        let (json_body, raw_body) = extract_post_data(entry.request.post_data.as_ref(), &headers);

        let step_num = steps.len() + 1;
        steps.push(ImportedStep {
            name: format!("step_{step_num}"),
            method,
            path: target_or_path,
            headers,
            body: json_body
                .map(ImportedBody::Json)
                .or_else(|| raw_body.map(ImportedBody::Raw)),
            checks: Vec::new(),
        });
    }

    let Some(target) = primary_target else {
        return Err(HarImportError::EmptyArchive);
    };

    let imported_steps = steps.len();
    let scenarios = [ImportedScenario {
        name: "imported_har".to_string(),
        weight: None,
        steps,
    }];
    let yaml = render_http_spec(&target, &allow_hosts, &[], &scenarios);
    Ok(HarImportResult {
        yaml,
        required_env_vars: env_vars.into_iter().collect(),
        imported_steps,
    })
}

/// Load a `.har` file from disk and convert it into a schema-valid `loadbench.yaml` document.
pub fn import_har_file(path: &Path) -> Result<HarImportResult, HarImportError> {
    let contents =
        crate::common::read_bounded_utf8_file(path, crate::common::MAX_IMPORTER_FILE_BYTES)
            .map_err(|e| e.into_io(path))?;
    import_har_str(&contents)
}

fn extract_post_data(
    post_data: Option<&HarPostData>,
    headers: &[(String, String)],
) -> (Option<Value>, Option<String>) {
    let Some(pd) = post_data else {
        return (None, None);
    };

    if !pd.text.is_empty() {
        let is_json = pd
            .mime_type
            .to_ascii_lowercase()
            .contains("application/json")
            || header_is_json(headers);
        if is_json
            && let Some(val) = serde_json::from_str::<Value>(&pd.text)
                .ok()
                .filter(|v| matches!(v, Value::Object(_) | Value::Array(_)))
        {
            return (Some(val), None);
        }
        return (None, Some(pd.text.clone()));
    }

    if !pd.params.is_empty() {
        let encoded: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pd.params.iter().map(|p| (&p.name, &p.value)))
            .finish();
        return (None, Some(encoded));
    }

    (None, None)
}

#[cfg(test)]
#[path = "har_tests.rs"]
mod tests;
