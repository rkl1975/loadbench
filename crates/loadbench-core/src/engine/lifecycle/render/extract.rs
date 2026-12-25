//! Response variable extraction and header conversion helpers.

use http::HeaderMap;
use serde_json::Value;

use super::super::types::{CompiledExtractSource, CompiledExtractor, LifecycleError};

/// Extract variables from a response, returning `(name, value, is_secret)` triples.
pub fn extract_from_response(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<Vec<(String, String, bool)>, LifecycleError> {
    let (out, first_err) = extract_from_response_partial(step_label, extracts, json_body, headers);
    match first_err {
        Some(err) => Err(err),
        None => Ok(out),
    }
}

/// Extract variables from a JSON body and response headers/metadata, collecting all matched
/// `(name, value, is_secret)` entries along with the first [`LifecycleError`] if any extractor
/// failed.
///
/// Collecting partial matches allows callers to taint `secret: true` variables into
/// `EphemeralTaintGuard` even when another extractor on the same step fails.
pub fn extract_from_response_partial(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> (Vec<(String, String, bool)>, Option<LifecycleError>) {
    let mut out = Vec::with_capacity(extracts.len());
    let mut first_err: Option<LifecycleError> = None;
    for ext in extracts {
        match extract_one(ext, json_body, headers) {
            Ok(value) => out.push((ext.name.clone(), value, ext.secret)),
            Err(reason) => {
                first_err.get_or_insert_with(|| LifecycleError::Extract {
                    step: step_label.to_string(),
                    var: ext.name.clone(),
                    reason,
                });
            }
        }
    }
    (out, first_err)
}

fn extract_one(
    ext: &CompiledExtractor,
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<String, String> {
    match &ext.source {
        CompiledExtractSource::JsonPath { expr, path } => {
            let body = json_body.ok_or_else(|| "response body is not valid JSON".to_string())?;
            let nodes = path.query(body);
            match nodes.first() {
                None => Err(format!("jsonpath '{expr}' matched 0 nodes")),
                Some(Value::Null) => Err(format!("jsonpath '{expr}' matched null")),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(Value::Number(n)) => Ok(n.to_string()),
                Some(Value::Bool(b)) => Ok(b.to_string()),
                Some(other) => Ok(serde_json::to_string(other).unwrap_or_default()),
            }
        }
        CompiledExtractSource::Header(name) => headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("response header/metadata '{name}' is missing")),
    }
}

/// Convert a response [`HeaderMap`] into `(name, value)` pairs.
pub(crate) fn header_map_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}
