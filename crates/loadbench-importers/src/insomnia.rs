//! Insomnia v4 export importer (JSON or YAML).

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use super::collection::{
    Auth, Body, CollectionImportError, CollectionImportResult, Request, build_spec, read_capped,
};
use super::openapi::parse_openapi_value;

/// Import an Insomnia v4 export file.
pub fn import_insomnia_file(path: &Path) -> Result<CollectionImportResult, CollectionImportError> {
    import_insomnia_str(&read_capped(path)?)
}

/// Import an Insomnia v4 export document.
pub fn import_insomnia_str(input: &str) -> Result<CollectionImportResult, CollectionImportError> {
    let doc =
        parse_openapi_value(input).map_err(|e| CollectionImportError::Invalid(e.to_string()))?;
    let format = doc.get("__export_format").and_then(Value::as_u64);
    if format != Some(4) {
        return Err(CollectionImportError::Invalid(
            "expected an Insomnia v4 export ('__export_format: 4')".to_string(),
        ));
    }
    let resources = doc
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| CollectionImportError::Invalid("missing 'resources' array".to_string()))?;

    let text = |v: &Value, key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let parents: HashMap<String, String> = resources
        .iter()
        .map(|r| (text(r, "_id"), text(r, "parentId")))
        .collect();
    let groups: HashMap<String, String> = resources
        .iter()
        .filter(|r| text(r, "_type") == "request_group")
        .map(|r| (text(r, "_id"), text(r, "name")))
        .collect();

    let mut notes = Vec::new();
    let mut requests = Vec::new();
    for resource in resources {
        match text(resource, "_type").as_str() {
            "request" => {}
            kind @ ("grpc_request" | "websocket_request") => {
                notes.push(format!("skipped '{}': {kind}", text(resource, "name")));
                continue;
            }
            _ => continue,
        }
        let mut name = capped(&text(resource, "name"));
        // Prefix with folder names; the bound also terminates on parent cycles.
        let mut parent = text(resource, "parentId");
        for _ in 0..16 {
            if let Some(group) = groups.get(&parent) {
                name = capped(&format!("{} / {name}", capped(group)));
            }
            match parents.get(&parent) {
                Some(next) => parent.clone_from(next),
                None => break,
            }
        }
        let body = insomnia_body(resource.get("body"), &name, &mut notes);
        let auth = insomnia_auth(resource.get("authentication"), &name, &mut notes);
        requests.push(Request {
            name,
            method: text(resource, "method"),
            url: text(resource, "url"),
            query: pairs(resource.get("parameters")),
            headers: pairs(resource.get("headers")),
            auth,
            body,
        });
    }
    build_spec("imported_insomnia", requests, notes)
}

/// Enabled `{name, value}` entries.
fn pairs(value: Option<&Value>) -> Vec<(String, String)> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.get("disabled").and_then(Value::as_bool) != Some(true))
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.trim();
            let value = p.get("value").and_then(Value::as_str).unwrap_or_default();
            (!name.is_empty()).then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Longest request or folder name kept, so hostile exports cannot multiply memory.
const MAX_NAME_CHARS: usize = 200;

fn capped(name: &str) -> String {
    name.chars().take(MAX_NAME_CHARS).collect()
}

fn insomnia_auth(auth: Option<&Value>, name: &str, notes: &mut Vec<String>) -> Option<Auth> {
    let auth = auth?;
    if auth.get("disabled").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    match auth.get("type").and_then(Value::as_str)? {
        "bearer" | "oauth2" => Some(Auth::Bearer),
        "basic" => Some(Auth::Basic),
        "apikey" => {
            let key = auth.get("key").and_then(Value::as_str)?.to_string();
            match auth.get("addTo").and_then(Value::as_str) {
                Some("queryParams") => Some(Auth::ApiKeyQuery(key)),
                _ => Some(Auth::ApiKeyHeader(key)),
            }
        }
        "none" | "" => None,
        other => {
            notes.push(format!("'{name}': '{other}' authentication not imported"));
            None
        }
    }
}

fn insomnia_body(body: Option<&Value>, name: &str, notes: &mut Vec<String>) -> Body {
    let Some(body) = body else { return Body::None };
    let mime_raw = body.get("mimeType").and_then(Value::as_str);
    let mime_base = mime_raw.map(|m| m.split(';').next().unwrap_or(m).trim().to_ascii_lowercase());
    let text = body.get("text").and_then(Value::as_str).unwrap_or_default();
    match mime_base.as_deref() {
        Some("application/json") => Body::Json(text.to_string()),
        Some("application/x-www-form-urlencoded") => Body::Form(pairs(body.get("params"))),
        Some("application/graphql") => {
            let doc: Value = serde_json::from_str(text).unwrap_or_default();
            Body::GraphQl {
                operation_name: doc
                    .get("operationName")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                query: doc
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                variables: doc.get("variables").map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }),
            }
        }
        Some("multipart/form-data" | "application/octet-stream") => {
            notes.push(format!("'{name}': file/multipart body not imported"));
            Body::None
        }
        _ if text.is_empty() => Body::None,
        _ => Body::Text {
            content_type: mime_raw.map(ToOwned::to_owned),
            text: text.to_string(),
        },
    }
}

#[cfg(test)]
#[path = "insomnia_tests.rs"]
mod tests;
