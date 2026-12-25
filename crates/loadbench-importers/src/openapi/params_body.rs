//! OpenAPI parameter collection, path template resolution, and request body extraction.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::curl::{rewrite_sensitive_header, upsert_header};

use super::schema_synth::{resolve_ref, synthesize_from_schema};
use super::security::append_cookie_header;

pub(super) fn collect_parameters(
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

pub(super) fn extract_request_body(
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

pub(super) fn join_base_and_path(base_path: &str, op_path: &str) -> String {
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

pub(super) fn resolve_path_template(
    raw_path: &str,
    path_param_values: &BTreeMap<String, String>,
) -> String {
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
