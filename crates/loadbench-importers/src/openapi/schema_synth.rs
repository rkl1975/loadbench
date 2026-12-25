//! Local `$ref` resolution and example synthesis from OpenAPI JSON Schemas.

use serde_json::{Map, Number, Value};

pub(super) fn synthesize_from_schema(
    root: &Value,
    raw_schema: &Value,
    depth: usize,
) -> Option<Value> {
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

pub(super) fn resolve_ref<'a>(root: &'a Value, val: &'a Value) -> Option<&'a Value> {
    resolve_ref_checked(root, val).ok()
}

pub(super) fn resolve_ref_checked<'a>(
    root: &'a Value,
    val: &'a Value,
) -> Result<&'a Value, String> {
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
