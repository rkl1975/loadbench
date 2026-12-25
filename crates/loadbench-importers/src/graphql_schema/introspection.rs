//! GraphQL introspection JSON (`__schema`) loader.

use std::collections::BTreeMap;

use serde_json::Value;

use super::ast::{Field, GraphQlSchema, InputValue, MAX_TYPE_DEPTH, TypeDef, TypeRef};

impl GraphQlSchema {
    /// Build a schema from a `__schema` introspection response (with or without a `data` wrapper).
    pub fn from_introspection(doc: &Value) -> Result<Self, String> {
        let schema = doc
            .pointer("/data/__schema")
            .or_else(|| doc.get("__schema"))
            .filter(|v| v.is_object())
            .ok_or("response has no '__schema' object (introspection may be disabled)")?;
        let root = |key: &str| {
            schema
                .get(key)
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                .filter(|n| is_name(n))
                .map(ToOwned::to_owned)
        };
        let mut out = Self {
            query_type: root("queryType"),
            mutation_type: root("mutationType"),
            subscription_type: root("subscriptionType"),
            types: BTreeMap::new(),
        };
        for ty in array(schema, "types") {
            let name = name_of(ty)?;
            let def = match ty.get("kind").and_then(Value::as_str) {
                Some("OBJECT" | "INTERFACE") => TypeDef::Fields(
                    array(ty, "fields")
                        .iter()
                        .map(|f| {
                            Ok(Field {
                                name: name_of(f)?,
                                args: introspected_inputs(array(f, "args"))?,
                                ty: introspected_type(f.get("type"), 0)?,
                            })
                        })
                        .collect::<Result<_, String>>()?,
                ),
                Some("INPUT_OBJECT") => {
                    TypeDef::Input(introspected_inputs(array(ty, "inputFields"))?)
                }
                Some("ENUM") => TypeDef::Enum(
                    array(ty, "enumValues")
                        .iter()
                        .map(name_of)
                        .collect::<Result<_, _>>()?,
                ),
                Some("UNION") => TypeDef::Union,
                _ => TypeDef::Scalar,
            };
            out.types.insert(name, def);
        }
        out.require_query()
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Names come from a remote server and are spliced into query text, so they must be plain names.
fn name_of(value: &Value) -> Result<String, String> {
    value
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| is_name(n))
        .map(ToOwned::to_owned)
        .ok_or_else(|| "introspection entry has a missing or invalid name".to_string())
}

fn introspected_inputs(items: &[Value]) -> Result<Vec<InputValue>, String> {
    items
        .iter()
        .map(|item| {
            Ok(InputValue {
                name: name_of(item)?,
                ty: introspected_type(item.get("type"), 0)?,
                has_default: item.get("defaultValue").is_some_and(|v| !v.is_null()),
            })
        })
        .collect()
}

fn introspected_type(value: Option<&Value>, depth: usize) -> Result<TypeRef, String> {
    let value = value.ok_or("introspection entry has no type")?;
    if depth > MAX_TYPE_DEPTH {
        return Err("type nesting is too deep".to_string());
    }
    let inner = || introspected_type(value.get("ofType"), depth + 1).map(Box::new);
    match value.get("kind").and_then(Value::as_str) {
        Some("NON_NULL") => Ok(TypeRef::NonNull(inner()?)),
        Some("LIST") => Ok(TypeRef::List(inner()?)),
        _ => Ok(TypeRef::Named(name_of(value)?)),
    }
}
