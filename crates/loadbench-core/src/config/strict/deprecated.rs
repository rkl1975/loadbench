//! Deprecated spec-field registry and JSON pointer pattern matching.

use serde_json::Value;

use super::url_lint::{StrictWarning, escape_segment};

/// Rule id for deprecated spec fields (see [`DEPRECATED_FIELDS`]).
pub const RULE_DEPRECATED_FIELD: &str = "strict/deprecated-field";

/// A deprecated spec field: warned about under `--strict` for at least one 1.x minor release
/// before it may be removed in spec `version: "2"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeprecatedField {
    /// JSON pointer pattern; a `*` segment matches any array index or object key.
    pub pointer: &'static str,
    /// Release that deprecated the field (e.g. `"1.1"`).
    pub since: &'static str,
    /// What to use instead.
    pub replacement: &'static str,
}

/// Deprecated v1 spec fields. Empty in v1.0.0: no legacy `v0.x` aliases exist in `config/`.
pub const DEPRECATED_FIELDS: &[DeprecatedField] = &[];

pub(super) fn lint_deprecated_fields(
    doc: &Value,
    deprecated: &[DeprecatedField],
    out: &mut Vec<StrictWarning>,
) {
    for field in deprecated {
        let segments: Vec<&str> = field
            .pointer
            .strip_prefix('/')
            .unwrap_or(field.pointer)
            .split('/')
            .collect();
        let mut matches = Vec::new();
        collect_pointer_matches(doc, &segments, String::new(), &mut matches);
        for pointer in matches {
            out.push(StrictWarning {
                rule: RULE_DEPRECATED_FIELD,
                pointer,
                message: format!(
                    "is deprecated since {} and will be removed in spec version \"2\"; use {} instead",
                    field.since, field.replacement
                ),
            });
        }
    }
}

fn collect_pointer_matches(node: &Value, segments: &[&str], prefix: String, out: &mut Vec<String>) {
    let Some((head, tail)) = segments.split_first() else {
        out.push(prefix);
        return;
    };
    match node {
        Value::Object(map) => {
            for (key, child) in map {
                let escaped = escape_segment(key);
                if *head == "*" || *head == escaped {
                    collect_pointer_matches(child, tail, format!("{prefix}/{escaped}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                if *head == "*" || head.parse::<usize>() == Ok(i) {
                    collect_pointer_matches(child, tail, format!("{prefix}/{i}"), out);
                }
            }
        }
        _ => {}
    }
}
