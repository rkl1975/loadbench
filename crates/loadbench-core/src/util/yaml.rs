//! Fail-closed `saphyr::MarkedYaml` to `serde_json::Value` conversion with span tracking.

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::util::text::escape_json_pointer;

/// Policy options controlling YAML-to-JSON conversion.
///
/// [`Default`] is fail-closed: duplicate keys rejected, non-string keys rejected, raw
/// `Representation` nodes rejected, depth capped at `64`, and node count capped at `16_384`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlJsonOptions {
    pub reject_duplicate_keys: bool,
    pub allow_non_string_keys: bool,
    pub allow_representation: bool,
    pub max_depth: usize,
    pub max_nodes: Option<usize>,
}

impl Default for YamlJsonOptions {
    fn default() -> Self {
        Self {
            reject_duplicate_keys: true,
            allow_non_string_keys: false,
            allow_representation: false,
            max_depth: 64,
            max_nodes: Some(16_384),
        }
    }
}

/// Errors produced when parsing or converting YAML documents into JSON values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum YamlJsonError {
    #[error("YAML parse error: {0}")]
    Parse(String),
    #[error("YAML must contain exactly one document (found {0})")]
    DocumentCount(usize),
    #[error("YAML nesting depth exceeded maximum")]
    MaxDepthExceeded,
    #[error("YAML node count exceeded maximum")]
    MaxNodesExceeded,
    #[error("unsupported YAML at line {line}, col {col}: {detail}")]
    Unsupported {
        line: usize,
        col: usize,
        detail: &'static str,
    },
}

/// Callback invoked with `(json_pointer, line, col)` (1-based line and column) while traversing.
pub type SpanVisitor<'a> = &'a mut dyn FnMut(&str, usize, usize);

/// Convert a [`MarkedYaml`] tree into a [`serde_json::Value`] according to `opts`.
///
/// When `on_span` is `Some`, it is invoked with `(json_pointer, line, col)` (1-based `line` and
/// `col = start.col() + 1`) for every visited node. For `YamlData::Tagged`, the inner node is
/// converted under the same pointer so `on_span` receives the inner span.
// allow-public-api: consumed by #478-#480 migrations
pub fn marked_to_json(
    node: &MarkedYaml<'_>,
    opts: &YamlJsonOptions,
    on_span: Option<SpanVisitor<'_>>,
) -> Result<Value, YamlJsonError> {
    let mut node_count = 0usize;
    let mut on_span = on_span;
    convert_node(node, "", 0, &mut node_count, opts, &mut on_span)
}

/// Parse a single-document YAML string and convert it into a [`serde_json::Value`].
///
/// Rejects empty or multi-document inputs with [`YamlJsonError::DocumentCount`].
// allow-public-api: consumed by #478-#480 migrations
pub fn parse_yaml_str_to_json(input: &str, opts: &YamlJsonOptions) -> Result<Value, YamlJsonError> {
    let docs = MarkedYaml::load_from_str(input).map_err(|e| YamlJsonError::Parse(e.to_string()))?;
    if docs.len() != 1 {
        return Err(YamlJsonError::DocumentCount(docs.len()));
    }
    marked_to_json(&docs[0], opts, None)
}

fn span_of(node: &MarkedYaml<'_>) -> (usize, usize) {
    (node.span.start.line(), node.span.start.col() + 1)
}

fn key_to_string(key: &MarkedYaml<'_>, opts: &YamlJsonOptions) -> Result<String, YamlJsonError> {
    match &key.data {
        YamlData::Value(Scalar::String(s)) => Ok(s.to_string()),
        YamlData::Value(Scalar::Integer(i)) if opts.allow_non_string_keys => Ok(i.to_string()),
        YamlData::Value(Scalar::Boolean(b)) if opts.allow_non_string_keys => Ok(b.to_string()),
        _ => {
            let (line, col) = span_of(key);
            let detail = if opts.allow_non_string_keys {
                "mapping keys must be strings, integers, or booleans"
            } else {
                "non-string mapping key"
            };
            Err(YamlJsonError::Unsupported { line, col, detail })
        }
    }
}

fn scalar_to_json(scalar: &Scalar<'_>, line: usize, col: usize) -> Result<Value, YamlJsonError> {
    match scalar {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(Value::Bool(*b)),
        Scalar::Integer(i) => Ok(Value::Number(Number::from(*i))),
        Scalar::FloatingPoint(f) => {
            Number::from_f64(f.into_inner())
                .map(Value::Number)
                .ok_or(YamlJsonError::Unsupported {
                    line,
                    col,
                    detail: "non-finite floating point value",
                })
        }
        Scalar::String(s) => Ok(Value::String(s.to_string())),
    }
}

fn convert_node(
    node: &MarkedYaml<'_>,
    pointer: &str,
    depth: usize,
    node_count: &mut usize,
    opts: &YamlJsonOptions,
    on_span: &mut Option<SpanVisitor<'_>>,
) -> Result<Value, YamlJsonError> {
    if depth > opts.max_depth {
        return Err(YamlJsonError::MaxDepthExceeded);
    }
    *node_count = node_count.saturating_add(1);
    if let Some(max_nodes) = opts.max_nodes
        && *node_count > max_nodes
    {
        return Err(YamlJsonError::MaxNodesExceeded);
    }

    let (line, col) = span_of(node);
    if let Some(cb) = on_span.as_deref_mut() {
        cb(pointer, line, col);
    }

    match &node.data {
        YamlData::Value(scalar) => scalar_to_json(scalar, line, col),
        YamlData::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if on_span.is_some() {
                    let child_ptr = format!("{pointer}/{idx}");
                    out.push(convert_node(
                        item,
                        &child_ptr,
                        depth + 1,
                        node_count,
                        opts,
                        on_span,
                    )?);
                } else {
                    out.push(convert_node(
                        item,
                        "",
                        depth + 1,
                        node_count,
                        opts,
                        on_span,
                    )?);
                }
            }
            Ok(Value::Array(out))
        }
        YamlData::Mapping(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = key_to_string(k, opts)?;
                if opts.reject_duplicate_keys && map.contains_key(&key_str) {
                    let (key_line, key_col) = span_of(k);
                    return Err(YamlJsonError::Unsupported {
                        line: key_line,
                        col: key_col,
                        detail: "duplicate mapping key",
                    });
                }
                let val = if on_span.is_some() {
                    let child_ptr = format!("{pointer}/{}", escape_json_pointer(&key_str));
                    convert_node(v, &child_ptr, depth + 1, node_count, opts, on_span)?
                } else {
                    convert_node(v, "", depth + 1, node_count, opts, on_span)?
                };
                map.insert(key_str, val);
            }
            Ok(Value::Object(map))
        }
        YamlData::Tagged(_, inner) => {
            convert_node(inner, pointer, depth + 1, node_count, opts, on_span)
        }
        YamlData::Representation(raw, _, _) => {
            if opts.allow_representation {
                Ok(Value::String(raw.to_string()))
            } else {
                Err(YamlJsonError::Unsupported {
                    line,
                    col,
                    detail: "raw YAML representation",
                })
            }
        }
        YamlData::Alias(_) => Err(YamlJsonError::Unsupported {
            line,
            col,
            detail: "unresolved YAML alias",
        }),
        YamlData::BadValue => Err(YamlJsonError::Unsupported {
            line,
            col,
            detail: "invalid YAML value",
        }),
    }
}

#[cfg(test)]
#[path = "yaml_tests.rs"]
mod tests;
