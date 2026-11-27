//! Single-pass YAML 1.2 specification loader and embedded JSON Schema validator.

use std::collections::HashMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

/// Embedded v1 JSON Schema (`https://loadbench.dev/schemas/v1.json`).
pub const SPEC_V1_SCHEMA_JSON: &str = include_str!("../../../../schemas/loadbench-spec.v1.json");

/// Maximum allowed raw YAML input size (1 MiB).
pub const MAX_YAML_BYTES: usize = 1024 * 1024;
/// Maximum allowed YAML nesting depth.
pub const MAX_YAML_DEPTH: usize = 64;
/// Maximum allowed total AST nodes (mitigates YAML alias-expansion / billion-laughs bombs).
pub const MAX_YAML_NODES: usize = 16_384;

/// 1-based source line and column span for a YAML node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    pub line: usize,
    pub col: usize,
}

/// A single schema validation failure mapped back to its YAML source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub instance_path: String,
    pub span: Option<SourceSpan>,
    pub message: String,
}

/// Result of parsing and validating a `loadbench.yaml` document.
#[derive(Debug, Clone)]
pub struct ValidatedDocument {
    pub value: Value,
    pub spans: HashMap<String, SourceSpan>,
}

/// Errors produced during spec loading and validation (mapped to CLI exit code `3`).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read spec file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML input exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)")]
    InputTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    #[error("YAML parse error: {0}")]
    YamlParse(String),
    #[error("YAML document must contain exactly one non-empty document (found {0})")]
    DocumentCount(usize),
    #[error("YAML nesting depth exceeded maximum of {max_depth}")]
    MaxDepthExceeded { max_depth: usize },
    #[error("YAML node/alias budget exceeded maximum of {max_nodes} nodes")]
    MaxNodesExceeded { max_nodes: usize },
    #[error("unsupported YAML construct at {span:?}: {detail}")]
    UnsupportedYaml {
        span: SourceSpan,
        detail: &'static str,
    },
    #[error("embedded JSON Schema is invalid: {0}")]
    InternalSchema(String),
    #[error("spec failed JSON Schema validation with {count} error(s)", count = .0.len())]
    SchemaValidation(Vec<SchemaViolation>),
    #[error(transparent)]
    LabelCardinality(#[from] crate::metrics::CardinalityError),
}

/// Read and validate a `loadbench.yaml` file from disk.
pub fn validate_file(path: &Path) -> Result<ValidatedDocument, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_YAML_BYTES as u64 {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
        });
    }
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    validate_str(&raw)
}

/// Parse YAML 1.2 in a single pass with `saphyr` and validate against the embedded v1 JSON Schema.
pub fn validate_str(yaml: &str) -> Result<ValidatedDocument, ConfigError> {
    validate_str_with_options(yaml, false, crate::metrics::DEFAULT_MAX_LABEL_CARDINALITY)
}

/// Parse YAML 1.2, validate against the embedded v1 JSON Schema, and enforce label cardinality caps.
pub fn validate_str_with_options(
    yaml: &str,
    include_phase_timings: bool,
    max_label_cardinality: usize,
) -> Result<ValidatedDocument, ConfigError> {
    if yaml.len() > MAX_YAML_BYTES {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: yaml.len(),
        });
    }

    let docs =
        MarkedYaml::load_from_str(yaml).map_err(|e| ConfigError::YamlParse(e.to_string()))?;
    if docs.len() != 1 {
        return Err(ConfigError::DocumentCount(docs.len()));
    }

    let mut spans = HashMap::new();
    let mut node_count = 0usize;
    let value = marked_to_json(&docs[0], "", 0, &mut node_count, &mut spans)?;

    let schema_val: Value = serde_json::from_str(SPEC_V1_SCHEMA_JSON)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;
    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;

    let violations: Vec<SchemaViolation> = validator
        .iter_errors(&value)
        .map(|err| {
            let instance_path = err.instance_path().to_string();
            let span = spans.get(&instance_path).copied();
            SchemaViolation {
                instance_path,
                span,
                message: err.to_string(),
            }
        })
        .collect();

    if !violations.is_empty() {
        return Err(ConfigError::SchemaValidation(violations));
    }

    crate::metrics::validate_spec_json_cardinality(
        &value,
        include_phase_timings,
        max_label_cardinality,
    )?;

    Ok(ValidatedDocument { value, spans })
}

fn span_of(node: &MarkedYaml<'_>) -> SourceSpan {
    SourceSpan {
        line: node.span.start.line(),
        col: node.span.start.col() + 1,
    }
}

fn escape_json_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn scalar_to_json(scalar: &Scalar<'_>, span: SourceSpan) -> Result<Value, ConfigError> {
    match scalar {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(Value::Bool(*b)),
        Scalar::Integer(i) => Ok(Value::Number((*i).into())),
        Scalar::FloatingPoint(f) => Number::from_f64(f.into_inner()).map(Value::Number).ok_or(
            ConfigError::UnsupportedYaml {
                span,
                detail: "non-finite floating point value (NaN/Inf)",
            },
        ),
        Scalar::String(s) => Ok(Value::String(s.to_string())),
    }
}

fn key_to_string(key: &MarkedYaml<'_>) -> Result<String, ConfigError> {
    let span = span_of(key);
    match &key.data {
        YamlData::Value(Scalar::String(s)) => Ok(s.to_string()),
        YamlData::Value(Scalar::Integer(i)) => Ok(i.to_string()),
        YamlData::Value(Scalar::Boolean(b)) => Ok(b.to_string()),
        _ => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "mapping keys must be strings, integers, or booleans",
        }),
    }
}

fn marked_to_json(
    node: &MarkedYaml<'_>,
    pointer: &str,
    depth: usize,
    node_count: &mut usize,
    spans: &mut HashMap<String, SourceSpan>,
) -> Result<Value, ConfigError> {
    if depth > MAX_YAML_DEPTH {
        return Err(ConfigError::MaxDepthExceeded {
            max_depth: MAX_YAML_DEPTH,
        });
    }
    *node_count += 1;
    if *node_count > MAX_YAML_NODES {
        return Err(ConfigError::MaxNodesExceeded {
            max_nodes: MAX_YAML_NODES,
        });
    }

    let span = span_of(node);
    spans.insert(pointer.to_string(), span);

    match &node.data {
        YamlData::Value(scalar) => scalar_to_json(scalar, span),
        YamlData::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                out.push(marked_to_json(
                    item,
                    &child_ptr,
                    depth + 1,
                    node_count,
                    spans,
                )?);
            }
            Ok(Value::Array(out))
        }
        YamlData::Mapping(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = key_to_string(k)?;
                if map.contains_key(&key_str) {
                    return Err(ConfigError::UnsupportedYaml {
                        span: span_of(k),
                        detail: "duplicate mapping key",
                    });
                }
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(&key_str));
                let val = marked_to_json(v, &child_ptr, depth + 1, node_count, spans)?;
                map.insert(key_str, val);
            }
            Ok(Value::Object(map))
        }
        YamlData::Tagged(_, inner) => marked_to_json(inner, pointer, depth + 1, node_count, spans),
        YamlData::Representation(raw, _, _) => Ok(Value::String(raw.to_string())),
        YamlData::Alias(_) => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "unresolved YAML alias",
        }),
        YamlData::BadValue => Err(ConfigError::UnsupportedYaml {
            span,
            detail: "invalid YAML scalar value",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SPEC: &str = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 50
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        checks:
          - status: 200
"#;

    #[test]
    fn valid_spec_passes_with_spans() {
        let doc = validate_str(VALID_SPEC).expect("valid spec should pass");
        assert_eq!(doc.value["version"], "1");
        assert!(doc.spans.contains_key("/phases/0/rate"));
    }

    #[test]
    fn yaml_12_fidelity_0777_and_yes_string() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: yes
    executor: "constant-arrival-rate"
    rate: 0777
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        let doc =
            validate_str(yaml).expect("0777 and unquoted yes in string field are valid YAML 1.2");
        assert_eq!(doc.value["phases"][0]["name"], "yes");
        assert_eq!(doc.value["phases"][0]["rate"], 777);
    }

    #[test]
    fn unquoted_yes_in_boolean_field_fails_with_line_col() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "15s"
    record_metrics: yes
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        let err = validate_str(yaml).expect_err("yes in boolean field must fail schema validation");
        match err {
            ConfigError::SchemaValidation(violations) => {
                assert_eq!(violations[0].instance_path, "/phases/0/record_metrics");
                let span = violations[0].span.expect("span must be recorded");
                assert_eq!(span.line, 10);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn env_placeholder_in_numeric_field_passes_schema() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "30s"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
        validate_str(yaml).expect("${TARGET_RPS} should be accepted by intOrEnv oneOf");
    }

    #[test]
    fn alias_bomb_and_excessive_depth_rejected() {
        let mut bomb = String::from(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://a.test\"\nx: &a [1,1,1,1,1,1,1,1]\n",
        );
        for i in 0..8 {
            let prev = if i == 0 {
                "a".to_string()
            } else {
                format!("b{}", i - 1)
            };
            bomb.push_str(&format!(
                "b{i}: &b{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
            ));
        }
        let err = validate_str(&bomb).expect_err("alias bomb must be rejected");
        assert!(
            matches!(
                err,
                ConfigError::MaxNodesExceeded { .. }
                    | ConfigError::UnsupportedYaml { .. }
                    | ConfigError::YamlParse(_)
            ),
            "unexpected error for alias bomb: {err:?}"
        );

        let mut deep = String::from("a:\n");
        for i in 1..=70 {
            deep.push_str(&"  ".repeat(i));
            deep.push_str("a:\n");
        }
        deep.push_str(&"  ".repeat(71));
        deep.push_str("1\n");
        let depth_err = validate_str(&deep).expect_err("excessive depth must be rejected");
        assert!(matches!(depth_err, ConfigError::MaxDepthExceeded { .. }));
    }

    #[test]
    fn over_cap_label_cardinality_fails_validation() {
        let err = validate_str_with_options(VALID_SPEC, false, 4)
            .expect_err("cardinality 6 > cap 4 must fail");
        assert!(matches!(
            err,
            ConfigError::LabelCardinality(crate::metrics::CardinalityError {
                estimated: 6,
                max: 4
            })
        ));
    }
}
