//! Single-pass YAML 1.2 loader, embedded v1 JSON Schema validator, and error/document types.

use std::collections::HashMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use super::env::{self, EnvLookup, EnvOptions, EnvViolation};
use super::features::{check_spec_features, check_value_features};
use super::semantics::{validate_spec, validate_spec_semantics_inner};
use super::types::{
    self, MAX_AGENTIC_CONTEXT_TOKENS, MAX_TOOL_PAYLOAD_BYTES, ReplayConfig, Spec, SpecKind,
};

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

/// Result of full spec validation including `${ENV_VAR}` interpolation, scalar coercion,
/// post-coercion schema re-validation, and typed [`Spec`] deserialization.
#[derive(Debug, Clone)]
pub struct ValidatedSpec {
    pub document: ValidatedDocument,
    pub spec: Option<Spec>,
    pub has_unresolved_env: bool,
    pub resolved_secrets: Vec<String>,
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
    #[error("environment variable resolution/coercion failed with {count} error(s)", count = .0.len())]
    EnvResolution(Vec<EnvViolation>),
    #[error("semantic validation failed at [{instance_path}]: {message}")]
    SemanticValidation {
        instance_path: String,
        message: String,
    },
    #[error(
        "unsupported feature at [{path}]: '{feature}' is disabled in this build for '{capability}'; rebuild with '--features {feature}' or '--all-features'"
    )]
    UnsupportedFeature {
        feature: &'static str,
        capability: &'static str,
        path: String,
    },
    #[error("failed to deserialize typed spec: {0}")]
    Deserialization(String),
    #[error(transparent)]
    LabelCardinality(#[from] crate::metrics::CardinalityError),
}

impl ConfigError {
    /// Return the primary [`SourceSpan`] associated with this error, if any.
    #[must_use]
    pub fn span(&self) -> Option<SourceSpan> {
        match self {
            Self::UnsupportedYaml { span, .. } => Some(*span),
            Self::SchemaValidation(violations) => violations.iter().find_map(|v| v.span),
            Self::EnvResolution(violations) => violations.iter().find_map(|v| v.span),
            _ => None,
        }
    }
}

/// Read and validate a `loadbench.yaml` file from disk, including `${ENV_VAR}` resolution,
/// scalar coercion, post-coercion schema re-validation, and typed [`Spec`] validation.
pub fn validate_file_with_env(
    path: &Path,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ValidatedSpec, ConfigError> {
    let raw = read_spec_file(path)?;
    validate_str_with_env(&raw, env, options)
}

/// Read and validate a `loadbench.yaml` file from disk.
pub fn validate_file(path: &Path) -> Result<ValidatedDocument, ConfigError> {
    let raw = read_spec_file(path)?;
    validate_str(&raw)
}

fn read_spec_file(path: &Path) -> Result<String, ConfigError> {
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
    std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Parse YAML 1.2 in a single pass with `saphyr`, validate against the embedded v1 JSON Schema,
/// resolve `${ENV_VAR}` placeholders with scalar coercion, re-validate the coerced JSON value
/// (without echoing resolved secret values), and deserialize/validate the typed [`Spec`].
pub fn validate_str_with_env(
    yaml: &str,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ValidatedSpec, ConfigError> {
    let initial = validate_str(yaml)?;
    let resolved = env::resolve_and_coerce(&initial.value, &initial.spans, env, options)?;

    // Post-coercion schema re-validation (redacting any resolved env values from error messages).
    validate_against_schema(&resolved.value, &initial.spans, &resolved.resolved_secrets)?;

    let spec = if !resolved.has_unresolved {
        let parsed: Spec = serde_json::from_value(resolved.value.clone())
            .map_err(|e| ConfigError::Deserialization(e.to_string()))?;
        validate_spec(&parsed)?;
        if parsed.kind == SpecKind::Replay {
            replay_config_from_value(&resolved.value)?;
        }
        Some(parsed)
    } else if let Ok(parsed) = serde_json::from_value::<Spec>(resolved.value.clone()) {
        check_spec_features(&parsed)?;
        validate_spec_semantics_inner(&parsed, true)?;
        if parsed.kind == SpecKind::Replay {
            let mut normalized = resolved.value.clone();
            normalize_unresolved_placeholders_for_semantics(&mut normalized);
            replay_config_from_value(&normalized)?;
        }
        Some(parsed)
    } else {
        check_value_features(&resolved.value)?;
        let mut normalized = resolved.value.clone();
        normalize_unresolved_placeholders_for_semantics(&mut normalized);
        let normalized_for_replay = (normalized.get("kind").and_then(Value::as_str)
            == Some("replay"))
        .then(|| normalized.clone());
        let parsed: Spec = serde_json::from_value(normalized)
            .map_err(|e| ConfigError::Deserialization(e.to_string()))?;
        validate_spec_semantics_inner(&parsed, true)?;
        if let Some(replay_doc) = normalized_for_replay.as_ref() {
            replay_config_from_value(replay_doc)?;
        }
        None
    };

    Ok(ValidatedSpec {
        document: ValidatedDocument {
            value: resolved.value,
            spans: initial.spans,
        },
        spec,
        has_unresolved_env: resolved.has_unresolved,
        resolved_secrets: resolved.resolved_secrets,
    })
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

    validate_against_schema(&value, &spans, &[])?;
    // Raw (pre-`${ENV}`) check: feeder object-store credentials must be env placeholders.
    if let Some((instance_path, message)) = types::find_literal_object_store_secret(&value) {
        return Err(ConfigError::SchemaValidation(vec![SchemaViolation {
            span: spans.get(&instance_path).copied(),
            instance_path,
            message,
        }]));
    }
    crate::metrics::validate_spec_json_cardinality(
        &value,
        include_phase_timings,
        max_label_cardinality,
    )?;

    Ok(ValidatedDocument { value, spans })
}

pub(super) fn validate_against_schema(
    value: &Value,
    spans: &HashMap<String, SourceSpan>,
    resolved_secrets: &[String],
) -> Result<(), ConfigError> {
    let schema_val: Value = serde_json::from_str(SPEC_V1_SCHEMA_JSON)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;
    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| ConfigError::InternalSchema(e.to_string()))?;

    let violations: Vec<SchemaViolation> = validator
        .iter_errors(value)
        .map(|err| {
            let instance_path = err.instance_path().to_string();
            let span = spans.get(&instance_path).copied();
            let raw_msg = err.to_string();
            let message = if resolved_secrets.is_empty() {
                raw_msg
            } else {
                env::redact_resolved_values(&raw_msg, resolved_secrets)
            };
            SchemaViolation {
                instance_path,
                span,
                message,
            }
        })
        .collect();

    if !violations.is_empty() {
        return Err(ConfigError::SchemaValidation(violations));
    }

    Ok(())
}

pub(super) fn normalize_unresolved_placeholders_for_semantics(value: &mut Value) {
    normalize_placeholders_at(value, "");
}

fn normalize_placeholders_at(node: &mut Value, pointer: &str) {
    match node {
        Value::String(s) if s.contains("${") => {
            if let Some(replacement) = placeholder_replacement_for_pointer(pointer) {
                *node = replacement;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                normalize_placeholders_at(item, &child_ptr);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(k));
                normalize_placeholders_at(v, &child_ptr);
            }
        }
        _ => {}
    }
}

fn step_subpath<'a>(segs: &'a [&'a str]) -> Option<&'a [&'a str]> {
    match segs {
        ["scenarios", _, "steps", _, rest @ ..]
        | ["setup", _, rest @ ..]
        | ["teardown", _, rest @ ..]
        | ["auth", "step", rest @ ..] => Some(rest),
        _ => None,
    }
}

fn placeholder_replacement_for_pointer(pointer: &str) -> Option<Value> {
    let segs: Vec<&str> = pointer.split('/').skip(1).collect();

    if let Some(step_rest) = step_subpath(segs.as_slice()) {
        return match step_rest {
            ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
            ["grpc", "calls_per_connection" | "max_messages"] => Some(Value::Number(1u64.into())),
            ["ws", "frames" | "max_events"] => Some(Value::Number(1u64.into())),
            ["sse", "max_events"] => Some(Value::Number(usize::MAX.into())),
            ["sse", "collect_events"] => Some(Value::Bool(true)),
            ["sse", "llm", "max_tokens"] => Some(Value::Number(1u64.into())),
            ["sse", "llm", "temperature"] => Number::from_f64(0.0).map(Value::Number),
            [
                "sse",
                "agentic_loop",
                "max_turns" | "max_tool_calls_per_turn",
            ] => Some(Value::Number(1u64.into())),
            ["sse", "agentic_loop", "max_context_tokens"] => {
                Some(Value::Number(MAX_AGENTIC_CONTEXT_TOKENS.into()))
            }
            [
                "sse",
                "agentic_loop",
                "max_tool_argument_bytes" | "max_tool_result_bytes",
            ] => Some(Value::Number(MAX_TOOL_PAYLOAD_BYTES.into())),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "seed"] => {
                Some(Value::Number(0u64.into()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "mock",
                "is_error",
            ] => Some(Value::Bool(false)),
            ["sse", "agentic_loop", "tool_handlers", _, "mock", "latency"] => {
                Some(Value::String("0ms".to_string()))
            }
            [
                "sse",
                "agentic_loop",
                "tool_handlers",
                _,
                "http" | "grpc" | "mcp",
                "timeout",
            ] => Some(Value::String("1s".to_string())),
            ["checks", _, "graphql_no_errors"] => Some(Value::Bool(true)),
            ["checks", _, "grpc_status"] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "min_events" | "min_messages" | "min_len" | "min_matches",
            ] => Some(Value::Number(0u64.into())),
            [
                "checks",
                _,
                "max_events" | "max_messages" | "max_len" | "max_matches",
            ] => Some(Value::Number(usize::MAX.into())),
            _ => None,
        };
    }

    match segs.as_slice() {
        ["safety", "max_rps" | "max_in_flight"] => Some(Value::Number(1u64.into())),
        ["safety", "abort_on", "error_rate"] => Number::from_f64(0.5).map(Value::Number),
        ["safety", "abort_on", "min_samples"] => Some(Value::Number(1u64.into())),
        // M6 cost fields (review round 2): coerced to numbers by `env::coercion_kind_for_pointer`.
        ["safety", "max_estimated_cost_usd"] => Number::from_f64(1.0).map(Value::Number),
        [
            "pricing",
            _,
            "input_per_1m" | "output_per_1m" | "cached_per_1m" | "reasoning_per_1m",
        ] => Number::from_f64(0.0).map(Value::Number),
        ["grpc", "reflection"] => Some(Value::Bool(true)),
        ["hooks", "max_operations"] => Some(Value::Number(1u64.into())),
        [
            "phases",
            _,
            "rate" | "start_rate" | "end_rate" | "vus" | "start_vus" | "end_vus" | "max_in_flight",
        ] => Some(Value::Number(1u64.into())),
        ["phases", _, "record_metrics"] => Some(Value::Bool(true)),
        ["scenarios", _, "weight"] => Some(Value::Number(1u64.into())),
        ["scenarios", _, "retry_on", "max_retries"] => Some(Value::Number(1u64.into())),
        ["replay", "speed"] => Number::from_f64(1.0).map(Value::Number),
        [
            "replay",
            "allow_mutations" | "preserve_auth" | "replay_recorded_hosts",
        ] => Some(Value::Bool(false)),
        _ => None,
    }
}

/// Extract and validate the top-level `replay:` block of a validated spec document.
///
/// `Spec` deliberately carries no `replay` field (the block is read from the validated JSON
/// document, `ValidatedSpec::document.value`, which already has `${ENV_VAR}` placeholders
/// resolved). Returns `Ok(None)` when the block is absent.
pub fn replay_config_from_value(document: &Value) -> Result<Option<ReplayConfig>, ConfigError> {
    let Some(raw) = document.get("replay") else {
        return Ok(None);
    };
    let cfg: ReplayConfig = serde_json::from_value(raw.clone())
        .map_err(|e| ConfigError::Deserialization(format!("replay block: {e}")))?;
    cfg.validate()?;
    Ok(Some(cfg))
}

fn span_of(node: &MarkedYaml<'_>) -> SourceSpan {
    SourceSpan {
        line: node.span.start.line(),
        col: node.span.start.col() + 1,
    }
}

pub(super) fn escape_json_pointer(segment: &str) -> String {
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
