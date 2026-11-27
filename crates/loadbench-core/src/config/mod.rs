//! Single-pass YAML 1.2 specification loader, embedded JSON Schema validator,
//! post-parse `${ENV_VAR}` coercion, typed config structs, and RFC 9535 JSONPath checks.

pub mod checks;
pub mod env;
pub mod lifecycle;
pub mod types;

use std::collections::HashMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde_json::{Map, Number, Value};
use thiserror::Error;

pub use checks::{
    CheckFailure, CompiledJsonPathCheck, compile_jsonpath, evaluate_check, validate_check,
};
pub use env::{EnvLookup, EnvOptions, EnvViolation, ProcessEnv, resolve_and_coerce};
pub use lifecycle::{AuthConfig, Setup, Teardown, validate_lifecycle, validate_step};
pub use types::{
    AbortOnConfig, BackoffStrategy, CheckConfig, ExecutorKind, ExtractConfig, ExtractFailurePolicy,
    FeederConfig, FeederMode, OnExhausted, PhaseConfig, RetryConfig, SafetyConfig, ScenarioConfig,
    Spec, SpecKind, StepConfig, Timeouts, parse_duration,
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
    #[error("failed to deserialize typed spec: {0}")]
    Deserialization(String),
    #[error(transparent)]
    LabelCardinality(#[from] crate::metrics::CardinalityError),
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
        Some(parsed)
    } else if let Ok(parsed) = serde_json::from_value::<Spec>(resolved.value.clone()) {
        validate_spec(&parsed)?;
        Some(parsed)
    } else {
        None
    };

    Ok(ValidatedSpec {
        document: ValidatedDocument {
            value: resolved.value,
            spans: initial.spans,
        },
        spec,
        has_unresolved_env: resolved.has_unresolved,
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
    crate::metrics::validate_spec_json_cardinality(
        &value,
        include_phase_timings,
        max_label_cardinality,
    )?;

    Ok(ValidatedDocument { value, spans })
}

fn validate_against_schema(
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

/// Run semantic validation on a deserialized [`Spec`].
pub fn validate_spec(spec: &Spec) -> Result<(), ConfigError> {
    spec.timeouts.connect_duration()?;
    spec.timeouts.tls_duration()?;
    spec.timeouts.request_duration()?;
    spec.timeouts.graceful_stop_duration()?;

    if let Some(abort_on) = &spec.safety.abort_on {
        if !(0.0..=1.0).contains(&abort_on.error_rate) {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/safety/abort_on/error_rate".to_string(),
                message: "error_rate must be between 0.0 and 1.0".to_string(),
            });
        }
        let window = parse_duration(&abort_on.window, "/safety/abort_on/window")?;
        if window.is_zero() {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/safety/abort_on/window".to_string(),
                message: "abort_on.window must be greater than 0".to_string(),
            });
        }
    }

    lifecycle::validate_lifecycle(&spec.setup, &spec.teardown, spec.auth.as_ref())?;

    for (idx, phase) in spec.phases.iter().enumerate() {
        let dur = parse_duration(&phase.duration, &format!("/phases/{idx}/duration"))?;
        if dur.is_zero() {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("/phases/{idx}/duration"),
                message: "phase duration must be greater than 0".to_string(),
            });
        }
        match phase.executor {
            ExecutorKind::ConstantArrivalRate if phase.rate.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-arrival-rate phase requires 'rate'".to_string(),
                });
            }
            ExecutorKind::RampingArrivalRate
                if phase.start_rate.is_none() || phase.end_rate.is_none() =>
            {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-arrival-rate phase requires 'start_rate' and 'end_rate'"
                        .to_string(),
                });
            }
            ExecutorKind::ConstantVus if phase.vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "constant-vus phase requires 'vus'".to_string(),
                });
            }
            ExecutorKind::RampingVus if phase.start_vus.is_none() || phase.end_vus.is_none() => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("/phases/{idx}"),
                    message: "ramping-vus phase requires 'start_vus' and 'end_vus'".to_string(),
                });
            }
            _ => {}
        }
    }

    for (s_idx, scenario) in spec.scenarios.iter().enumerate() {
        for (st_idx, step) in scenario.steps.iter().enumerate() {
            lifecycle::validate_step(step, &format!("/scenarios/{s_idx}/steps/{st_idx}"))?;
        }
    }

    Ok(())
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
    fn env_scalar_coercion_and_allow_unresolved_flag() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
safety:
  abort_on:
    error_rate: "${MAX_ERR_RATE}"
    window: "${ABORT_WINDOW}"
    min_samples: "${MIN_SAMPLES}"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "${PHASE_DURATION}"
    record_metrics: "${RECORD_METRICS}"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        headers:
          Authorization: "Bearer ${API_TOKEN}"
"#;

        // Missing env vars fail when allow_unresolved_env is false.
        let empty_env: HashMap<String, String> = HashMap::new();
        let err = validate_str_with_env(yaml, &empty_env, EnvOptions::default())
            .expect_err("missing env vars must fail");
        assert!(matches!(err, ConfigError::EnvResolution(_)));

        // Unresolved env vars pass when allow_unresolved_env is true.
        let unresolved_ok = validate_str_with_env(
            yaml,
            &empty_env,
            EnvOptions {
                allow_unresolved_env: true,
            },
        )
        .expect("allow_unresolved_env should succeed");
        assert!(unresolved_ok.has_unresolved_env);
        assert!(unresolved_ok.spec.is_none());

        // Full env map coerces integer, float, boolean, duration, and interpolates strings.
        let env = HashMap::from([
            ("MAX_ERR_RATE".to_string(), "0.05".to_string()),
            ("ABORT_WINDOW".to_string(), "10s".to_string()),
            ("MIN_SAMPLES".to_string(), "25".to_string()),
            ("TARGET_RPS".to_string(), "250".to_string()),
            ("PHASE_DURATION".to_string(), "30s".to_string()),
            ("RECORD_METRICS".to_string(), "false".to_string()),
            ("API_TOKEN".to_string(), "super-secret-token".to_string()),
        ]);

        let validated = validate_str_with_env(yaml, &env, EnvOptions::default())
            .expect("coerced spec should pass");
        assert!(!validated.has_unresolved_env);
        assert_eq!(validated.document.value["phases"][0]["rate"], 250);
        assert_eq!(
            validated.document.value["phases"][0]["record_metrics"],
            false
        );

        let spec = validated.spec.expect("typed Spec must be populated");
        assert_eq!(spec.phases[0].rate, Some(250));
        assert!(!spec.phases[0].record_metrics);
        assert_eq!(
            spec.scenarios[0].steps[0]
                .headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer super-secret-token")
        );
        let abort_on = spec.safety.abort_on.expect("abort_on present");
        assert!((abort_on.error_rate - 0.05).abs() < f64::EPSILON);
        assert_eq!(abort_on.min_samples, Some(25));
    }

    #[test]
    fn post_coercion_errors_never_echo_resolved_secret_values() {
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
        headers:
          Authorization: "Bearer ${SECRET_TOKEN}"
"#;
        // Negative integer coerces to -5, then fails post-coercion schema minimum: 0.
        let env_neg = HashMap::from([
            ("TARGET_RPS".to_string(), "-5".to_string()),
            ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
        ]);
        let err = validate_str_with_env(yaml, &env_neg, EnvOptions::default())
            .expect_err("negative coerced rate must fail schema re-validation");
        let rendered = format!("{err:?}");
        assert!(!rendered.contains("secret-xyz-987"));

        // Non-numeric string fails coercion without echoing the raw value.
        let env_bad = HashMap::from([
            ("TARGET_RPS".to_string(), "secret-bad-value-42".to_string()),
            ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
        ]);
        let err2 = validate_str_with_env(yaml, &env_bad, EnvOptions::default())
            .expect_err("non-integer env var must fail coercion");
        let rendered2 = format!("{err2:?}");
        assert!(!rendered2.contains("secret-bad-value-42"));
    }

    #[test]
    fn jsonpath_rfc9535_min_len_and_min_matches_semantics() {
        let empty_items = serde_json::json!({"items": []});
        let populated_items = serde_json::json!({"items": [{"id": 1}, {"id": 2}]});

        // Singular query with min_len: 1 fails on empty array, passes on non-empty array.
        let len_check = CheckConfig {
            jsonpath: Some("$.items".to_string()),
            min_len: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&len_check, None, Some(&empty_items)),
            Err(CheckFailure::LengthTooShort {
                min: 1,
                actual: 0,
                ..
            })
        ));
        assert!(evaluate_check(&len_check, None, Some(&populated_items)).is_ok());

        // Wildcard query with min_matches / max_matches evaluates NodeList cardinality.
        let matches_check = CheckConfig {
            jsonpath: Some("$.items[*]".to_string()),
            min_matches: Some(1),
            max_matches: Some(2),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&matches_check, None, Some(&empty_items)),
            Err(CheckFailure::TooFewMatches {
                min: 1,
                actual: 0,
                ..
            })
        ));
        assert!(evaluate_check(&matches_check, None, Some(&populated_items)).is_ok());

        // String and Object length checks.
        let payload =
            serde_json::json!({"name": "loadbench", "meta": {"a": 1, "b": 2}, "count": 5});
        let str_check = CheckConfig {
            jsonpath: Some("$.name".to_string()),
            min_len: Some(4),
            max_len: Some(12),
            ..Default::default()
        };
        assert!(evaluate_check(&str_check, None, Some(&payload)).is_ok());

        let obj_check = CheckConfig {
            jsonpath: Some("$.meta".to_string()),
            min_len: Some(2),
            max_len: Some(2),
            ..Default::default()
        };
        assert!(evaluate_check(&obj_check, None, Some(&payload)).is_ok());

        // Number has no length -> UnsupportedLengthType.
        let num_check = CheckConfig {
            jsonpath: Some("$.count".to_string()),
            min_len: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            evaluate_check(&num_check, None, Some(&payload)),
            Err(CheckFailure::UnsupportedLengthType { kind: "number", .. })
        ));
    }

    #[test]
    fn setup_teardown_and_auth_refresh_deserialize_and_validate_offline() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
timeouts:
  connect: "5s"
  tls: "5s"
  request: "30s"
  graceful_stop: "10s"
safety:
  allow_hosts: ["staging-api.example.com"]
  max_rps: 5000
  max_in_flight: 2000
setup:
  - post: "/v1/admin/seed"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
    extract:
      tenant_id: { path: "$.tenant_id", secret: false }
teardown:
  - delete: "/v1/admin/seed/{{setup.tenant_id}}"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
auth:
  refresh_interval: "10m"
  step:
    post: "/v1/auth/service-token"
    json:
      client_secret: "${SERVICE_CLIENT_SECRET}"
    extract:
      service_jwt: { path: "$.access_token", secret: true }
feeders:
  users:
    path: "./data/users.csv"
    mode: "unique"
    on_exhausted: "stop"
    sensitive_columns: ["password"]
phases:
  - name: "peak"
    executor: "ramping-arrival-rate"
    start_rate: 100
    end_rate: 1000
    duration: "2m"
    max_in_flight: 1500
scenarios:
  - name: "checkout"
    weight: 70
    on_extract_failure: "abort_iteration"
    retry_on:
      statuses: [429, 503]
      max_retries: 2
      backoff: "exponential"
    steps:
      - name: "get_cart"
        get: "/v1/cart"
        extract:
          cart_id: "$.cart.id"
        checks:
          - status: 200
          - jsonpath: "$.items"
            min_len: 1
"#;
        let env = HashMap::from([
            ("ADMIN_SEED_TOKEN".to_string(), "seed-tok".to_string()),
            ("SERVICE_CLIENT_SECRET".to_string(), "svc-sec".to_string()),
        ]);

        let validated = validate_str_with_env(yaml, &env, EnvOptions::default())
            .expect("setup/teardown/auth spec must validate offline");
        let spec = validated.spec.expect("Spec must deserialize");
        assert_eq!(spec.setup.len(), 1);
        assert_eq!(spec.teardown.len(), 1);
        let auth = spec.auth.as_ref().expect("auth must be present");
        assert_eq!(
            auth.refresh_interval_duration().unwrap(),
            std::time::Duration::from_secs(600)
        );
        assert!(auth.step.extract["service_jwt"].secret);
        assert!(!spec.scenarios[0].steps[0].extract["cart_id"].secret);
        assert_eq!(
            spec.scenarios[0].steps[0].extract["cart_id"].path,
            "$.cart.id"
        );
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
