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
    FeederConfig, FeederMode, GrpcSpecConfig, GrpcStepConfig, HooksConfig, MetricsServerSpecConfig,
    OnExhausted, OtlpSpecConfig, PhaseConfig, RemoteWriteSpecConfig, RetryConfig, RhaiScriptSource,
    SafetyConfig, ScenarioConfig, Spec, SpecKind, SseStepConfig, StepConfig, TelemetryConfig,
    Timeouts, WsStepConfig, parse_duration,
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

    #[test]
    fn v04_backwards_compatibility_and_default_values() {
        let empty_env: HashMap<String, String> = HashMap::new();
        let validated = validate_str_with_env(VALID_SPEC, &empty_env, EnvOptions::default())
            .expect("existing http v1 spec must continue validating");
        let spec = validated.spec.expect("Spec must materialize");
        assert_eq!(spec.kind, SpecKind::Http);
        assert!(spec.grpc.is_none());
        assert!(spec.telemetry.is_none());
        assert!(spec.hooks.is_none());
        let step = &spec.scenarios[0].steps[0];
        assert!(step.grpc.is_none());
        assert!(step.ws.is_none());
        assert!(step.sse.is_none());
        assert!(step.hooks.is_none());
        let check = &step.checks[0];
        assert!(check.grpc_status.is_none());
        assert!(check.min_events.is_none());
        assert!(check.max_events.is_none());

        let tel_default = TelemetryConfig::default();
        assert_eq!(tel_default.region, "local");
        assert!(tel_default.prometheus_remote_write.is_none());
        assert!(tel_default.otlp.is_none());
        assert!(tel_default.metrics_server.is_none());

        let metrics_srv_default = MetricsServerSpecConfig::default();
        assert_eq!(metrics_srv_default.bind, "127.0.0.1:9090");
        assert!(metrics_srv_default.auth_token.is_none());

        let sse_default = SseStepConfig::default();
        assert!(sse_default.collect_events);
    }

    #[test]
    fn v04_http_and_http3_with_telemetry_and_hooks_validate_end_to_end() {
        let yaml_http = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_TOKEN}"
      timeout: "header-value-not-a-duration"
    timeout: "${PROM_TIMEOUT}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_KEY}"
    interval: "${OTLP_INTERVAL}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
hooks:
  max_operations: "${TOP_MAX_OPS}"
  before_request: "fn before_request(req) {}"
  after_response:
    path: "scripts/after.rhai"
phases:
  - name: "steady"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "10s"
scenarios:
  - name: "api"
    steps:
      - get: "/v1/items"
        hooks:
          max_operations: "${STEP_MAX_OPS}"
          before_request:
            script: "fn before_request(req) { req.set_header(\"x-step\", \"1\"); }"
          after_response: "fn after_response(res) {}"
        checks:
          - status: 200
"#;
        let env = HashMap::from([
            ("PROM_TOKEN".to_string(), "prom-secret".to_string()),
            ("PROM_TIMEOUT".to_string(), "15s".to_string()),
            ("OTLP_KEY".to_string(), "otlp-secret".to_string()),
            ("OTLP_INTERVAL".to_string(), "20s".to_string()),
            ("METRICS_TOKEN".to_string(), "metrics-secret".to_string()),
            ("TOP_MAX_OPS".to_string(), "4000".to_string()),
            ("STEP_MAX_OPS".to_string(), "2000".to_string()),
        ]);

        let validated = validate_str_with_env(yaml_http, &env, EnvOptions::default())
            .expect("http spec with telemetry and hooks must validate end-to-end");
        let spec = validated.spec.expect("Spec must deserialize");
        let telemetry = spec.telemetry.as_ref().expect("telemetry present");
        assert_eq!(telemetry.region, "local");
        let rw = telemetry.prometheus_remote_write.as_ref().unwrap();
        assert_eq!(rw.timeout, "15s");
        assert_eq!(rw.interval, "10s");
        assert_eq!(
            rw.headers.get("timeout").map(String::as_str),
            Some("header-value-not-a-duration")
        );
        let otlp = telemetry.otlp.as_ref().unwrap();
        assert_eq!(otlp.timeout, "10s");
        assert_eq!(otlp.interval, "20s");
        let ms = telemetry.metrics_server.as_ref().unwrap();
        assert_eq!(ms.bind, "127.0.0.1:9090");
        assert_eq!(ms.auth_token.as_deref(), Some("metrics-secret"));

        let top_hooks = spec.hooks.as_ref().unwrap();
        assert_eq!(top_hooks.max_operations, Some(4000));
        assert_eq!(
            top_hooks.before_request,
            Some(RhaiScriptSource {
                script: Some("fn before_request(req) {}".to_string()),
                path: None,
            })
        );
        assert_eq!(
            top_hooks.after_response,
            Some(RhaiScriptSource {
                script: None,
                path: Some("scripts/after.rhai".to_string()),
            })
        );

        let step_hooks = spec.scenarios[0].steps[0].hooks.as_ref().unwrap();
        assert_eq!(step_hooks.max_operations, Some(2000));

        // Round-trip Spec through serde_json::Value and verify lossless equality.
        let serialized = serde_json::to_value(&spec).unwrap();
        let round_tripped: Spec = serde_json::from_value(serialized)
            .expect("round-tripped Spec must deserialize cleanly");
        assert_eq!(round_tripped, spec);

        // HTTP/3 spec validates end-to-end as well.
        let yaml_http3 = r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
telemetry:
  region: "us-west-2"
  metrics_server:
    bind: "127.0.0.1:9191"
phases:
  - name: "quic"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "fetch"
    steps:
      - get: "/health"
        checks:
          - status: 200
"#;
        let h3_validated = validate_str_with_env(yaml_http3, &env, EnvOptions::default())
            .expect("http3 spec must validate end-to-end");
        let h3_spec = h3_validated.spec.expect("http3 Spec must deserialize");
        assert_eq!(h3_spec.kind, SpecKind::Http3);
        assert_eq!(h3_spec.telemetry.unwrap().region, "us-west-2");
    }

    #[test]
    fn v04_grpc_ws_sse_specs_validate_schema_coerce_env_and_round_trip() {
        let grpc_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["${PROTO_PATH}"]
  include_paths: ["${INCLUDE_DIR}"]
  descriptor_set: "${DESC_SET}"
  reflection: "${GRPC_REFL}"
setup:
  - post: "/seed"
    hooks:
      max_operations: "${SETUP_MAX_OPS}"
phases:
  - name: "grpc_phase"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "${GRPC_METHOD}"
          metadata:
            authorization: "Bearer ${GRPC_TOKEN}"
            calls_per_connection: "not-an-integer"
          json:
            item_id: "abc"
          calls_per_connection: "${CALLS_PER_CONN}"
        checks:
          - grpc_status: "${EXPECTED_GRPC_STATUS}"
"#;
        let grpc_env = HashMap::from([
            ("PROTO_PATH".to_string(), "proto/orders.proto".to_string()),
            ("INCLUDE_DIR".to_string(), "proto/".to_string()),
            ("DESC_SET".to_string(), "proto/orders.binpb".to_string()),
            ("GRPC_REFL".to_string(), "true".to_string()),
            ("SETUP_MAX_OPS".to_string(), "1500".to_string()),
            (
                "GRPC_METHOD".to_string(),
                "orders.v1.OrderService/Create".to_string(),
            ),
            ("GRPC_TOKEN".to_string(), "grpc-secret".to_string()),
            ("CALLS_PER_CONN".to_string(), "8".to_string()),
            ("EXPECTED_GRPC_STATUS".to_string(), "0".to_string()),
        ]);

        let initial_grpc = validate_str(grpc_yaml).expect("grpc pre-coercion schema must pass");
        let resolved_grpc = env::resolve_and_coerce(
            &initial_grpc.value,
            &initial_grpc.spans,
            &grpc_env,
            EnvOptions::default(),
        )
        .expect("grpc env coercion must succeed");
        validate_against_schema(
            &resolved_grpc.value,
            &initial_grpc.spans,
            &resolved_grpc.resolved_secrets,
        )
        .expect("grpc post-coercion schema must pass");
        let grpc_spec: Spec =
            serde_json::from_value(resolved_grpc.value).expect("grpc Spec must deserialize");
        assert_eq!(grpc_spec.kind, SpecKind::Grpc);
        let grpc_cfg = grpc_spec.grpc.as_ref().unwrap();
        assert_eq!(grpc_cfg.proto_files, vec!["proto/orders.proto"]);
        assert_eq!(grpc_cfg.include_paths, vec!["proto/"]);
        assert_eq!(
            grpc_cfg.descriptor_set.as_deref(),
            Some("proto/orders.binpb")
        );
        assert!(grpc_cfg.reflection);
        assert_eq!(
            grpc_spec.setup[0]
                .hooks
                .as_ref()
                .and_then(|h| h.max_operations),
            Some(1500)
        );
        let grpc_step = grpc_spec.scenarios[0].steps[0].grpc.as_ref().unwrap();
        assert_eq!(grpc_step.method, "orders.v1.OrderService/Create");
        assert_eq!(grpc_step.calls_per_connection, Some(8));
        assert_eq!(
            grpc_step
                .metadata
                .get("calls_per_connection")
                .map(String::as_str),
            Some("not-an-integer")
        );
        assert_eq!(
            grpc_spec.scenarios[0].steps[0].checks[0].grpc_status,
            Some(0)
        );
        let grpc_rt = serde_json::to_value(&grpc_spec).unwrap();
        let grpc_round_tripped: Spec = serde_json::from_value(grpc_rt)
            .expect("round-tripped grpc Spec must deserialize cleanly");
        assert_eq!(grpc_round_tripped, grpc_spec);

        // WebSocket spec
        let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "ws_phase"
    executor: "constant-vus"
    vus: 4
    duration: "5s"
scenarios:
  - name: "echo"
    steps:
      - ws:
          path: "${WS_PATH}"
          headers:
            ping_interval: "literal-header"
          send_text: "${WS_TEXT}"
          frames: "${WS_FRAMES}"
          ping_interval: "${WS_PING}"
          send_interval: "${WS_SEND}"
"#;
        let ws_env = HashMap::from([
            ("WS_PATH".to_string(), "/v1/stream".to_string()),
            ("WS_TEXT".to_string(), "hello".to_string()),
            ("WS_FRAMES".to_string(), "12".to_string()),
            ("WS_PING".to_string(), "15s".to_string()),
            ("WS_SEND".to_string(), "100ms".to_string()),
        ]);
        let initial_ws = validate_str(ws_yaml).expect("ws pre-coercion schema must pass");
        let resolved_ws = env::resolve_and_coerce(
            &initial_ws.value,
            &initial_ws.spans,
            &ws_env,
            EnvOptions::default(),
        )
        .expect("ws env coercion must succeed");
        validate_against_schema(
            &resolved_ws.value,
            &initial_ws.spans,
            &resolved_ws.resolved_secrets,
        )
        .expect("ws post-coercion schema must pass");
        let ws_spec: Spec =
            serde_json::from_value(resolved_ws.value).expect("ws Spec must deserialize");
        assert_eq!(ws_spec.kind, SpecKind::Ws);
        let ws_step = ws_spec.scenarios[0].steps[0].ws.as_ref().unwrap();
        assert_eq!(ws_step.path.as_deref(), Some("/v1/stream"));
        assert_eq!(ws_step.send_text.as_deref(), Some("hello"));
        assert_eq!(ws_step.frames, Some(12));
        assert_eq!(ws_step.ping_interval.as_deref(), Some("15s"));
        assert_eq!(ws_step.send_interval.as_deref(), Some("100ms"));

        // SSE spec (also check default collect_events: true and coerced collect_events: false)
        let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "sse_phase"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "events"
    steps:
      - sse:
          method: "POST"
          path: "${SSE_PATH}"
          headers:
            max_events: "header-value"
          json:
            topic: "news"
          max_events: "${SSE_MAX_EVENTS}"
          collect_events: "${SSE_COLLECT}"
        checks:
          - min_events: "${MIN_EV}"
            max_events: "${MAX_EV}"
      - sse:
          path: "/v1/default-collect"
"#;
        let sse_env = HashMap::from([
            ("SSE_PATH".to_string(), "/v1/events".to_string()),
            ("SSE_MAX_EVENTS".to_string(), "25".to_string()),
            ("SSE_COLLECT".to_string(), "false".to_string()),
            ("MIN_EV".to_string(), "1".to_string()),
            ("MAX_EV".to_string(), "25".to_string()),
        ]);
        let initial_sse = validate_str(sse_yaml).expect("sse pre-coercion schema must pass");
        let resolved_sse = env::resolve_and_coerce(
            &initial_sse.value,
            &initial_sse.spans,
            &sse_env,
            EnvOptions::default(),
        )
        .expect("sse env coercion must succeed");
        validate_against_schema(
            &resolved_sse.value,
            &initial_sse.spans,
            &resolved_sse.resolved_secrets,
        )
        .expect("sse post-coercion schema must pass");
        let sse_spec: Spec =
            serde_json::from_value(resolved_sse.value).expect("sse Spec must deserialize");
        assert_eq!(sse_spec.kind, SpecKind::Sse);
        let sse_step0 = sse_spec.scenarios[0].steps[0].sse.as_ref().unwrap();
        assert_eq!(sse_step0.method.as_deref(), Some("POST"));
        assert_eq!(sse_step0.path, "/v1/events");
        assert_eq!(sse_step0.max_events, Some(25));
        assert!(!sse_step0.collect_events);
        assert_eq!(sse_spec.scenarios[0].steps[0].checks[0].min_events, Some(1));
        assert_eq!(
            sse_spec.scenarios[0].steps[0].checks[0].max_events,
            Some(25)
        );
        let sse_step1 = sse_spec.scenarios[0].steps[1].sse.as_ref().unwrap();
        assert!(sse_step1.collect_events);
    }

    #[test]
    fn v04_unknown_fields_and_invalid_rhai_sources_fail_schema_with_source_spans() {
        let base_prefix = "\
version: \"1\"
kind: \"http\"
target: \"https://api.example.com\"
phases:
  - name: \"p\"
    executor: \"constant-arrival-rate\"
    rate: 1
    duration: \"1s\"
";
        let cases: &[(&str, &str)] = &[
            (
                "bogus_root: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "",
            ),
            (
                "grpc:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/grpc",
            ),
            (
                "telemetry:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry",
            ),
            (
                "telemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/prometheus_remote_write",
            ),
            (
                "telemetry:\n  otlp:\n    endpoint: \"https://otel.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/otlp",
            ),
            (
                "telemetry:\n  metrics_server:\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/telemetry/metrics_server",
            ),
            (
                "hooks:\n  bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
                "/hooks",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"svc/Method\"\n          bogus: 1\n",
                "/scenarios/0/steps/0/grpc",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          bogus: 1\n",
                "/scenarios/0/steps/0/ws",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n          bogus: 1\n",
                "/scenarios/0/steps/0/sse",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        hooks:\n          bogus: 1\n",
                "/scenarios/0/steps/0/hooks",
            ),
            (
                "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        checks:\n          - status: 200\n            bogus: 1\n",
                "/scenarios/0/steps/0/checks/0",
            ),
        ];

        for (suffix, expected_path) in cases {
            let yaml = format!("{base_prefix}{suffix}");
            let err = validate_str(&yaml).expect_err("unknown field must fail schema validation");
            match err {
                ConfigError::SchemaValidation(violations) => {
                    assert_eq!(violations[0].instance_path, *expected_path);
                    let span = violations[0].span.expect("span must be recorded");
                    assert!(span.line > 0 && span.col > 0);
                }
                other => panic!("unexpected error for {expected_path}: {other:?}"),
            }
        }

        // Invalid RhaiScriptSource forms in JSON Schema
        let invalid_rhai_yamls = [
            "hooks:\n  before_request: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request: {}\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    script: \"a\"\n    path: \"b\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    script: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    path: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "hooks:\n  before_request:\n    unknown: \"x\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        ];
        for suffix in invalid_rhai_yamls {
            let yaml = format!("{base_prefix}{suffix}");
            let err = validate_str(&yaml).expect_err("invalid rhaiSource must fail schema");
            match err {
                ConfigError::SchemaValidation(violations) => {
                    assert!(
                        violations[0]
                            .instance_path
                            .starts_with("/hooks/before_request")
                    );
                    assert!(violations[0].span.is_some());
                }
                other => panic!("unexpected error for invalid rhaiSource: {other:?}"),
            }
        }

        // Direct RhaiScriptSource serde deserialization validation
        assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!("")).is_err());
        assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!({})).is_err());
        assert!(
            serde_json::from_value::<RhaiScriptSource>(
                serde_json::json!({"script": "a", "path": "b"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"script": ""})).is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"path": ""})).is_err()
        );
        assert!(
            serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"unknown": "x"}))
                .is_err()
        );
    }

    #[test]
    fn v04_post_coercion_errors_never_echo_resolved_secrets() {
        let yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_WRITE_TOKEN}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_API_KEY}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
phases:
  - name: "ws"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "stream"
    steps:
      - ws:
          frames: "${WS_FRAMES}"
        checks:
          - grpc_status: "${GRPC_STATUS}"
"#;
        let initial = validate_str(yaml).expect("pre-coercion schema passes");
        let env = HashMap::from([
            (
                "PROM_WRITE_TOKEN".to_string(),
                "prom-secret-999".to_string(),
            ),
            ("OTLP_API_KEY".to_string(), "otlp-secret-888".to_string()),
            (
                "METRICS_TOKEN".to_string(),
                "metrics-secret-777".to_string(),
            ),
            ("WS_FRAMES".to_string(), "-1".to_string()),
            ("GRPC_STATUS".to_string(), "17".to_string()),
        ]);
        let resolved =
            env::resolve_and_coerce(&initial.value, &initial.spans, &env, EnvOptions::default())
                .expect("integers parse before schema bounds check");
        let err =
            validate_against_schema(&resolved.value, &initial.spans, &resolved.resolved_secrets)
                .expect_err(
                    "out-of-range coerced grpc_status and negative frames must fail schema",
                );
        let rendered = format!("{err:?}");
        assert!(!rendered.contains("prom-secret-999"));
        assert!(!rendered.contains("otlp-secret-888"));
        assert!(!rendered.contains("metrics-secret-777"));
    }
}
