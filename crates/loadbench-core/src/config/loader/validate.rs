//! Spec file/string loading, JSON Schema validation, env coercion, and replay extraction.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use super::super::env::{self, EnvLookup, EnvOptions};
use super::super::features::{check_spec_features, check_value_features};
use super::super::semantics::{validate_spec, validate_spec_semantics_inner};
use super::super::types::{self, ReplayConfig, Spec, SpecKind};
use super::placeholder::normalize_unresolved_placeholders_for_semantics;
use super::types::{
    ConfigError, SPEC_V1_SCHEMA_JSON, SchemaViolation, SourceSpan, ValidatedDocument, ValidatedSpec,
};
use super::yaml_json::{parse_yaml_document, read_spec_file};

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
    let (value, spans) = parse_yaml_document(yaml)?;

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

pub(in crate::config) fn validate_against_schema(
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
