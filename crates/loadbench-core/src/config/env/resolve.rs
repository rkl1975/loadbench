//! Recursive JSON tree walk and string interpolation for `${ENV_VAR}` resolution.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::super::{ConfigError, SourceSpan};
use super::coerce::{coerce_scalar, coercion_kind_for_pointer};
use super::lookup::{
    EnvLookup, EnvOptions, EnvViolation, ResolvedEnvResult, exact_env_placeholder,
    is_valid_env_name,
};
use crate::util::text::escape_json_pointer;

/// Resolve `${ENV_VAR}` placeholders in `value` and coerce whole-scalar typed fields.
///
/// Whole-scalar placeholders (`"${VAR}"`) in numeric, boolean, and duration schema positions
/// are coerced to their target JSON types. Partial interpolations (`"Bearer ${TOKEN}"`) remain
/// strings. Resolved values are never echoed in returned errors.
pub fn resolve_and_coerce(
    value: &Value,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
) -> Result<ResolvedEnvResult, ConfigError> {
    let mut out = value.clone();
    let mut violations = Vec::new();
    let mut has_unresolved = false;
    let mut resolved_set = BTreeSet::new();

    walk_and_resolve(
        &mut out,
        "",
        spans,
        env,
        options,
        &mut violations,
        &mut has_unresolved,
        &mut resolved_set,
    );

    if !violations.is_empty() {
        return Err(ConfigError::EnvResolution(violations));
    }

    Ok(ResolvedEnvResult {
        value: out,
        has_unresolved,
        resolved_secrets: resolved_set.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_and_resolve(
    node: &mut Value,
    pointer: &str,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
    violations: &mut Vec<EnvViolation>,
    has_unresolved: &mut bool,
    resolved_set: &mut BTreeSet<String>,
) {
    match node {
        Value::String(s) => {
            let kind = coercion_kind_for_pointer(pointer);
            if let Some(var_name) = exact_env_placeholder(s) {
                match env.get(var_name) {
                    Some(raw_val) => {
                        if !raw_val.is_empty() {
                            resolved_set.insert(raw_val.clone());
                        }
                        match coerce_scalar(kind, &raw_val, var_name, pointer, spans) {
                            Ok(coerced) => *node = coerced,
                            Err(v) => violations.push(v),
                        }
                    }
                    None if options.allow_unresolved_env => {
                        *has_unresolved = true;
                    }
                    None => {
                        violations.push(EnvViolation {
                            instance_path: pointer.to_string(),
                            span: spans.get(pointer).copied(),
                            var_name: var_name.to_string(),
                            message: format!("unresolved environment variable '${{{var_name}}}'"),
                        });
                    }
                }
                return;
            }

            if s.contains("${") {
                match interpolate_string(s, pointer, spans, env, options, resolved_set) {
                    Ok((interpolated, saw_unresolved)) => {
                        if saw_unresolved {
                            *has_unresolved = true;
                        }
                        *s = interpolated;
                    }
                    Err(mut errs) => violations.append(&mut errs),
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                walk_and_resolve(
                    item,
                    &child_ptr,
                    spans,
                    env,
                    options,
                    violations,
                    has_unresolved,
                    resolved_set,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer(k));
                walk_and_resolve(
                    v,
                    &child_ptr,
                    spans,
                    env,
                    options,
                    violations,
                    has_unresolved,
                    resolved_set,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn interpolate_string(
    raw: &str,
    pointer: &str,
    spans: &HashMap<String, SourceSpan>,
    env: &dyn EnvLookup,
    options: EnvOptions,
    resolved_set: &mut BTreeSet<String>,
) -> Result<(String, bool), Vec<EnvViolation>> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut saw_unresolved = false;
    let mut errors = Vec::new();

    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 2..];
        if let Some(end) = after_prefix.find('}') {
            let candidate = &after_prefix[..end];
            if is_valid_env_name(candidate) {
                match env.get(candidate) {
                    Some(val) => {
                        if !val.is_empty() {
                            resolved_set.insert(val.clone());
                        }
                        out.push_str(&val);
                    }
                    None if options.allow_unresolved_env => {
                        saw_unresolved = true;
                        out.push_str("${");
                        out.push_str(candidate);
                        out.push('}');
                    }
                    None => {
                        errors.push(EnvViolation {
                            instance_path: pointer.to_string(),
                            span: spans.get(pointer).copied(),
                            var_name: candidate.to_string(),
                            message: format!("unresolved environment variable '${{{candidate}}}'"),
                        });
                    }
                }
                rest = &after_prefix[end + 1..];
                continue;
            }
        }
        // Not a valid ${ENV_VAR} placeholder; preserve literal "${" and advance.
        out.push_str("${");
        rest = after_prefix;
    }
    out.push_str(rest);

    if errors.is_empty() {
        Ok((out, saw_unresolved))
    } else {
        Err(errors)
    }
}
