//! Environment lookup traits, result types, placeholder parsing, and value redaction.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use super::super::SourceSpan;

/// Options controlling post-parse environment variable resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnvOptions {
    /// When `true`, unresolved `${ENV_VAR}` placeholders are preserved instead of failing validation.
    pub allow_unresolved_env: bool,
}

/// Abstraction over environment variable lookup (enables deterministic unit testing).
pub trait EnvLookup {
    fn get(&self, name: &str) -> Option<String>;
}

/// Default [`EnvLookup`] backed by `std::env::var`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvLookup for ProcessEnv {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl EnvLookup for HashMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

impl EnvLookup for BTreeMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

/// A single environment interpolation or scalar coercion failure.
///
/// Note: Resolved environment variable values are intentionally omitted from all fields
/// and display messages so secrets are never echoed in validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvViolation {
    pub instance_path: String,
    pub span: Option<SourceSpan>,
    pub var_name: String,
    pub message: String,
}

/// Result of post-parse `${ENV_VAR}` resolution and scalar coercion.
#[derive(Clone)]
pub struct ResolvedEnvResult {
    pub value: Value,
    pub has_unresolved: bool,
    /// Resolved values collected for error-message redaction (never logged directly).
    pub resolved_secrets: Vec<String>,
}

impl std::fmt::Debug for ResolvedEnvResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedEnvResult")
            .field("value", &"<redacted>")
            .field("has_unresolved", &self.has_unresolved)
            .field("resolved_secrets", &"<redacted>")
            .finish()
    }
}

/// If `raw` is strictly `${VAR_NAME}` matching `[A-Z_][A-Z0-9_]*`, return `Some("VAR_NAME")`.
pub(super) fn exact_env_placeholder(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("${")?.strip_suffix('}')?;
    if is_valid_env_name(inner) {
        Some(inner)
    } else {
        None
    }
}

pub(super) fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Redact any resolved environment variable values from an error message.
pub(crate) fn redact_resolved_values(message: &str, resolved_values: &[String]) -> String {
    let mut sanitized = message.to_string();
    // Replace longest values first so substrings don't leave partial fragments.
    let mut sorted: Vec<&str> = resolved_values
        .iter()
        .map(String::as_str)
        .filter(|v| v.len() >= 3)
        .collect();
    sorted.sort_by_key(|v| std::cmp::Reverse(v.len()));
    for secret in sorted {
        if sanitized.contains(secret) {
            sanitized = sanitized.replace(secret, "<redacted>");
        }
    }
    sanitized
}
