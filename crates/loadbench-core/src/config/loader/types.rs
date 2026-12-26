//! Loader constants, document/violation types, and [`ConfigError`].

use std::collections::HashMap;

use serde_json::Value;
use thiserror::Error;

use super::super::env::EnvViolation;
use super::super::types::Spec;

/// Embedded v1 JSON Schema (`https://loadbench.dev/schemas/v1.json`).
pub const SPEC_V1_SCHEMA_JSON: &str = include_str!("../../../../../schemas/loadbench-spec.v1.json");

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
#[derive(Clone)]
pub struct ValidatedSpec {
    pub document: ValidatedDocument,
    pub spec: Option<Spec>,
    pub has_unresolved_env: bool,
    pub resolved_secrets: Vec<String>,
}

impl std::fmt::Debug for ValidatedSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedSpec")
            .field("document", &"<redacted>")
            .field("spec", &self.spec.as_ref().map(|_| "<redacted>"))
            .field("has_unresolved_env", &self.has_unresolved_env)
            .field("resolved_secrets", &"<redacted>")
            .finish()
    }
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
