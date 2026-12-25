//! Offline OpenAPI 3.0/3.1 (YAML and JSON) importer with automatic
//! security scheme extraction into `${ENV_VAR}` placeholders.

mod params_body;
mod parse;
mod schema_synth;
mod security;

use thiserror::Error;

use crate::curl::CurlImportError;

pub(crate) use parse::parse_openapi_value;
pub use parse::{import_openapi_file, import_openapi_str};

/// Errors returned when parsing or converting an OpenAPI 3.x specification.
#[derive(Debug, Error)]
pub enum OpenApiImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid OpenAPI JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid OpenAPI YAML: {0}")]
    Yaml(String),
    #[error("invalid OpenAPI specification: {0}")]
    InvalidSpec(String),
    #[error("unsupported OpenAPI version '{0}' (expected 3.0.x or 3.1.x)")]
    UnsupportedVersion(String),
    #[error(
        "OpenAPI specification contains no supported path operations (get, post, put, patch, delete)"
    )]
    NoOperations,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
}

impl From<CurlImportError> for OpenApiImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing server URL in OpenAPI spec")
            }
            other => Self::InvalidSpec(other.to_string()),
        }
    }
}

/// Result of importing an OpenAPI 3.x specification into a `loadbench.yaml` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
    /// Number of HTTP steps imported from the OpenAPI specification.
    pub imported_steps: usize,
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "openapi_hardening_tests.rs"]
mod hardening_tests;
