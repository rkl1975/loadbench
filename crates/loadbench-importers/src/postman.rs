//! Offline Postman v2.1 collection importer with nested folder support,
//! GraphQL body handling, and automatic `${ENV_VAR}` secret extraction.

mod auth_body;
mod schema;
mod url_vars;
mod walker;

use thiserror::Error;

use crate::curl::CurlImportError;
use crate::graphql::GraphQlImportError;

pub use walker::{import_postman_file, import_postman_str};

/// Errors returned when parsing or converting a Postman v2.1 collection.
#[derive(Debug, Error)]
pub enum PostmanImportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid Postman collection JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Postman collection contains no supported HTTP/HTTPS requests")]
    EmptyCollection,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("unsupported HTTP method '{0}' (supported: GET, POST, PUT, PATCH, DELETE, HEAD)")]
    UnsupportedMethod(String),
    #[error("invalid GraphQL request in '{item}': {source}")]
    InvalidGraphQl {
        item: String,
        #[source]
        source: GraphQlImportError,
    },
}

impl From<CurlImportError> for PostmanImportError {
    fn from(err: CurlImportError) -> Self {
        match err {
            CurlImportError::InvalidUrl(u, msg) => Self::InvalidUrl(u, msg),
            CurlImportError::UnsupportedMethod(m) => Self::UnsupportedMethod(m),
            CurlImportError::MissingUrl => {
                Self::InvalidUrl(String::new(), "missing URL in Postman request")
            }
            _ => Self::EmptyCollection,
        }
    }
}

/// Result of importing a Postman v2.1 collection into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostmanImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
    /// Number of HTTP steps imported from the Postman collection.
    pub imported_steps: usize,
}

#[cfg(test)]
#[path = "postman_tests.rs"]
mod tests;
