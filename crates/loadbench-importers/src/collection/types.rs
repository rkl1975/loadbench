//! Shared error, result, and intermediate request types for collection importers.

use thiserror::Error;

/// Maximum steps written from one collection.
pub const MAX_IMPORTED_STEPS: usize = 200;
/// Maximum size of one collection file.
pub const MAX_COLLECTION_BYTES: u64 = 16 * 1024 * 1024;

/// Errors returned when importing an API collection.
#[derive(Debug, Error)]
pub enum CollectionImportError {
    #[error("failed to read '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("'{path}' exceeds {MAX_COLLECTION_BYTES} bytes")]
    TooLarge { path: String },
    #[error("invalid collection: {0}")]
    Invalid(String),
    #[error("collection contains no importable HTTP requests")]
    NoRequests,
}

/// Result of importing an API collection into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

/// Credentials attached to a request. Values are never copied into the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Auth {
    Bearer,
    Basic,
    ApiKeyHeader(String),
    ApiKeyQuery(String),
}

#[derive(Debug, Clone, Default)]
pub(crate) enum Body {
    #[default]
    None,
    Json(String),
    Text {
        content_type: Option<String>,
        text: String,
    },
    Form(Vec<(String, String)>),
    GraphQl {
        query: String,
        variables: Option<String>,
        operation_name: Option<String>,
    },
}

/// One request read from a collection, before secret rewriting.
#[derive(Debug, Clone, Default)]
pub(crate) struct Request {
    pub(crate) name: String,
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) auth: Option<Auth>,
    pub(crate) body: Body,
}

/// Read a collection file with a size cap.
pub(crate) fn read_capped(path: &std::path::Path) -> Result<String, CollectionImportError> {
    crate::common::read_bounded_utf8_file(path, MAX_COLLECTION_BYTES).map_err(|err| match err {
        crate::common::BoundedReadError::TooLarge { .. } => CollectionImportError::TooLarge {
            path: path.display().to_string(),
        },
        other => CollectionImportError::Io {
            path: path.display().to_string(),
            source: other.into_io(path),
        },
    })
}
