//! Offline `cURL` command importer with automatic secret extraction.

mod parser;
mod tokenizer;
mod url_secrets;
mod yaml_emit;

use thiserror::Error;

pub use parser::import_curl;
pub(crate) use url_secrets::{
    build_path_and_query, env_var_name, header_is_json, parse_url, rewrite_sensitive_header,
    sensitive_query_env_var, upsert_header,
};
pub(crate) use yaml_emit::{write_yaml_value, yaml_quote};

/// Errors returned when parsing or converting a `curl` command.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CurlImportError {
    #[error("empty cURL command")]
    EmptyCommand,
    #[error("unclosed quote in cURL command")]
    UnclosedQuote,
    #[error("trailing escape '\\' in cURL command")]
    TrailingEscape,
    #[error("flag '{0}' requires a value")]
    MissingFlagValue(String),
    #[error("missing target URL in cURL command")]
    MissingUrl,
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, &'static str),
    #[error("unsupported HTTP method '{0}' (supported: GET, POST, PUT, PATCH, DELETE, HEAD)")]
    UnsupportedMethod(String),
}

/// Result of importing a `curl` command into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

impl HttpMethod {
    pub(crate) fn parse(raw: &str) -> Result<Self, CurlImportError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            "HEAD" => Ok(Self::Head),
            other => Err(CurlImportError::UnsupportedMethod(other.to_string())),
        }
    }

    pub(crate) fn yaml_key(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Head => "head",
        }
    }
}

#[cfg(test)]
#[path = "curl_tests.rs"]
mod tests;
