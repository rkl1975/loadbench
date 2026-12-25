//! Single-pass YAML 1.2 loader, embedded v1 JSON Schema validator, and error/document types.

mod placeholder;
mod types;
mod validate;
mod yaml_json;

pub use types::{
    ConfigError, MAX_YAML_BYTES, MAX_YAML_DEPTH, MAX_YAML_NODES, SPEC_V1_SCHEMA_JSON,
    SchemaViolation, SourceSpan, ValidatedDocument, ValidatedSpec,
};
pub use validate::{
    replay_config_from_value, validate_file, validate_file_with_env, validate_str,
    validate_str_with_env, validate_str_with_options,
};

#[cfg(test)]
pub(super) use placeholder::normalize_unresolved_placeholders_for_semantics;
#[cfg(test)]
pub(super) use validate::validate_against_schema;
