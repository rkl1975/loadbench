//! RFC 9535 JSONPath compilation and typed check evaluation via `serde_json_path`.

mod evaluate;
mod jsonpath;

pub use evaluate::{
    evaluate_check, evaluate_check_with_protocol, evaluate_graphql_no_errors,
    evaluate_message_bounds, validate_check,
};
pub use jsonpath::{CheckFailure, CompiledJsonPathCheck, compile_jsonpath};

#[cfg(test)]
use super::{ConfigError, types::CheckConfig};
#[cfg(test)]
use evaluate::evaluate_check_with_events;

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
