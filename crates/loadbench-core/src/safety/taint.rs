//! Bounded global and per-iteration ephemeral secret-value taint `Redactor` choke-point.

mod classify;
mod redactor;
mod scrubbers;
mod taint_set;

pub use classify::{
    MIN_TAINT_LEN, REDACTED, is_sensitive_field_name, is_sensitive_header_name,
    is_sensitive_query_param,
};
pub use redactor::{EphemeralTaintGuard, Redactor};

#[cfg(test)]
#[path = "taint_tests.rs"]
mod tests;
