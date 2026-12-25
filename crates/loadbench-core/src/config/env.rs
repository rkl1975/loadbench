//! Post-parse `${ENV_VAR}` interpolation and typed scalar coercion.

mod coerce;
mod lookup;
mod resolve;

pub(crate) use lookup::redact_resolved_values;
pub use lookup::{EnvLookup, EnvOptions, EnvViolation, ProcessEnv, ResolvedEnvResult};
pub use resolve::resolve_and_coerce;

#[cfg(test)]
use std::collections::HashMap;

#[cfg(test)]
use coerce::{ScalarCoercionKind, coercion_kind_for_pointer};

#[cfg(test)]
#[path = "env_tests.rs"]
mod tests;
