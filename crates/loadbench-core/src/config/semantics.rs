//! Semantic spec validation, step/target URL policy checks, and cross-reference validation.

mod queries;
mod targets;
mod validate;

pub(crate) use queries::all_spec_steps;
pub(super) use queries::scenario_steps;
pub use queries::{
    grpc_step_targets, scenario_targets, spec_has_grpc_steps, spec_has_grpc_tool_handlers,
    spec_has_ws_steps, spec_requires_grpc, spec_requires_ws,
};
pub use targets::validate_step_targets;
pub(super) use validate::validate_spec_semantics_inner;
pub use validate::{validate_spec, validate_spec_semantics};
