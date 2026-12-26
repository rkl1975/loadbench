//! Strict operator asset boundary (ADR-0022).
//!
//! Enforces capability-confined coordinator reads under an operator-controlled asset root,
//! builds immutable run-scoped [`PreparedAssetSet`] snapshots before the coordinator binds
//! its control socket, and validates transformed worker specs against the reserved sentinel
//! registry before runner construction.

mod policy;
mod prepared;
mod prepared_inputs;
mod worker_validate;

pub use policy::{
    AssetRefKind, MAX_WORKER_SPEC_BYTES, OperatorAssetPolicy, OperatorAssetResolver,
    is_valid_asset_ref_name, parse_operator_asset_ref,
};
pub use prepared::{PreparedAssetSet, strict_aws_env_filter};
pub use worker_validate::{
    parse_feeder_format, validate_feeder_bundle_metas, validate_strict_worker_spec,
};

#[cfg(test)]
#[path = "operator_assets_tests.rs"]
mod tests;
