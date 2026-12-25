//! Compiled Cargo feature capability detection and spec/policy/value feature gates.

mod policy_check;
mod spec_check;
mod value_check;

pub use policy_check::{
    check_policy_features, check_policy_features_against, required_policy_features,
    required_run_features,
};
pub use spec_check::{
    CompiledFeatures, check_spec_features, check_spec_features_against, required_spec_features,
    spec_has_wasm_hooks, spec_hooks_blocks,
};
pub use value_check::{check_value_features, check_value_features_against};
