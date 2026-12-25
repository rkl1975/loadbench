//! Sandboxed `rhai` hook runtime with one `Engine` per thread and `set_max_operations` cap.

mod config;
mod engine;
mod handles;

pub use super::common::{
    BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse, base64_encode,
    hmac_sha256_base64, hmac_sha256_hex, sha256_hex, unix_timestamp_ms,
};
pub use config::{RhaiHookConfig, RhaiHookError};
pub use engine::RhaiHook;

#[cfg(test)]
#[path = "rhai_hook_tests.rs"]
mod tests;
