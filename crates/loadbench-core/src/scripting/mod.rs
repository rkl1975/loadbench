//! Sandboxed `rhai` scripting hooks for `before_request` / `after_response`
//! request mutation, HMAC-SHA256 signing, and dynamic scenario branching.

pub mod rhai_hook;

pub use rhai_hook::{
    BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse, RhaiHook, RhaiHookConfig,
    RhaiHookError, base64_encode, hmac_sha256_base64, hmac_sha256_hex, sha256_hex,
    unix_timestamp_ms,
};
