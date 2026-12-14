//! Sandboxed hook runtimes for `before_request` / `after_response` request
//! mutation, HMAC-SHA256 signing, and dynamic scenario branching.
//!
//! - [`common`] holds feature-neutral hook types and pure helpers (compiled unconditionally in `loadbench-scripting`; re-exported via `loadbench_core::scripting` whenever `scripting` or `wasm-hooks` is enabled).
//! - `compiled` wraps either runtime behind one `CompiledHook` enum (enabled by `scripting` or `wasm-hooks`).
//! - `rhai_hook` provides the Rhai runtime (`scripting` feature, ADR-0008).
//! - `wasm_hook` provides the fuel-metered `wasmi` runtime (`wasm-hooks` feature, ADR-0015).

pub mod common;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
pub mod compiled;
#[cfg(feature = "scripting")]
pub mod rhai_hook;
#[cfg(feature = "wasm-hooks")]
pub mod wasm_hook;

pub use common::{
    BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse, base64_encode,
    base64_encode_bytes, hmac_sha256_base64, hmac_sha256_base64_bytes, hmac_sha256_hex,
    hmac_sha256_hex_bytes, sha256_hex, sha256_hex_bytes, unix_timestamp_ms,
};
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
pub use compiled::{CompiledHook, HookError};
#[cfg(feature = "scripting")]
pub use rhai_hook::{RhaiHook, RhaiHookConfig, RhaiHookError};
#[cfg(feature = "wasm-hooks")]
pub use wasm_hook::{
    MAX_BRANCH_CALLS, MAX_HOST_STRING_BYTES, MAX_WASM_CALL_DEPTH, MAX_WASM_INLINE_BYTES,
    MAX_WASM_MEMORY_BYTES, MAX_WASM_MODULE_BYTES, WASM_ABI_MODULE, WASM_ABI_VERSION, WasmHook,
    WasmHookConfig, WasmHookError,
};
