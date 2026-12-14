//! Sandboxed, fuel-metered WebAssembly hook runtime (`wasm-hooks` feature, ADR-0015).
//!
//! Hooks are executed by the pure-Rust [`wasmi`] interpreter (no JIT, no `PROT_EXEC`
//! mappings) with deterministic fuel metering, a 16 MiB linear-memory cap, a 1024-element
//! table cap, a call-depth limit of 32, and **no** WASI / filesystem / socket / env /
//! clock / random imports. The only host functions available are the explicit
//! `loadbench` ABI v1 functions listed below.
//!
//! # Guest exports (ABI v1)
//!
//! A hook module must export at least one of:
//!
//! - `before_request: () -> i32`
//! - `after_response: () -> i32`
//!
//! The return value `0` means "continue" (the last `branch_*` directive issued during the
//! invocation, if any, is applied). All other return values are reserved in ABI v1 and fail
//! the invocation with [`WasmHookError::InvalidBranch`]. Modules must not declare a `start`
//! function. If the module imports any host function that takes a pointer, it must export
//! its linear memory as `memory`.
//!
//! # Host imports (module `"loadbench"`, ABI v1)
//!
//! Strings are passed as `(ptr: i32, len: i32)` UTF-8 byte ranges in the guest's exported
//! `memory`. Getters write into a guest-allocated buffer `(out_ptr: i32, out_cap: i32)` and
//! return the full byte length of the result. If the result is longer than `out_cap`,
//! **nothing is written** and the required length is returned, so the guest can retry with
//! a larger buffer. Negative return values are error codes:
//!
//! | code | meaning |
//! |------|---------|
//! | `-1` | not found |
//! | `-2` | invalid UTF-8, invalid header name/value (incl. CR/LF), negative length, or out-of-bounds pointer |
//! | `-3` | input or stored value larger than [`MAX_HOST_STRING_BYTES`] (64 KiB) |
//! | `-4` | not available in this hook kind (e.g. `resp_status` in `before_request`) |
//! | `-5` | limit exceeded (more than [`MAX_BRANCH_CALLS`] branch calls; the invocation then fails) |
//!
//! | import | signature | hooks |
//! |--------|-----------|-------|
//! | `req_get_header(name_ptr, name_len, out_ptr, out_cap)` | `-> i32` | `before_request` |
//! | `req_set_header(name_ptr, name_len, val_ptr, val_len)` | `-> i32` (0 = ok) | `before_request` |
//! | `remove_header(name_ptr, name_len)` | `-> i32` (0 = removed, -1 = absent) | `before_request` |
//! | `req_set_body(ptr, len)` | `-> i32` (0 = ok) | `before_request` |
//! | `resp_status()` | `-> i32` (HTTP status) | `after_response` |
//! | `resp_get_header(name_ptr, name_len, out_ptr, out_cap)` | `-> i32` | `after_response` |
//! | `get_var(name_ptr, name_len, out_ptr, out_cap)` | `-> i32` | both |
//! | `set_var(name_ptr, name_len, val_ptr, val_len)` | `-> i32` (0 = ok) | both |
//! | `hmac_sha256_hex(key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap)` | `-> i32` | both |
//! | `hmac_sha256_base64(key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap)` | `-> i32` | both |
//! | `sha256_hex(msg_ptr, msg_len, out_ptr, out_cap)` | `-> i32` | both |
//! | `base64_encode(in_ptr, in_len, out_ptr, out_cap)` | `-> i32` | both |
//! | `unix_timestamp_ms()` | `-> i64` | both |
//! | `branch_skip()` | `-> i32` (0 = ok) | both |
//! | `branch_jump(name_ptr, name_len)` | `-> i32` (0 = ok) | both |
//! | `branch_abort(reason_ptr, reason_len)` | `-> i32` (0 = ok) | both |
//!
//! Header names/values are validated with [`http::HeaderName`] / [`http::HeaderValue`]
//! rules (CR, LF and NUL are always rejected) to prevent header injection. Header lookups
//! are ASCII case-insensitive; `req_set_header` replaces any existing header with the same
//! name. Hash/encoding inputs are raw bytes (no UTF-8 requirement) capped at 64 KiB each.
//!
//! # Fuel
//!
//! Guest instructions consume `wasmi` fuel; the per-invocation budget is
//! [`WasmHookConfig::max_fuel`] (mapped 1:1 from `max_hook_operations`). Every host call
//! additionally charges `1 + ceil(input_bytes / 64)` fuel up front and `ceil(output_bytes / 64)`
//! fuel for any produced output. Running out of fuel (in guest code or a host call) fails the
//! invocation with [`WasmHookError::FuelExhausted`].
//!
//! # Isolation
//!
//! Every invocation creates a fresh `Store` and module instance, so no guest state (globals,
//! memory) leaks between invocations. Like the Rhai runtime, request/response mutations made
//! before a failure (trap, fuel exhaustion, invalid branch) are still written back to the
//! caller's [`HookRequest`] / [`HookResponse`], so the runner can taint-scrub any secrets the
//! hook stored before failing.

mod abi;
mod config;
mod runtime;

#[cfg(doc)]
use super::common::{HookRequest, HookResponse};

pub use config::{
    MAX_BRANCH_CALLS, MAX_HOST_STRING_BYTES, MAX_WASM_CALL_DEPTH, MAX_WASM_INLINE_BYTES,
    MAX_WASM_MEMORY_BYTES, MAX_WASM_MODULE_BYTES, WASM_ABI_MODULE, WASM_ABI_VERSION,
    WasmHookConfig, WasmHookError,
};
pub use runtime::WasmHook;

#[cfg(test)]
#[path = "wasm_hook_tests.rs"]
mod tests;
