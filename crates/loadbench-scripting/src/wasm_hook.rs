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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use thiserror::Error;
use wasmi::errors::{MemoryError, TableError};
use wasmi::{
    Caller, CompilationMode, Config, EnforcedLimits, Engine, Extern, ExternType, Linker, Memory,
    Module, ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, TrapCode, ValType,
};

use super::common::{
    BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse, base64_encode_bytes,
    hmac_sha256_base64_bytes, hmac_sha256_hex_bytes, sha256_hex_bytes, unix_timestamp_ms,
};

/// Maximum size of a `.wasm` hook module in bytes (4 MiB).
pub const MAX_WASM_MODULE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum decoded size of an inline (base64) `.wasm` hook module in bytes (1 MiB).
pub const MAX_WASM_INLINE_BYTES: usize = 1024 * 1024;
/// Maximum linear memory size of a hook instance in bytes (16 MiB).
pub const MAX_WASM_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum wasm call (recursion) depth of a hook invocation.
pub const MAX_WASM_CALL_DEPTH: usize = 32;
/// Maximum size of any string/byte buffer passed to or returned by a host function (64 KiB).
pub const MAX_HOST_STRING_BYTES: usize = 64 * 1024;
/// Maximum number of `branch_*` host calls per invocation.
pub const MAX_BRANCH_CALLS: u32 = 64;
/// Import module name of the host ABI.
pub const WASM_ABI_MODULE: &str = "loadbench";
/// Version of the host ABI implemented by this runtime.
pub const WASM_ABI_VERSION: u32 = 1;

/// Maximum number of table elements per table.
const MAX_TABLE_ELEMENTS: usize = 1024;
/// Maximum number of tables per instance.
const MAX_TABLES: usize = 2;
/// Bytes covered by one unit of proportional host-call fuel.
const HOST_FUEL_BYTES_PER_UNIT: usize = 64;

const ERR_NOT_FOUND: i32 = -1;
const ERR_INVALID: i32 = -2;
const ERR_TOO_LARGE: i32 = -3;
const ERR_UNAVAILABLE: i32 = -4;
const ERR_LIMIT: i32 = -5;

const EXPORT_BEFORE_REQUEST: &str = "before_request";
const EXPORT_AFTER_RESPONSE: &str = "after_response";
const EXPORT_MEMORY: &str = "memory";

/// Return type of an ABI v1 host import.
#[derive(Clone, Copy)]
enum AbiRet {
    I32,
    I64,
}

/// ABI v1 host imports: `(name, number of i32 params, return type, needs exported memory)`.
const ABI_V1_IMPORTS: &[(&str, usize, AbiRet, bool)] = &[
    ("req_get_header", 4, AbiRet::I32, true),
    ("req_set_header", 4, AbiRet::I32, true),
    ("remove_header", 2, AbiRet::I32, true),
    ("req_set_body", 2, AbiRet::I32, true),
    ("resp_status", 0, AbiRet::I32, false),
    ("resp_get_header", 4, AbiRet::I32, true),
    ("get_var", 4, AbiRet::I32, true),
    ("set_var", 4, AbiRet::I32, true),
    ("hmac_sha256_hex", 6, AbiRet::I32, true),
    ("hmac_sha256_base64", 6, AbiRet::I32, true),
    ("sha256_hex", 4, AbiRet::I32, true),
    ("base64_encode", 4, AbiRet::I32, true),
    ("unix_timestamp_ms", 0, AbiRet::I64, false),
    ("branch_skip", 0, AbiRet::I32, false),
    ("branch_jump", 2, AbiRet::I32, true),
    ("branch_abort", 2, AbiRet::I32, true),
];

/// Errors returned by WASM hook compilation or execution.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum WasmHookError {
    /// The module exceeds [`MAX_WASM_MODULE_BYTES`].
    #[error("wasm hook module is {size} bytes, exceeding the {limit} byte limit")]
    ModuleTooLarge { size: usize, limit: usize },
    /// The module failed to parse, validate, or instantiate.
    #[error("failed to compile wasm hook: {0}")]
    Compile(String),
    /// A required export is missing or has the wrong type.
    #[error("wasm hook is missing a required export: {0}")]
    MissingExport(String),
    /// The invocation ran out of fuel.
    #[error("wasm hook exceeded its fuel budget ({limit})")]
    FuelExhausted { limit: u64 },
    /// The module tried to use more than [`MAX_WASM_MEMORY_BYTES`] of linear memory.
    #[error("wasm hook exceeded the linear memory limit")]
    MemoryLimitExceeded,
    /// The guest trapped (unreachable, out-of-bounds access, stack exhaustion, ...).
    #[error("wasm hook trapped: {0}")]
    Trap(String),
    /// The guest produced an invalid branch directive or return value.
    #[error("invalid branch directive from wasm hook: {0}")]
    InvalidBranch(String),
    /// Host-side failure while servicing the guest.
    #[error("wasm hook host call failed: {0}")]
    HostCall(String),
    /// The module imports something outside the `loadbench` ABI v1.
    #[error("wasm hook import is not permitted: {0}")]
    ForbiddenImport(String),
    /// WASM hooks are rejected in MCP mode (without `--allow-wasm`).
    #[error("wasm hooks are rejected in MCP mode")]
    McpSandboxRejected,
    /// An inline (base64) module is malformed or too large.
    #[error("invalid inline wasm hook: {0}")]
    InvalidInline(String),
}

/// Resource and execution limits applied to every WASM hook invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmHookConfig {
    /// Fuel budget per invocation (1:1 from `max_hook_operations`).
    pub max_fuel: u64,
    /// Linear memory cap in bytes (clamped to [`MAX_WASM_MEMORY_BYTES`]).
    pub max_memory_bytes: usize,
    /// Maximum wasm call depth (clamped to [`MAX_WASM_CALL_DEPTH`], minimum 1).
    pub max_call_depth: usize,
}

impl Default for WasmHookConfig {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_MAX_OPERATIONS,
            max_memory_bytes: MAX_WASM_MEMORY_BYTES,
            max_call_depth: MAX_WASM_CALL_DEPTH,
        }
    }
}

impl WasmHookConfig {
    /// Create a configuration with a custom fuel budget and default structural limits.
    #[must_use]
    pub fn with_max_fuel(max_fuel: u64) -> Self {
        Self {
            max_fuel,
            ..Self::default()
        }
    }

    fn effective_memory_bytes(&self) -> usize {
        self.max_memory_bytes.min(MAX_WASM_MEMORY_BYTES)
    }

    fn effective_call_depth(&self) -> usize {
        self.max_call_depth.clamp(1, MAX_WASM_CALL_DEPTH)
    }
}

/// Hook context visible to host functions.
enum HookCtx {
    Request(HookRequest),
    Response(HookResponse),
    /// Dry-run instantiation during compile: no context.
    None,
}

/// `ResourceLimiter` wrapper around [`StoreLimits`] that records which limit denied growth.
struct TrackingLimiter {
    inner: StoreLimits,
    memory_denied: bool,
    table_denied: bool,
}

impl ResourceLimiter for TrackingLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        let allowed = self.inner.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.memory_denied = true;
        }
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        let allowed = self.inner.table_growing(current, desired, maximum)?;
        if !allowed {
            self.table_denied = true;
        }
        Ok(allowed)
    }

    fn memory_grow_failed(
        &mut self,
        error: &MemoryError,
    ) -> Result<(), wasmi::errors::LimiterError> {
        self.inner.memory_grow_failed(error)
    }

    fn table_grow_failed(&mut self, error: &TableError) -> Result<(), wasmi::errors::LimiterError> {
        self.inner.table_grow_failed(error)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Per-invocation store data.
struct HostState {
    ctx: HookCtx,
    branch: BranchAction,
    branch_calls: u32,
    branch_overflow: bool,
    limiter: TrackingLimiter,
}

impl HostState {
    fn new(ctx: HookCtx, config: &WasmHookConfig) -> Self {
        let inner = StoreLimitsBuilder::new()
            .memory_size(config.effective_memory_bytes())
            .table_elements(MAX_TABLE_ELEMENTS)
            .instances(1)
            .tables(MAX_TABLES)
            .memories(1)
            .build();
        Self {
            ctx,
            branch: BranchAction::Continue,
            branch_calls: 0,
            branch_overflow: false,
            limiter: TrackingLimiter {
                inner,
                memory_denied: false,
                table_denied: false,
            },
        }
    }
}

struct WasmHookInner {
    engine: Engine,
    module: Module,
    linker: Linker<HostState>,
    module_size: usize,
    has_before_request: bool,
    has_after_response: bool,
}

/// Compiled, thread-safe (`Send + Sync`, cheap to clone) WASM hook module.
#[derive(Clone)]
pub struct WasmHook {
    inner: Arc<WasmHookInner>,
    config: WasmHookConfig,
}

impl fmt::Debug for WasmHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmHook")
            .field("module_size", &self.inner.module_size)
            .field("has_before_request", &self.inner.has_before_request)
            .field("has_after_response", &self.inner.has_after_response)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WasmHook {
    /// Validate and compile a `.wasm` module against the `loadbench` ABI v1.
    ///
    /// # Errors
    ///
    /// - [`WasmHookError::ModuleTooLarge`] if `bytes` exceeds [`MAX_WASM_MODULE_BYTES`].
    /// - [`WasmHookError::Compile`] if the module is invalid, declares a `start` function, or
    ///   cannot be instantiated within the store limits (e.g. too many table elements).
    /// - [`WasmHookError::ForbiddenImport`] for any import outside the ABI v1.
    /// - [`WasmHookError::MissingExport`] if no valid hook export / required `memory` is found.
    /// - [`WasmHookError::MemoryLimitExceeded`] if the initial memory exceeds the cap.
    pub fn compile(bytes: &[u8], config: WasmHookConfig) -> Result<Self, WasmHookError> {
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(WasmHookError::ModuleTooLarge {
                size: bytes.len(),
                limit: MAX_WASM_MODULE_BYTES,
            });
        }

        let mut wasm_config = Config::default();
        wasm_config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .allow_start_fn(false)
            .set_max_recursion_depth(config.effective_call_depth())
            .enforced_limits(EnforcedLimits::strict());
        let engine = Engine::new(&wasm_config);
        // Validate the whole binary before translation: wasmi's translator debug-asserts on
        // some invalid bodies (e.g. an opcode after a function's final `end`, found by
        // fuzzing), so untrusted bytes must never reach `Module::new` unvalidated.
        Module::validate(&engine, bytes).map_err(|err| WasmHookError::Compile(err.to_string()))?;
        let module =
            Module::new(&engine, bytes).map_err(|err| WasmHookError::Compile(err.to_string()))?;

        let needs_memory = validate_imports(&module)?;
        let has_before_request = validate_hook_export(&module, EXPORT_BEFORE_REQUEST)?;
        let has_after_response = validate_hook_export(&module, EXPORT_AFTER_RESPONSE)?;
        if !has_before_request && !has_after_response {
            return Err(WasmHookError::MissingExport(format!(
                "module must export `{EXPORT_BEFORE_REQUEST}` or `{EXPORT_AFTER_RESPONSE}` \
                 with type () -> i32"
            )));
        }
        if needs_memory
            && !matches!(
                module.get_export(EXPORT_MEMORY),
                Some(ExternType::Memory(_))
            )
        {
            return Err(WasmHookError::MissingExport(format!(
                "module imports pointer-taking host functions and must export `{EXPORT_MEMORY}`"
            )));
        }

        let linker = build_linker(&engine)?;
        let hook = Self {
            inner: Arc::new(WasmHookInner {
                engine,
                module,
                linker,
                module_size: bytes.len(),
                has_before_request,
                has_after_response,
            }),
            config,
        };

        // Dry-run instantiation surfaces memory/table limit violations at load time.
        let mut store = hook.new_store(HookCtx::None)?;
        if let Err(err) = hook
            .inner
            .linker
            .instantiate_and_start(&mut store, &hook.inner.module)
        {
            let state = store.data();
            return Err(if state.limiter.memory_denied {
                WasmHookError::MemoryLimitExceeded
            } else if err.as_trap_code() == Some(TrapCode::OutOfFuel) {
                WasmHookError::FuelExhausted {
                    limit: hook.config.max_fuel,
                }
            } else if state.limiter.table_denied {
                WasmHookError::Compile(format!(
                    "table exceeds the {MAX_TABLE_ELEMENTS} element limit: {err}"
                ))
            } else {
                WasmHookError::Compile(format!("instantiation failed: {err}"))
            });
        }

        Ok(hook)
    }

    /// Decode a standard-base64 inline module (ASCII whitespace ignored).
    ///
    /// # Errors
    ///
    /// [`WasmHookError::InvalidInline`] if the input is not valid base64 or decodes to more
    /// than [`MAX_WASM_INLINE_BYTES`].
    pub fn decode_inline(b64: &str) -> Result<Vec<u8>, WasmHookError> {
        let max_encoded = MAX_WASM_INLINE_BYTES.div_ceil(3) * 4;
        let compact: Vec<u8> = b64
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .take(max_encoded + 1)
            .collect();
        if compact.len() > max_encoded {
            return Err(WasmHookError::InvalidInline(format!(
                "inline module exceeds the {MAX_WASM_INLINE_BYTES} byte limit"
            )));
        }
        let decoded = BASE64_STANDARD
            .decode(&compact)
            .map_err(|err| WasmHookError::InvalidInline(err.to_string()))?;
        if decoded.len() > MAX_WASM_INLINE_BYTES {
            return Err(WasmHookError::InvalidInline(format!(
                "inline module is {} bytes, exceeding the {MAX_WASM_INLINE_BYTES} byte limit",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    /// Whether the module exports `before_request`.
    #[must_use]
    pub fn has_before_request(&self) -> bool {
        self.inner.has_before_request
    }

    /// Whether the module exports `after_response`.
    #[must_use]
    pub fn has_after_response(&self) -> bool {
        self.inner.has_after_response
    }

    /// Return the configured execution limits for this hook.
    #[must_use]
    pub fn config(&self) -> WasmHookConfig {
        self.config
    }

    /// Execute `before_request`. Returns [`BranchAction::Continue`] without running anything if
    /// the module does not export it. Mutations are written back to `request` even on error
    /// (matching `RhaiHook`).
    ///
    /// # Errors
    ///
    /// See [`WasmHookError`]; never panics on guest input.
    pub fn run_before_request(
        &self,
        request: &mut HookRequest,
    ) -> Result<BranchAction, WasmHookError> {
        if !self.inner.has_before_request {
            return Ok(BranchAction::Continue);
        }
        let (ctx, result) =
            self.invoke(HookCtx::Request(request.clone()), EXPORT_BEFORE_REQUEST)?;
        if let HookCtx::Request(updated) = ctx {
            *request = updated;
        }
        result
    }

    /// Execute `after_response`. Returns [`BranchAction::Continue`] without running anything if
    /// the module does not export it. Mutations (vars) are written back to `response` even on
    /// error (matching `RhaiHook`).
    ///
    /// # Errors
    ///
    /// See [`WasmHookError`]; never panics on guest input.
    pub fn run_after_response(
        &self,
        response: &mut HookResponse,
    ) -> Result<BranchAction, WasmHookError> {
        if !self.inner.has_after_response {
            return Ok(BranchAction::Continue);
        }
        let (ctx, result) =
            self.invoke(HookCtx::Response(response.clone()), EXPORT_AFTER_RESPONSE)?;
        if let HookCtx::Response(updated) = ctx {
            *response = updated;
        }
        result
    }

    fn new_store(&self, ctx: HookCtx) -> Result<Store<HostState>, WasmHookError> {
        let mut store = Store::new(&self.inner.engine, HostState::new(ctx, &self.config));
        store.limiter(|state| &mut state.limiter);
        store
            .set_fuel(self.config.max_fuel)
            .map_err(|err| WasmHookError::HostCall(err.to_string()))?;
        Ok(store)
    }

    /// Run `export` in a fresh store. The outer `Err` means the store could not be created (the
    /// context is lost and nothing should be written back); otherwise the (possibly mutated)
    /// context is returned alongside the invocation result.
    fn invoke(
        &self,
        ctx: HookCtx,
        export: &str,
    ) -> Result<(HookCtx, Result<BranchAction, WasmHookError>), WasmHookError> {
        let mut store = self.new_store(ctx)?;
        let outcome = self
            .inner
            .linker
            .instantiate_and_start(&mut store, &self.inner.module)
            .and_then(|instance| instance.get_typed_func::<(), i32>(&store, export))
            .and_then(|func| func.call(&mut store, ()));
        let state = store.into_data();

        let result = if state.branch_overflow {
            Err(WasmHookError::InvalidBranch(format!(
                "more than {MAX_BRANCH_CALLS} branch calls in one invocation"
            )))
        } else {
            match outcome {
                Ok(0) => Ok(state.branch.clone()),
                Ok(other) => Err(WasmHookError::InvalidBranch(format!(
                    "`{export}` returned reserved value {other}; \
                     ABI v{WASM_ABI_VERSION} defines only 0"
                ))),
                Err(err) => Err(self.map_runtime_error(&err, &state)),
            }
        };
        Ok((state.ctx, result))
    }

    fn map_runtime_error(&self, err: &wasmi::Error, state: &HostState) -> WasmHookError {
        if err.as_trap_code() == Some(TrapCode::OutOfFuel) {
            WasmHookError::FuelExhausted {
                limit: self.config.max_fuel,
            }
        } else if state.limiter.memory_denied {
            WasmHookError::MemoryLimitExceeded
        } else if state.limiter.table_denied {
            WasmHookError::Trap(format!(
                "table exceeded the {MAX_TABLE_ELEMENTS} element limit: {err}"
            ))
        } else {
            WasmHookError::Trap(err.to_string())
        }
    }
}

/// Reject non-ABI imports; returns whether any import requires an exported `memory`.
fn validate_imports(module: &Module) -> Result<bool, WasmHookError> {
    let mut needs_memory = false;
    for import in module.imports() {
        let qualified = format!("{}.{}", import.module(), import.name());
        if import.module() != WASM_ABI_MODULE {
            return Err(WasmHookError::ForbiddenImport(format!(
                "`{qualified}`: only `{WASM_ABI_MODULE}` imports are allowed"
            )));
        }
        let Some(&(_, n_params, ret, uses_memory)) = ABI_V1_IMPORTS
            .iter()
            .find(|(name, ..)| *name == import.name())
        else {
            return Err(WasmHookError::ForbiddenImport(format!(
                "`{qualified}` is not part of the loadbench ABI v{WASM_ABI_VERSION}"
            )));
        };
        let Some(func_ty) = import.ty().func() else {
            return Err(WasmHookError::ForbiddenImport(format!(
                "`{qualified}` must be imported as a function"
            )));
        };
        let expected_ret = match ret {
            AbiRet::I32 => ValType::I32,
            AbiRet::I64 => ValType::I64,
        };
        let params_ok = func_ty.params().len() == n_params
            && func_ty.params().iter().all(|t| *t == ValType::I32);
        if !params_ok || func_ty.results() != [expected_ret] {
            return Err(WasmHookError::ForbiddenImport(format!(
                "`{qualified}` has an incorrect signature for ABI v{WASM_ABI_VERSION}"
            )));
        }
        needs_memory |= uses_memory;
    }
    Ok(needs_memory)
}

/// Returns `true` if `name` is exported with type `() -> i32`, `false` if absent.
fn validate_hook_export(module: &Module, name: &str) -> Result<bool, WasmHookError> {
    match module.get_export(name) {
        None => Ok(false),
        Some(ExternType::Func(ty)) if ty.params().is_empty() && ty.results() == [ValType::I32] => {
            Ok(true)
        }
        Some(_) => Err(WasmHookError::MissingExport(format!(
            "`{name}` must be a function of type () -> i32"
        ))),
    }
}

type HostResult<T> = Result<T, wasmi::Error>;
type Ctx<'a> = Caller<'a, HostState>;

fn build_linker(engine: &Engine) -> Result<Linker<HostState>, WasmHookError> {
    let mut linker = Linker::<HostState>::new(engine);
    let m = WASM_ABI_MODULE;
    let wrap_err = |err: wasmi::errors::LinkerError| WasmHookError::HostCall(err.to_string());
    linker
        .func_wrap(m, "req_get_header", host_req_get_header)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "req_set_header", host_req_set_header)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "remove_header", host_remove_header)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "req_set_body", host_req_set_body)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "resp_status", host_resp_status)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "resp_get_header", host_resp_get_header)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "get_var", host_get_var)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "set_var", host_set_var)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "hmac_sha256_hex", host_hmac_sha256_hex)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "hmac_sha256_base64", host_hmac_sha256_base64)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "sha256_hex", host_sha256_hex)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "base64_encode", host_base64_encode)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "unix_timestamp_ms", host_unix_timestamp_ms)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "branch_skip", host_branch_skip)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "branch_jump", host_branch_jump)
        .map_err(wrap_err)?;
    linker
        .func_wrap(m, "branch_abort", host_branch_abort)
        .map_err(wrap_err)?;
    Ok(linker)
}

// ---------------------------------------------------------------------------
// Host-call plumbing
// ---------------------------------------------------------------------------

/// Charge `units` fuel; traps with `OutOfFuel` (after draining the store) if insufficient.
fn charge_units(caller: &mut Ctx<'_>, units: u64) -> HostResult<()> {
    let remaining = caller.get_fuel()?;
    if remaining < units {
        caller.set_fuel(0)?;
        return Err(TrapCode::OutOfFuel.into());
    }
    caller.set_fuel(remaining - units)
}

fn units_for_bytes(bytes: usize) -> u64 {
    u64::try_from(bytes.div_ceil(HOST_FUEL_BYTES_PER_UNIT)).unwrap_or(u64::MAX)
}

/// Charge the base cost of a host call plus `ceil(input_bytes / 64)`.
fn charge_call(caller: &mut Ctx<'_>, input_bytes: usize) -> HostResult<()> {
    charge_units(caller, units_for_bytes(input_bytes).saturating_add(1))
}

/// Validate a guest-supplied length: negative -> `-2`, over 64 KiB -> `-3`.
fn check_len(len: i32) -> Result<usize, i32> {
    let len = usize::try_from(len).map_err(|_| ERR_INVALID)?;
    if len > MAX_HOST_STRING_BYTES {
        return Err(ERR_TOO_LARGE);
    }
    Ok(len)
}

/// Guest pointers are unsigned 32-bit offsets.
fn guest_offset(ptr: i32) -> usize {
    ptr.cast_unsigned() as usize
}

fn guest_memory(caller: &Ctx<'_>) -> Option<Memory> {
    caller
        .get_export(EXPORT_MEMORY)
        .and_then(Extern::into_memory)
}

fn read_bytes(caller: &Ctx<'_>, ptr: i32, len: usize) -> Result<Vec<u8>, i32> {
    let memory = guest_memory(caller).ok_or(ERR_INVALID)?;
    let mut buf = vec![0u8; len];
    memory
        .read(caller, guest_offset(ptr), &mut buf)
        .map_err(|_| ERR_INVALID)?;
    Ok(buf)
}

fn read_string(caller: &Ctx<'_>, ptr: i32, len: usize) -> Result<String, i32> {
    String::from_utf8(read_bytes(caller, ptr, len)?).map_err(|_| ERR_INVALID)
}

/// Write `data` into the guest buffer if it fits; returns the full length or an error code.
fn write_out(caller: &mut Ctx<'_>, out_ptr: i32, out_cap: i32, data: &[u8]) -> HostResult<i32> {
    let Ok(cap) = usize::try_from(out_cap) else {
        return Ok(ERR_INVALID);
    };
    charge_units(caller, units_for_bytes(data.len()))?;
    let Ok(len) = i32::try_from(data.len()) else {
        return Ok(ERR_TOO_LARGE);
    };
    if data.len() > cap {
        return Ok(len);
    }
    let Some(memory) = guest_memory(caller) else {
        return Ok(ERR_INVALID);
    };
    if memory
        .write(&mut *caller, guest_offset(out_ptr), data)
        .is_err()
    {
        return Ok(ERR_INVALID);
    }
    Ok(len)
}

/// Collapse `Result<HostResult<i32>, i32>`-style early returns.
macro_rules! try_code {
    ($expr:expr) => {
        match $expr {
            Ok(value) => value,
            Err(code) => return Ok(code),
        }
    };
}

fn valid_header_name(name: &str) -> bool {
    http::HeaderName::from_bytes(name.as_bytes()).is_ok()
}

fn valid_header_value(value: &str) -> bool {
    // `HeaderValue` rejects CR, LF, NUL and other control characters (except HTAB).
    http::HeaderValue::from_str(value).is_ok()
}

fn find_header<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn get_header_impl(
    mut caller: Ctx<'_>,
    want_request: bool,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    let name_len = try_code!(check_len(name_len));
    charge_call(&mut caller, name_len)?;
    let available = matches!(
        (&caller.data().ctx, want_request),
        (HookCtx::Request(_), true) | (HookCtx::Response(_), false)
    );
    if !available {
        return Ok(ERR_UNAVAILABLE);
    }
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    let headers = match &caller.data().ctx {
        HookCtx::Request(req) => &req.headers,
        HookCtx::Response(resp) => &resp.headers,
        HookCtx::None => return Ok(ERR_UNAVAILABLE),
    };
    let Some(value) = find_header(headers, &name) else {
        return Ok(ERR_NOT_FOUND);
    };
    if value.len() > MAX_HOST_STRING_BYTES {
        return Ok(ERR_TOO_LARGE);
    }
    let value = value.clone().into_bytes();
    write_out(&mut caller, out_ptr, out_cap, &value)
}

fn request_mut<'a>(caller: &'a mut Ctx<'_>) -> Option<&'a mut HookRequest> {
    match &mut caller.data_mut().ctx {
        HookCtx::Request(req) => Some(req),
        _ => None,
    }
}

fn vars_mut<'a>(caller: &'a mut Ctx<'_>) -> Option<&'a mut BTreeMap<String, String>> {
    match &mut caller.data_mut().ctx {
        HookCtx::Request(req) => Some(&mut req.vars),
        HookCtx::Response(resp) => Some(&mut resp.vars),
        HookCtx::None => None,
    }
}

/// Count a branch call; returns `Err(-5)` once more than [`MAX_BRANCH_CALLS`] were made.
fn count_branch_call(caller: &mut Ctx<'_>) -> Result<(), i32> {
    let state = caller.data_mut();
    state.branch_calls = state.branch_calls.saturating_add(1);
    if state.branch_calls > MAX_BRANCH_CALLS {
        state.branch_overflow = true;
        return Err(ERR_LIMIT);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Host functions (ABI v1)
// ---------------------------------------------------------------------------

fn host_req_get_header(
    caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    get_header_impl(caller, true, name_ptr, name_len, out_ptr, out_cap)
}

fn host_resp_get_header(
    caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    get_header_impl(caller, false, name_ptr, name_len, out_ptr, out_cap)
}

fn host_req_set_header(
    mut caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    val_ptr: i32,
    val_len: i32,
) -> HostResult<i32> {
    let name_len = try_code!(check_len(name_len));
    let val_len = try_code!(check_len(val_len));
    charge_call(&mut caller, name_len + val_len)?;
    if request_mut(&mut caller).is_none() {
        return Ok(ERR_UNAVAILABLE);
    }
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    let value = try_code!(read_string(&caller, val_ptr, val_len));
    if !valid_header_name(&name) || !valid_header_value(&value) {
        return Ok(ERR_INVALID);
    }
    let Some(req) = request_mut(&mut caller) else {
        return Ok(ERR_UNAVAILABLE);
    };
    req.headers.retain(|k, _| !k.eq_ignore_ascii_case(&name));
    req.headers.insert(name, value);
    Ok(0)
}

fn host_remove_header(mut caller: Ctx<'_>, name_ptr: i32, name_len: i32) -> HostResult<i32> {
    let name_len = try_code!(check_len(name_len));
    charge_call(&mut caller, name_len)?;
    if request_mut(&mut caller).is_none() {
        return Ok(ERR_UNAVAILABLE);
    }
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    let Some(req) = request_mut(&mut caller) else {
        return Ok(ERR_UNAVAILABLE);
    };
    let before = req.headers.len();
    req.headers.retain(|k, _| !k.eq_ignore_ascii_case(&name));
    Ok(if req.headers.len() < before {
        0
    } else {
        ERR_NOT_FOUND
    })
}

fn host_req_set_body(mut caller: Ctx<'_>, ptr: i32, len: i32) -> HostResult<i32> {
    let len = try_code!(check_len(len));
    charge_call(&mut caller, len)?;
    if request_mut(&mut caller).is_none() {
        return Ok(ERR_UNAVAILABLE);
    }
    let body = try_code!(read_string(&caller, ptr, len));
    let Some(req) = request_mut(&mut caller) else {
        return Ok(ERR_UNAVAILABLE);
    };
    req.body = body;
    Ok(0)
}

fn host_resp_status(mut caller: Ctx<'_>) -> HostResult<i32> {
    charge_call(&mut caller, 0)?;
    Ok(match &caller.data().ctx {
        HookCtx::Response(resp) => i32::from(resp.status),
        _ => ERR_UNAVAILABLE,
    })
}

fn host_get_var(
    mut caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    let name_len = try_code!(check_len(name_len));
    charge_call(&mut caller, name_len)?;
    if vars_mut(&mut caller).is_none() {
        return Ok(ERR_UNAVAILABLE);
    }
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    let Some(vars) = vars_mut(&mut caller) else {
        return Ok(ERR_UNAVAILABLE);
    };
    let Some(value) = vars.get(&name) else {
        return Ok(ERR_NOT_FOUND);
    };
    if value.len() > MAX_HOST_STRING_BYTES {
        return Ok(ERR_TOO_LARGE);
    }
    let value = value.clone().into_bytes();
    write_out(&mut caller, out_ptr, out_cap, &value)
}

fn host_set_var(
    mut caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    val_ptr: i32,
    val_len: i32,
) -> HostResult<i32> {
    let name_len = try_code!(check_len(name_len));
    let val_len = try_code!(check_len(val_len));
    charge_call(&mut caller, name_len + val_len)?;
    if vars_mut(&mut caller).is_none() {
        return Ok(ERR_UNAVAILABLE);
    }
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    if name.is_empty() {
        return Ok(ERR_INVALID);
    }
    let value = try_code!(read_string(&caller, val_ptr, val_len));
    let Some(vars) = vars_mut(&mut caller) else {
        return Ok(ERR_UNAVAILABLE);
    };
    vars.insert(name, value);
    Ok(0)
}

fn hmac_impl(
    mut caller: Ctx<'_>,
    args: [i32; 6],
    compute: fn(&[u8], &[u8]) -> String,
) -> HostResult<i32> {
    let [key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap] = args;
    let key_len = try_code!(check_len(key_len));
    let msg_len = try_code!(check_len(msg_len));
    charge_call(&mut caller, key_len + msg_len)?;
    let key = try_code!(read_bytes(&caller, key_ptr, key_len));
    let msg = try_code!(read_bytes(&caller, msg_ptr, msg_len));
    let out = compute(&key, &msg);
    write_out(&mut caller, out_ptr, out_cap, out.as_bytes())
}

fn host_hmac_sha256_hex(
    caller: Ctx<'_>,
    key_ptr: i32,
    key_len: i32,
    msg_ptr: i32,
    msg_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    hmac_impl(
        caller,
        [key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap],
        hmac_sha256_hex_bytes,
    )
}

fn host_hmac_sha256_base64(
    caller: Ctx<'_>,
    key_ptr: i32,
    key_len: i32,
    msg_ptr: i32,
    msg_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    hmac_impl(
        caller,
        [key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap],
        hmac_sha256_base64_bytes,
    )
}

fn unary_impl(
    mut caller: Ctx<'_>,
    args: [i32; 4],
    compute: fn(&[u8]) -> String,
) -> HostResult<i32> {
    let [in_ptr, in_len, out_ptr, out_cap] = args;
    let in_len = try_code!(check_len(in_len));
    charge_call(&mut caller, in_len)?;
    let input = try_code!(read_bytes(&caller, in_ptr, in_len));
    let out = compute(&input);
    write_out(&mut caller, out_ptr, out_cap, out.as_bytes())
}

fn host_sha256_hex(
    caller: Ctx<'_>,
    msg_ptr: i32,
    msg_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    unary_impl(
        caller,
        [msg_ptr, msg_len, out_ptr, out_cap],
        sha256_hex_bytes,
    )
}

fn host_base64_encode(
    caller: Ctx<'_>,
    in_ptr: i32,
    in_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    unary_impl(
        caller,
        [in_ptr, in_len, out_ptr, out_cap],
        base64_encode_bytes,
    )
}

fn host_unix_timestamp_ms(mut caller: Ctx<'_>) -> HostResult<i64> {
    charge_call(&mut caller, 0)?;
    Ok(unix_timestamp_ms())
}

fn host_branch_skip(mut caller: Ctx<'_>) -> HostResult<i32> {
    charge_call(&mut caller, 0)?;
    try_code!(count_branch_call(&mut caller));
    caller.data_mut().branch = BranchAction::SkipStep;
    Ok(0)
}

fn host_branch_jump(mut caller: Ctx<'_>, name_ptr: i32, name_len: i32) -> HostResult<i32> {
    try_code!(count_branch_call(&mut caller));
    let name_len = try_code!(check_len(name_len));
    charge_call(&mut caller, name_len)?;
    let name = try_code!(read_string(&caller, name_ptr, name_len));
    if name.is_empty() {
        return Ok(ERR_INVALID);
    }
    caller.data_mut().branch = BranchAction::JumpToStep(name);
    Ok(0)
}

fn host_branch_abort(mut caller: Ctx<'_>, reason_ptr: i32, reason_len: i32) -> HostResult<i32> {
    try_code!(count_branch_call(&mut caller));
    let reason_len = try_code!(check_len(reason_len));
    charge_call(&mut caller, reason_len)?;
    let reason = try_code!(read_string(&caller, reason_ptr, reason_len));
    caller.data_mut().branch = BranchAction::AbortIteration(reason);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wasm(src: &str) -> Vec<u8> {
        wat::parse_str(src).expect("valid wat")
    }

    #[test]
    fn rejects_module_over_size_cap_before_parsing() {
        let bytes = vec![0u8; MAX_WASM_MODULE_BYTES + 1];
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("too large");
        assert_eq!(
            err,
            WasmHookError::ModuleTooLarge {
                size: MAX_WASM_MODULE_BYTES + 1,
                limit: MAX_WASM_MODULE_BYTES
            }
        );
    }

    #[test]
    fn requires_a_hook_export() {
        let bytes = wasm(r#"(module (func (export "other") (result i32) i32.const 0))"#);
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("no hook");
        assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
    }

    #[test]
    fn rejects_hook_export_with_wrong_signature() {
        let bytes = wasm(r#"(module (func (export "before_request") (param i32)))"#);
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("bad sig");
        assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
    }

    #[test]
    fn rejects_abi_import_with_wrong_signature() {
        let bytes = wasm(
            r#"(module
                (import "loadbench" "branch_skip" (func (param i32) (result i32)))
                (func (export "before_request") (result i32) i32.const 0))"#,
        );
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("bad sig");
        assert!(matches!(err, WasmHookError::ForbiddenImport(_)), "{err:?}");
    }

    #[test]
    fn requires_memory_export_for_pointer_imports() {
        let bytes = wasm(
            r#"(module
                (import "loadbench" "req_set_body" (func (param i32 i32) (result i32)))
                (func (export "before_request") (result i32) i32.const 0))"#,
        );
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("no memory");
        assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
    }

    #[test]
    fn rejects_start_function() {
        let bytes = wasm(
            r#"(module
                (func $s)
                (start $s)
                (func (export "before_request") (result i32) i32.const 0))"#,
        );
        let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("start fn");
        assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");
    }

    /// Fuzz regression (#161): a function body with an opcode after its final `end`
    /// (`i32.const 0; end; nop`) is invalid Wasm. wasmi's translator hit a debug assertion on
    /// it; `compile` now validates first and must return `Compile`, never panic.
    #[test]
    fn rejects_trailing_opcode_after_final_end_without_panicking() {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        // type section: one type `() -> i32`
        bytes.extend_from_slice(&[0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
        // function section: one function of type 0
        bytes.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // export section: `before_request` = func 0
        bytes.extend_from_slice(&[0x07, 0x12, 0x01, 0x0e]);
        bytes.extend_from_slice(b"before_request");
        bytes.extend_from_slice(&[0x00, 0x00]);
        // code section: body = no locals; i32.const 0; end; nop
        bytes.extend_from_slice(&[0x0a, 0x07, 0x01, 0x05, 0x00, 0x41, 0x00, 0x0b, 0x01]);

        let outcome = std::panic::catch_unwind(|| {
            WasmHook::compile(&bytes, WasmHookConfig::default()).map(|_| ())
        });
        let err = outcome
            .expect("compile must not panic on invalid modules")
            .expect_err("trailing opcode after the final `end` is invalid");
        assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");

        // The same module without the trailing `nop` is valid (the fixture itself is sound).
        let mut valid = bytes.clone();
        valid.pop();
        let code_section = valid.len() - 8;
        valid[code_section + 1] = 0x06; // section size
        valid[code_section + 3] = 0x04; // body size
        WasmHook::compile(&valid, WasmHookConfig::default()).expect("valid module compiles");
    }

    #[test]
    fn nonzero_return_is_invalid_branch() {
        let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 7))"#);
        let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
        let err = hook
            .run_before_request(&mut HookRequest::default())
            .expect_err("reserved");
        assert!(matches!(err, WasmHookError::InvalidBranch(_)), "{err:?}");
    }

    #[test]
    fn missing_hook_kind_is_a_noop_continue() {
        let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
        let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
        assert!(hook.has_before_request());
        assert!(!hook.has_after_response());
        let action = hook
            .run_after_response(&mut HookResponse::default())
            .expect("noop");
        assert_eq!(action, BranchAction::Continue);
    }

    #[test]
    fn resp_status_unavailable_in_before_request() {
        let bytes = wasm(
            r#"(module
                (import "loadbench" "resp_status" (func $status (result i32)))
                (func (export "before_request") (result i32)
                    call $status
                    i32.const -4
                    i32.ne
                    if unreachable end
                    i32.const 0))"#,
        );
        let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
        hook.run_before_request(&mut HookRequest::default())
            .expect("resp_status must return -4 in before_request");
    }

    #[test]
    fn failed_invocation_preserves_mutations_like_rhai() {
        let bytes = wasm(
            r#"(module
                (import "loadbench" "req_set_body" (func $set_body (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "mutated")
                (func (export "before_request") (result i32)
                    (drop (call $set_body (i32.const 0) (i32.const 7)))
                    unreachable))"#,
        );
        let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
        let mut req = HookRequest {
            body: "original".into(),
            ..Default::default()
        };
        let err = hook.run_before_request(&mut req).expect_err("trap");
        assert!(matches!(err, WasmHookError::Trap(_)), "{err:?}");
        assert_eq!(req.body, "mutated");
    }

    #[test]
    fn debug_does_not_dump_module_bytes() {
        let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
        let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
        let dbg = format!("{hook:?}");
        assert!(dbg.contains("module_size"));
        assert!(!dbg.contains("[0, 97, 115, 109"));
    }

    #[test]
    fn decode_inline_round_trips_and_rejects_garbage() {
        let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
        let encoded = BASE64_STANDARD.encode(&bytes);
        let wrapped = format!("{}\n{}", &encoded[..10], &encoded[10..]);
        assert_eq!(WasmHook::decode_inline(&wrapped).expect("decode"), bytes);
        assert!(matches!(
            WasmHook::decode_inline("not base64!!"),
            Err(WasmHookError::InvalidInline(_))
        ));
    }

    #[test]
    fn config_clamps_structural_limits() {
        let cfg = WasmHookConfig {
            max_fuel: 1,
            max_memory_bytes: usize::MAX,
            max_call_depth: 10_000,
        };
        assert_eq!(cfg.effective_memory_bytes(), MAX_WASM_MEMORY_BYTES);
        assert_eq!(cfg.effective_call_depth(), MAX_WASM_CALL_DEPTH);
        assert_eq!(WasmHookConfig::with_max_fuel(42).max_fuel, 42);
        assert_eq!(WasmHookConfig::default().max_fuel, DEFAULT_MAX_OPERATIONS);
    }

    #[test]
    fn hook_is_send_sync_clone() {
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<WasmHook>();
    }
}
