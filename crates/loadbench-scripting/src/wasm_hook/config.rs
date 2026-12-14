use thiserror::Error;
use wasmi::errors::{MemoryError, TableError};
use wasmi::{ResourceLimiter, StoreLimits, StoreLimitsBuilder};

use crate::common::{BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse};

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
pub(super) const MAX_TABLE_ELEMENTS: usize = 1024;
/// Maximum number of tables per instance.
const MAX_TABLES: usize = 2;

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

    pub(super) fn effective_memory_bytes(&self) -> usize {
        self.max_memory_bytes.min(MAX_WASM_MEMORY_BYTES)
    }

    pub(super) fn effective_call_depth(&self) -> usize {
        self.max_call_depth.clamp(1, MAX_WASM_CALL_DEPTH)
    }
}

/// Hook context visible to host functions.
pub(super) enum HookCtx {
    Request(HookRequest),
    Response(HookResponse),
    /// Dry-run instantiation during compile: no context.
    None,
}

/// `ResourceLimiter` wrapper around [`StoreLimits`] that records which limit denied growth.
pub(super) struct TrackingLimiter {
    inner: StoreLimits,
    pub(super) memory_denied: bool,
    pub(super) table_denied: bool,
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
pub(super) struct HostState {
    pub(super) ctx: HookCtx,
    pub(super) branch: BranchAction,
    pub(super) branch_calls: u32,
    pub(super) branch_overflow: bool,
    pub(super) limiter: TrackingLimiter,
}

impl HostState {
    pub(super) fn new(ctx: HookCtx, config: &WasmHookConfig) -> Self {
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
