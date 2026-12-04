//! Runtime-neutral compiled hook (`Rhai` or `WASM`) used behind the runner's hook call sites.
//!
//! Each hook value in a spec is either a Rhai source (`scripting` feature) or a WASM module
//! (`wasm-hooks` feature). [`CompiledHook`] wraps whichever runtime compiled it so the runner can
//! invoke `before_request` / `after_response` without caring which one it is.

use std::fmt;

use thiserror::Error;

use super::common::{BranchAction, HookRequest, HookResponse};
#[cfg(feature = "scripting")]
use super::rhai_hook::{RhaiHook, RhaiHookError};
#[cfg(feature = "wasm-hooks")]
use super::wasm_hook::{WasmHook, WasmHookError};

/// A compiled hook from either supported runtime.
#[derive(Clone)]
pub enum CompiledHook {
    /// Sandboxed Rhai script (`scripting` feature).
    #[cfg(feature = "scripting")]
    Rhai(RhaiHook),
    /// Fuel-metered `wasmi` module (`wasm-hooks` feature).
    #[cfg(feature = "wasm-hooks")]
    Wasm(WasmHook),
}

impl fmt::Debug for CompiledHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "scripting")]
            Self::Rhai(_) => f.write_str("CompiledHook::Rhai"),
            #[cfg(feature = "wasm-hooks")]
            Self::Wasm(hook) => f.debug_tuple("CompiledHook::Wasm").field(hook).finish(),
        }
    }
}

/// Error from either hook runtime (display is the underlying runtime error).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HookError {
    /// Rhai runtime error.
    #[cfg(feature = "scripting")]
    #[error(transparent)]
    Rhai(#[from] RhaiHookError),
    /// WASM runtime error.
    #[cfg(feature = "wasm-hooks")]
    #[error(transparent)]
    Wasm(#[from] WasmHookError),
}

impl CompiledHook {
    /// Whether this hook runs in the WASM runtime.
    #[must_use]
    pub fn is_wasm(&self) -> bool {
        match self {
            #[cfg(feature = "scripting")]
            Self::Rhai(_) => false,
            #[cfg(feature = "wasm-hooks")]
            Self::Wasm(_) => true,
        }
    }

    /// Statically known `jump_to` targets (Rhai only; WASM jumps are resolved at run time).
    #[must_use]
    pub fn static_jump_targets(&self) -> Vec<String> {
        match self {
            #[cfg(feature = "scripting")]
            Self::Rhai(hook) => hook.static_jump_targets(),
            #[cfg(feature = "wasm-hooks")]
            Self::Wasm(_) => Vec::new(),
        }
    }

    /// Execute the `before_request` hook.
    ///
    /// # Errors
    ///
    /// The underlying runtime's error.
    pub fn run_before_request(&self, request: &mut HookRequest) -> Result<BranchAction, HookError> {
        match self {
            #[cfg(feature = "scripting")]
            Self::Rhai(hook) => hook.run_before_request(request).map_err(HookError::from),
            #[cfg(feature = "wasm-hooks")]
            Self::Wasm(hook) => hook.run_before_request(request).map_err(HookError::from),
        }
    }

    /// Execute the `after_response` hook.
    ///
    /// # Errors
    ///
    /// The underlying runtime's error.
    pub fn run_after_response(
        &self,
        response: &mut HookResponse,
    ) -> Result<BranchAction, HookError> {
        match self {
            #[cfg(feature = "scripting")]
            Self::Rhai(hook) => hook.run_after_response(response).map_err(HookError::from),
            #[cfg(feature = "wasm-hooks")]
            Self::Wasm(hook) => hook.run_after_response(response).map_err(HookError::from),
        }
    }
}
