//! Rhai and WASM hook capability gating, jailed loading, and structural inspection.

mod scan;
#[cfg(feature = "wasm-hooks")]
mod wasm_active;
#[cfg(not(feature = "wasm-hooks"))]
mod wasm_stub;

pub(in crate::sandbox) use scan::HookScanCtx;
pub use scan::MAX_JAILED_WASM_BYTES;
#[cfg(feature = "wasm-hooks")]
use wasm_active::{inspect_inline_wasm_module, inspect_wasm_module};
#[cfg(not(feature = "wasm-hooks"))]
use wasm_stub::{inspect_inline_wasm_module, inspect_wasm_module};
