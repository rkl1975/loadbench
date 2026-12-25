use crate::sandbox::SandboxError;

/// Structurally inspect a WASM hook module with the ABI v1 compiler (no `start` function,
/// only `loadbench` imports, memory / table limits). Errors never contain module bytes.
pub(super) fn inspect_wasm_module(bytes: &[u8], path: &str) -> Result<(), SandboxError> {
    loadbench_core::scripting::WasmHook::compile(
        bytes,
        loadbench_core::scripting::WasmHookConfig::default(),
    )
    .map(|_| ())
    .map_err(|err| SandboxError::WasmModuleRejected {
        path: path.to_string(),
        reason: err.to_string(),
    })
}

pub(super) fn inspect_inline_wasm_module(b64: &str, path: &str) -> Result<(), SandboxError> {
    let bytes = loadbench_core::scripting::WasmHook::decode_inline(b64).map_err(|err| {
        SandboxError::WasmModuleRejected {
            path: path.to_string(),
            reason: err.to_string(),
        }
    })?;
    inspect_wasm_module(&bytes, path)
}
