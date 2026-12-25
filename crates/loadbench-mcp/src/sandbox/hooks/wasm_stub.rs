use crate::sandbox::SandboxError;

pub(super) fn inspect_wasm_module(_bytes: &[u8], _path: &str) -> Result<(), SandboxError> {
    Err(SandboxError::WasmDisabled)
}

pub(super) fn inspect_inline_wasm_module(_b64: &str, _path: &str) -> Result<(), SandboxError> {
    Err(SandboxError::WasmDisabled)
}
