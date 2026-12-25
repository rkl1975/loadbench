use wasmi::{Engine, Linker, Module, ValType};

use super::super::config::{HostState, WASM_ABI_MODULE, WASM_ABI_VERSION, WasmHookError};
use super::host_fns::{
    host_base64_encode, host_branch_abort, host_branch_jump, host_branch_skip, host_get_var,
    host_hmac_sha256_base64, host_hmac_sha256_hex, host_remove_header, host_req_get_header,
    host_req_set_body, host_req_set_header, host_resp_get_header, host_resp_status, host_set_var,
    host_sha256_hex, host_unix_timestamp_ms,
};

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

/// Reject non-ABI imports; returns whether any import requires an exported `memory`.
pub(in crate::wasm_hook) fn validate_imports(module: &Module) -> Result<bool, WasmHookError> {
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

pub(in crate::wasm_hook) fn build_linker(
    engine: &Engine,
) -> Result<Linker<HostState>, WasmHookError> {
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
