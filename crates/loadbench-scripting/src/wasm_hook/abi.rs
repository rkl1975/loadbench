use std::collections::BTreeMap;

use wasmi::{Caller, Engine, Extern, Linker, Memory, Module, TrapCode, ValType};

use super::config::{
    HookCtx, HostState, MAX_BRANCH_CALLS, MAX_HOST_STRING_BYTES, WASM_ABI_MODULE, WASM_ABI_VERSION,
    WasmHookError,
};
use crate::common::{
    BranchAction, HookRequest, base64_encode_bytes, hmac_sha256_base64_bytes,
    hmac_sha256_hex_bytes, sha256_hex_bytes, unix_timestamp_ms,
};

pub(super) const EXPORT_MEMORY: &str = "memory";

/// Bytes covered by one unit of proportional host-call fuel.
const HOST_FUEL_BYTES_PER_UNIT: usize = 64;

const ERR_NOT_FOUND: i32 = -1;
const ERR_INVALID: i32 = -2;
const ERR_TOO_LARGE: i32 = -3;
const ERR_UNAVAILABLE: i32 = -4;
const ERR_LIMIT: i32 = -5;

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
pub(super) fn validate_imports(module: &Module) -> Result<bool, WasmHookError> {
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

type HostResult<T> = Result<T, wasmi::Error>;
type Ctx<'a> = Caller<'a, HostState>;

pub(super) fn build_linker(engine: &Engine) -> Result<Linker<HostState>, WasmHookError> {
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
