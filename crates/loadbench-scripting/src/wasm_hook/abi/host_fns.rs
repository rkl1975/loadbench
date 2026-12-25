use std::collections::BTreeMap;

use super::super::config::{HookCtx, MAX_BRANCH_CALLS, MAX_HOST_STRING_BYTES};
use super::memory::{
    Ctx, ERR_INVALID, ERR_LIMIT, ERR_NOT_FOUND, ERR_TOO_LARGE, ERR_UNAVAILABLE, HostResult,
    charge_call, check_len, read_bytes, read_string, write_out,
};
use crate::common::{
    BranchAction, HookRequest, base64_encode_bytes, hmac_sha256_base64_bytes,
    hmac_sha256_hex_bytes, sha256_hex_bytes, unix_timestamp_ms,
};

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

pub(super) fn host_req_get_header(
    caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    get_header_impl(caller, true, name_ptr, name_len, out_ptr, out_cap)
}

pub(super) fn host_resp_get_header(
    caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> HostResult<i32> {
    get_header_impl(caller, false, name_ptr, name_len, out_ptr, out_cap)
}

pub(super) fn host_req_set_header(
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

pub(super) fn host_remove_header(
    mut caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
) -> HostResult<i32> {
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

pub(super) fn host_req_set_body(mut caller: Ctx<'_>, ptr: i32, len: i32) -> HostResult<i32> {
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

pub(super) fn host_resp_status(mut caller: Ctx<'_>) -> HostResult<i32> {
    charge_call(&mut caller, 0)?;
    Ok(match &caller.data().ctx {
        HookCtx::Response(resp) => i32::from(resp.status),
        _ => ERR_UNAVAILABLE,
    })
}

pub(super) fn host_get_var(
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

pub(super) fn host_set_var(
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

pub(super) fn host_hmac_sha256_hex(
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

pub(super) fn host_hmac_sha256_base64(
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

pub(super) fn host_sha256_hex(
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

pub(super) fn host_base64_encode(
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

pub(super) fn host_unix_timestamp_ms(mut caller: Ctx<'_>) -> HostResult<i64> {
    charge_call(&mut caller, 0)?;
    Ok(unix_timestamp_ms())
}

pub(super) fn host_branch_skip(mut caller: Ctx<'_>) -> HostResult<i32> {
    charge_call(&mut caller, 0)?;
    try_code!(count_branch_call(&mut caller));
    caller.data_mut().branch = BranchAction::SkipStep;
    Ok(0)
}

pub(super) fn host_branch_jump(
    mut caller: Ctx<'_>,
    name_ptr: i32,
    name_len: i32,
) -> HostResult<i32> {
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

pub(super) fn host_branch_abort(
    mut caller: Ctx<'_>,
    reason_ptr: i32,
    reason_len: i32,
) -> HostResult<i32> {
    try_code!(count_branch_call(&mut caller));
    let reason_len = try_code!(check_len(reason_len));
    charge_call(&mut caller, reason_len)?;
    let reason = try_code!(read_string(&caller, reason_ptr, reason_len));
    caller.data_mut().branch = BranchAction::AbortIteration(reason);
    Ok(0)
}
