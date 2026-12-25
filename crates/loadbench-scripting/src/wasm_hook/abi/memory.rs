use wasmi::{Caller, Extern, Memory, TrapCode};

use super::super::config::{HostState, MAX_HOST_STRING_BYTES};

pub(in crate::wasm_hook) const EXPORT_MEMORY: &str = "memory";

/// Bytes covered by one unit of proportional host-call fuel.
const HOST_FUEL_BYTES_PER_UNIT: usize = 64;

pub(super) const ERR_NOT_FOUND: i32 = -1;
pub(super) const ERR_INVALID: i32 = -2;
pub(super) const ERR_TOO_LARGE: i32 = -3;
pub(super) const ERR_UNAVAILABLE: i32 = -4;
pub(super) const ERR_LIMIT: i32 = -5;

pub(super) type HostResult<T> = Result<T, wasmi::Error>;
pub(super) type Ctx<'a> = Caller<'a, HostState>;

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
pub(super) fn charge_call(caller: &mut Ctx<'_>, input_bytes: usize) -> HostResult<()> {
    charge_units(caller, units_for_bytes(input_bytes).saturating_add(1))
}

/// Validate a guest-supplied length: negative -> `-2`, over 64 KiB -> `-3`.
pub(super) fn check_len(len: i32) -> Result<usize, i32> {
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

pub(super) fn read_bytes(caller: &Ctx<'_>, ptr: i32, len: usize) -> Result<Vec<u8>, i32> {
    let memory = guest_memory(caller).ok_or(ERR_INVALID)?;
    let mut buf = vec![0u8; len];
    memory
        .read(caller, guest_offset(ptr), &mut buf)
        .map_err(|_| ERR_INVALID)?;
    Ok(buf)
}

pub(super) fn read_string(caller: &Ctx<'_>, ptr: i32, len: usize) -> Result<String, i32> {
    String::from_utf8(read_bytes(caller, ptr, len)?).map_err(|_| ERR_INVALID)
}

/// Write `data` into the guest buffer if it fits; returns the full length or an error code.
pub(super) fn write_out(
    caller: &mut Ctx<'_>,
    out_ptr: i32,
    out_cap: i32,
    data: &[u8],
) -> HostResult<i32> {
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
