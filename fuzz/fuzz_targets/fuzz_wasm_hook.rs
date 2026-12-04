//! Fuzz WASM hook loading and execution under the pure-Rust `wasmi` interpreter (M10 #161).
//!
//! Raw module bytes (or base64 `wasm_inline` text) go through `WasmHook::decode_inline` /
//! `WasmHook::compile` with a tight `WasmHookConfig` (small fuel, 1 MiB memory, shallow call
//! depth). Modules that compile are invoked through both hook entry points; guest code must
//! never be able to panic the host or escape its fuel / memory limits.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use loadbench_core::scripting::{HookRequest, HookResponse, WasmHook, WasmHookConfig};

const FUZZ_CONFIG: WasmHookConfig = WasmHookConfig {
    max_fuel: 20_000,
    max_memory_bytes: 1024 * 1024,
    max_call_depth: 8,
};

fn sample_request() -> HookRequest {
    HookRequest {
        method: "POST".to_string(),
        path: "/api/v1/items?x=1".to_string(),
        headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
        body: "{\"name\":\"widget\"}".to_string(),
        vars: BTreeMap::from([("user".to_string(), "fuzz-user".to_string())]),
    }
}

fn sample_response() -> HookResponse {
    HookResponse {
        status: 200,
        headers: BTreeMap::from([("x-request-id".to_string(), "abc123".to_string())]),
        body: "{\"ok\":true}".to_string(),
        vars: BTreeMap::new(),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };

    let module_bytes = if selector & 0x01 == 1 {
        let Ok(text) = std::str::from_utf8(body) else {
            return;
        };
        match WasmHook::decode_inline(text) {
            Ok(bytes) => bytes,
            Err(_) => return,
        }
    } else {
        body.to_vec()
    };

    let Ok(hook) = WasmHook::compile(&module_bytes, FUZZ_CONFIG) else {
        return;
    };
    let effective = hook.config();
    assert!(effective.max_fuel <= FUZZ_CONFIG.max_fuel);

    let mut request = sample_request();
    let _ = hook.run_before_request(&mut request);
    let mut response = sample_response();
    let _ = hook.run_after_response(&mut response);
});
