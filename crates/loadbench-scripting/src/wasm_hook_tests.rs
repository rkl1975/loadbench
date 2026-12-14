use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use super::*;
use crate::common::{BranchAction, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse};

fn wasm(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid wat")
}

#[test]
fn rejects_module_over_size_cap_before_parsing() {
    let bytes = vec![0u8; MAX_WASM_MODULE_BYTES + 1];
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("too large");
    assert_eq!(
        err,
        WasmHookError::ModuleTooLarge {
            size: MAX_WASM_MODULE_BYTES + 1,
            limit: MAX_WASM_MODULE_BYTES
        }
    );
}

#[test]
fn requires_a_hook_export() {
    let bytes = wasm(r#"(module (func (export "other") (result i32) i32.const 0))"#);
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("no hook");
    assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
}

#[test]
fn rejects_hook_export_with_wrong_signature() {
    let bytes = wasm(r#"(module (func (export "before_request") (param i32)))"#);
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("bad sig");
    assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
}

#[test]
fn rejects_abi_import_with_wrong_signature() {
    let bytes = wasm(
        r#"(module
            (import "loadbench" "branch_skip" (func (param i32) (result i32)))
            (func (export "before_request") (result i32) i32.const 0))"#,
    );
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("bad sig");
    assert!(matches!(err, WasmHookError::ForbiddenImport(_)), "{err:?}");
}

#[test]
fn requires_memory_export_for_pointer_imports() {
    let bytes = wasm(
        r#"(module
            (import "loadbench" "req_set_body" (func (param i32 i32) (result i32)))
            (func (export "before_request") (result i32) i32.const 0))"#,
    );
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("no memory");
    assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");
}

#[test]
fn rejects_start_function() {
    let bytes = wasm(
        r#"(module
            (func $s)
            (start $s)
            (func (export "before_request") (result i32) i32.const 0))"#,
    );
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("start fn");
    assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");
}

/// Fuzz regression (#161): a function body with an opcode after its final `end`
/// (`i32.const 0; end; nop`) is invalid Wasm. wasmi's translator hit a debug assertion on
/// it; `compile` now validates first and must return `Compile`, never panic.
#[test]
fn rejects_trailing_opcode_after_final_end_without_panicking() {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    // type section: one type `() -> i32`
    bytes.extend_from_slice(&[0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
    // function section: one function of type 0
    bytes.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // export section: `before_request` = func 0
    bytes.extend_from_slice(&[0x07, 0x12, 0x01, 0x0e]);
    bytes.extend_from_slice(b"before_request");
    bytes.extend_from_slice(&[0x00, 0x00]);
    // code section: body = no locals; i32.const 0; end; nop
    bytes.extend_from_slice(&[0x0a, 0x07, 0x01, 0x05, 0x00, 0x41, 0x00, 0x0b, 0x01]);

    let outcome = std::panic::catch_unwind(|| {
        WasmHook::compile(&bytes, WasmHookConfig::default()).map(|_| ())
    });
    let err = outcome
        .expect("compile must not panic on invalid modules")
        .expect_err("trailing opcode after the final `end` is invalid");
    assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");

    // The same module without the trailing `nop` is valid (the fixture itself is sound).
    let mut valid = bytes.clone();
    valid.pop();
    let code_section = valid.len() - 8;
    valid[code_section + 1] = 0x06; // section size
    valid[code_section + 3] = 0x04; // body size
    WasmHook::compile(&valid, WasmHookConfig::default()).expect("valid module compiles");
}

#[test]
fn nonzero_return_is_invalid_branch() {
    let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 7))"#);
    let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("reserved");
    assert!(matches!(err, WasmHookError::InvalidBranch(_)), "{err:?}");
}

#[test]
fn missing_hook_kind_is_a_noop_continue() {
    let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
    let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
    assert!(hook.has_before_request());
    assert!(!hook.has_after_response());
    let action = hook
        .run_after_response(&mut HookResponse::default())
        .expect("noop");
    assert_eq!(action, BranchAction::Continue);
}

#[test]
fn resp_status_unavailable_in_before_request() {
    let bytes = wasm(
        r#"(module
            (import "loadbench" "resp_status" (func $status (result i32)))
            (func (export "before_request") (result i32)
                call $status
                i32.const -4
                i32.ne
                if unreachable end
                i32.const 0))"#,
    );
    let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
    hook.run_before_request(&mut HookRequest::default())
        .expect("resp_status must return -4 in before_request");
}

#[test]
fn failed_invocation_preserves_mutations_like_rhai() {
    let bytes = wasm(
        r#"(module
            (import "loadbench" "req_set_body" (func $set_body (param i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "mutated")
            (func (export "before_request") (result i32)
                (drop (call $set_body (i32.const 0) (i32.const 7)))
                unreachable))"#,
    );
    let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
    let mut req = HookRequest {
        body: "original".into(),
        ..Default::default()
    };
    let err = hook.run_before_request(&mut req).expect_err("trap");
    assert!(matches!(err, WasmHookError::Trap(_)), "{err:?}");
    assert_eq!(req.body, "mutated");
}

#[test]
fn debug_does_not_dump_module_bytes() {
    let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
    let hook = WasmHook::compile(&bytes, WasmHookConfig::default()).expect("compile");
    let dbg = format!("{hook:?}");
    assert!(dbg.contains("module_size"));
    assert!(!dbg.contains("[0, 97, 115, 109"));
}

#[test]
fn decode_inline_round_trips_and_rejects_garbage() {
    let bytes = wasm(r#"(module (func (export "before_request") (result i32) i32.const 0))"#);
    let encoded = BASE64_STANDARD.encode(&bytes);
    let wrapped = format!("{}\n{}", &encoded[..10], &encoded[10..]);
    assert_eq!(WasmHook::decode_inline(&wrapped).expect("decode"), bytes);
    assert!(matches!(
        WasmHook::decode_inline("not base64!!"),
        Err(WasmHookError::InvalidInline(_))
    ));
}

#[test]
fn config_clamps_structural_limits() {
    let cfg = WasmHookConfig {
        max_fuel: 1,
        max_memory_bytes: usize::MAX,
        max_call_depth: 10_000,
    };
    assert_eq!(cfg.effective_memory_bytes(), MAX_WASM_MEMORY_BYTES);
    assert_eq!(cfg.effective_call_depth(), MAX_WASM_CALL_DEPTH);
    assert_eq!(WasmHookConfig::with_max_fuel(42).max_fuel, 42);
    assert_eq!(WasmHookConfig::default().max_fuel, DEFAULT_MAX_OPERATIONS);
}

#[test]
fn hook_is_send_sync_clone() {
    fn assert_traits<T: Send + Sync + Clone + 'static>() {}
    assert_traits::<WasmHook>();
}
