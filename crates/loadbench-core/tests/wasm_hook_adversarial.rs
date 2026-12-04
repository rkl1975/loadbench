//! M9 #156: adversarial inputs for the sandboxed WASM hook runtime (ABI v1). Every case must
//! come back as a deterministic `Err` (or an error code to the guest), never a panic, hang or
//! process abort.
#![cfg(feature = "wasm-hooks")]

use std::time::{Duration, Instant};

use loadbench_core::scripting::{
    BranchAction, HookRequest, HookResponse, WasmHook, WasmHookConfig, WasmHookError,
};

const IMPORTS: &str = r#"
    (import "loadbench" "req_get_header" (func $req_get_header (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "req_set_header" (func $req_set_header (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "remove_header" (func $remove_header (param i32 i32) (result i32)))
    (import "loadbench" "req_set_body" (func $req_set_body (param i32 i32) (result i32)))
    (import "loadbench" "get_var" (func $get_var (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "set_var" (func $set_var (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "hmac_sha256_hex" (func $hmac (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "loadbench" "sha256_hex" (func $sha (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "base64_encode" (func $b64 (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "branch_jump" (func $jump (param i32 i32) (result i32)))
    (import "loadbench" "branch_abort" (func $abort (param i32 i32) (result i32)))
"#;

fn compile_src(src: &str, cfg: WasmHookConfig) -> Result<WasmHook, WasmHookError> {
    WasmHook::compile(&wat::parse_str(src).expect("valid wat fixture"), cfg)
}

#[test]
fn start_function_is_rejected() {
    let err = compile_src(
        r#"(module
            (func $s (loop $l (br $l)))
            (start $s)
            (func (export "before_request") (result i32) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect_err("start function must be rejected at load, not run");
    assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");
}

#[test]
fn non_loadbench_imports_are_rejected() {
    for import in [
        r#"(import "env" "memory" (memory 1))"#,
        r#"(import "env" "abort" (func))"#,
        r#"(import "wasi_snapshot_preview1" "proc_exit" (func (param i32)))"#,
        r#"(import "loadbench_v2" "req_set_body" (func (param i32 i32) (result i32)))"#,
        r#"(import "loadbench" "req_set_body" (global i32))"#,
    ] {
        let err = compile_src(
            &format!(
                r#"(module {import} (func (export "before_request") (result i32) i32.const 0))"#
            ),
            WasmHookConfig::default(),
        )
        .expect_err(import);
        assert!(
            matches!(err, WasmHookError::ForbiddenImport(_)),
            "{import}: {err:?}"
        );
    }
}

#[test]
fn infinite_loop_with_default_fuel_terminates_in_bounded_time() {
    let hook = compile_src(
        r#"(module (func (export "before_request") (result i32) (loop $l (br $l)) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect("compile");
    let started = Instant::now();
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("fuel");
    assert!(
        matches!(err, WasmHookError::FuelExhausted { .. }),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "fuel exhaustion took {:?}",
        started.elapsed()
    );
}

#[test]
fn nested_loop_and_br_table_spin_exhausts_fuel() {
    let hook = compile_src(
        r#"(module (func (export "before_request") (result i32)
            (loop $outer
              (loop $inner
                (br_table $inner $outer (i32.const 1))))
            i32.const 0))"#,
        WasmHookConfig::with_max_fuel(10_000),
    )
    .expect("compile");
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("fuel");
    assert_eq!(err, WasmHookError::FuelExhausted { limit: 10_000 });
}

#[test]
fn memory_bomb_returns_error_not_abort() {
    let hook = compile_src(
        r#"(module
            (memory (export "memory") 1)
            (func (export "before_request") (result i32)
                (if (i32.eq (memory.grow (i32.const 65535)) (i32.const -1)) (then unreachable))
                i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect("compile");
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("oom");
    assert_eq!(err, WasmHookError::MemoryLimitExceeded);
}

#[test]
fn host_functions_reject_hostile_pointers_without_trapping() {
    // Every (ptr, len) pair is invalid for a 1-page memory (65536 bytes); each host call must
    // return a negative error code, which the guest checks, so the run itself succeeds.
    let hostile: &[(i64, i64)] = &[
        (-1, 1),
        (0x7fff_ffff, 0x7fff_ffff),
        (65_535, 2),
        (65_536, 1),
        (0, -1),
        (-1, -1),
    ];
    for &(ptr, len) in hostile {
        let src = format!(
            r#"(module {IMPORTS}
                (memory (export "memory") 1)
                (func $bad (param i32) (result i32) (i32.ge_s (local.get 0) (i32.const 0)))
                (func (export "before_request") (result i32)
                    (if (call $bad (call $req_get_header (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 16))) (then unreachable))
                    (if (call $bad (call $req_set_header (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 1))) (then unreachable))
                    (if (call $bad (call $remove_header (i32.const {ptr}) (i32.const {len}))) (then unreachable))
                    (if (call $bad (call $req_set_body (i32.const {ptr}) (i32.const {len}))) (then unreachable))
                    (if (call $bad (call $get_var (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 16))) (then unreachable))
                    (if (call $bad (call $set_var (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 1))) (then unreachable))
                    (if (call $bad (call $sha (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 64))) (then unreachable))
                    (if (call $bad (call $b64 (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 64))) (then unreachable))
                    (if (call $bad (call $hmac (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 64))) (then unreachable))
                    i32.const 0))"#
        );
        let hook = compile_src(&src, WasmHookConfig::with_max_fuel(100_000)).expect("compile");
        let mut req = HookRequest::default();
        hook.run_before_request(&mut req)
            .unwrap_or_else(|e| panic!("ptr={ptr} len={len}: {e:?}"));
        assert!(
            req.headers.is_empty(),
            "ptr={ptr} len={len} mutated headers"
        );
        assert!(req.body.is_empty(), "ptr={ptr} len={len} mutated body");
    }
}

#[test]
fn branch_directives_with_hostile_pointers_do_not_set_an_action() {
    for call in [
        "(call $jump (i32.const -1) (i32.const 8))",
        "(call $abort (i32.const 65535) (i32.const 100))",
        "(call $abort (i32.const 0) (i32.const -4))",
    ] {
        let src = format!(
            r#"(module {IMPORTS}
                (memory (export "memory") 1)
                (func $bad (param i32) (result i32) (i32.ge_s (local.get 0) (i32.const 0)))
                (func (export "after_response") (result i32)
                    (if (call $bad {call}) (then unreachable))
                    i32.const 0))"#
        );
        let hook = compile_src(&src, WasmHookConfig::default()).expect("compile");
        let action = hook
            .run_after_response(&mut HookResponse::default())
            .unwrap_or_else(|e| panic!("{call}: {e:?}"));
        assert_eq!(action, BranchAction::Continue, "{call}");
    }
}

#[test]
fn missing_or_mistyped_exports_are_errors() {
    let err = compile_src(
        r#"(module (memory (export "memory") 1) (func (export "other") (result i32) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect_err("no hook export");
    assert!(matches!(err, WasmHookError::MissingExport(_)), "{err:?}");

    // Wrong signature: rejected at load or at first run, never executed as-is.
    match compile_src(
        r#"(module (func (export "before_request") (param i32) (result i64) i64.const 0))"#,
        WasmHookConfig::default(),
    ) {
        Err(_) => {}
        Ok(hook) => {
            hook.run_before_request(&mut HookRequest::default())
                .expect_err("wrong-signature export must not run");
        }
    }
}

#[test]
fn guest_trap_is_reported_and_hook_stays_usable() {
    let hook = compile_src(
        r#"(module (func (export "before_request") (result i32) unreachable))"#,
        WasmHookConfig::default(),
    )
    .expect("compile");
    for _ in 0..3 {
        let err = hook
            .run_before_request(&mut HookRequest::default())
            .expect_err("trap");
        assert!(matches!(err, WasmHookError::Trap(_)), "{err:?}");
    }
}

#[test]
fn garbage_bytes_are_rejected_not_panicked() {
    for bytes in [
        &b""[..],
        &b"\0asm"[..],
        &b"\0asm\x01\0\0\0\xff\xff\xff\xff\xff"[..],
        &b"not wasm at all"[..],
    ] {
        let err = WasmHook::compile(bytes, WasmHookConfig::default()).expect_err("garbage");
        assert!(matches!(err, WasmHookError::Compile(_)), "{err:?}");
    }
}
