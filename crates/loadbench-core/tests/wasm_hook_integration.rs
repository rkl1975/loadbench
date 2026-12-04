//! Integration tests for the sandboxed `wasmi` hook runtime (ABI v1, ADR-0015, #154/#156).
#![cfg(feature = "wasm-hooks")]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use loadbench_core::scripting::{
    BranchAction, HookRequest, HookResponse, MAX_BRANCH_CALLS, MAX_WASM_INLINE_BYTES,
    MAX_WASM_MODULE_BYTES, WasmHook, WasmHookConfig, WasmHookError, base64_encode,
    hmac_sha256_base64, hmac_sha256_hex, sha256_hex,
};

/// Common prelude: all ABI v1 imports plus a 1-page exported memory.
const PRELUDE: &str = r#"
    (import "loadbench" "req_get_header" (func $req_get_header (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "req_set_header" (func $req_set_header (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "remove_header" (func $remove_header (param i32 i32) (result i32)))
    (import "loadbench" "req_set_body" (func $req_set_body (param i32 i32) (result i32)))
    (import "loadbench" "resp_status" (func $resp_status (result i32)))
    (import "loadbench" "resp_get_header" (func $resp_get_header (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "get_var" (func $get_var (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "set_var" (func $set_var (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "hmac_sha256_hex" (func $hmac_sha256_hex (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "loadbench" "hmac_sha256_base64" (func $hmac_sha256_base64 (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "loadbench" "sha256_hex" (func $sha256_hex (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "base64_encode" (func $base64_encode (param i32 i32 i32 i32) (result i32)))
    (import "loadbench" "unix_timestamp_ms" (func $unix_timestamp_ms (result i64)))
    (import "loadbench" "branch_skip" (func $branch_skip (result i32)))
    (import "loadbench" "branch_jump" (func $branch_jump (param i32 i32) (result i32)))
    (import "loadbench" "branch_abort" (func $branch_abort (param i32 i32) (result i32)))
"#;

fn module(body: &str) -> Vec<u8> {
    wat::parse_str(format!("(module {PRELUDE} {body})")).expect("valid wat fixture")
}

fn compile(body: &str) -> WasmHook {
    WasmHook::compile(&module(body), WasmHookConfig::default()).expect("compile hook")
}

fn compile_raw(src: &str, cfg: WasmHookConfig) -> Result<WasmHook, WasmHookError> {
    WasmHook::compile(&wat::parse_str(src).expect("valid wat fixture"), cfg)
}

#[test]
fn header_get_set_remove_round_trip() {
    // Copies `x-in` into `x-out`, removes `x-drop`, and records lengths in vars.
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "x-in")
        (data (i32.const 16) "x-out")
        (data (i32.const 32) "x-drop")
        (data (i32.const 48) "x-missing")
        (func (export "before_request") (result i32)
            (local $n i32)
            ;; too-small buffer: nothing written, required length returned
            (if (i32.ne (call $req_get_header (i32.const 0) (i32.const 4) (i32.const 256) (i32.const 2)) (i32.const 5))
                (then unreachable))
            (local.set $n (call $req_get_header (i32.const 0) (i32.const 4) (i32.const 256) (i32.const 64)))
            (if (i32.ne (local.get $n) (i32.const 5)) (then unreachable))
            (if (i32.ne (call $req_set_header (i32.const 16) (i32.const 5) (i32.const 256) (local.get $n)) (i32.const 0))
                (then unreachable))
            (if (i32.ne (call $remove_header (i32.const 32) (i32.const 6)) (i32.const 0))
                (then unreachable))
            (if (i32.ne (call $remove_header (i32.const 32) (i32.const 6)) (i32.const -1))
                (then unreachable))
            (if (i32.ne (call $req_get_header (i32.const 48) (i32.const 9) (i32.const 256) (i32.const 64)) (i32.const -1))
                (then unreachable))
            ;; resp_get_header is not available in before_request
            (if (i32.ne (call $resp_get_header (i32.const 0) (i32.const 4) (i32.const 256) (i32.const 64)) (i32.const -4))
                (then unreachable))
            i32.const 0)
        "#,
    );
    let mut req = HookRequest {
        method: "GET".into(),
        path: "/".into(),
        headers: BTreeMap::from([
            ("X-In".to_string(), "hello".to_string()),
            ("X-Drop".to_string(), "bye".to_string()),
        ]),
        ..Default::default()
    };
    let action = hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(action, BranchAction::Continue);
    assert_eq!(req.headers.get("x-out").map(String::as_str), Some("hello"));
    assert!(!req.headers.contains_key("X-Drop"));
    assert_eq!(req.headers.get("X-In").map(String::as_str), Some("hello"));
}

#[test]
fn set_header_replaces_case_insensitively() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "authorization")
        (data (i32.const 32) "Bearer new")
        (func (export "before_request") (result i32)
            (drop (call $req_set_header (i32.const 0) (i32.const 13) (i32.const 32) (i32.const 10)))
            i32.const 0)
        "#,
    );
    let mut req = HookRequest {
        headers: BTreeMap::from([("Authorization".to_string(), "Bearer old".to_string())]),
        ..Default::default()
    };
    hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(req.headers.len(), 1);
    assert_eq!(
        req.headers.get("authorization").map(String::as_str),
        Some("Bearer new")
    );
}

#[test]
fn crlf_header_value_and_name_rejected() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "x-evil")
        (data (i32.const 16) "a\0d\0aInjected: 1")
        (data (i32.const 48) "x-a\0d\0ab")
        (data (i32.const 64) "ok")
        (func (export "before_request") (result i32)
            (if (i32.ne (call $req_set_header (i32.const 0) (i32.const 6) (i32.const 16) (i32.const 14)) (i32.const -2))
                (then unreachable))
            (if (i32.ne (call $req_set_header (i32.const 48) (i32.const 6) (i32.const 64) (i32.const 2)) (i32.const -2))
                (then unreachable))
            i32.const 0)
        "#,
    );
    let mut req = HookRequest::default();
    hook.run_before_request(&mut req).expect("run hook");
    assert!(req.headers.is_empty(), "{:?}", req.headers);
}

#[test]
fn oversized_and_out_of_bounds_inputs_return_error_codes() {
    let hook = compile(
        r#"
        (memory (export "memory") 2)
        (data (i32.const 0) "x-a")
        (func (export "before_request") (result i32)
            ;; value > 64 KiB -> -3
            (if (i32.ne (call $req_set_header (i32.const 0) (i32.const 3) (i32.const 0) (i32.const 65537)) (i32.const -3))
                (then unreachable))
            ;; negative length -> -2
            (if (i32.ne (call $req_set_body (i32.const 0) (i32.const -1)) (i32.const -2))
                (then unreachable))
            ;; out-of-bounds pointer -> -2
            (if (i32.ne (call $req_set_body (i32.const 131070) (i32.const 10)) (i32.const -2))
                (then unreachable))
            ;; out-of-bounds output buffer -> -2
            (if (i32.ne (call $sha256_hex (i32.const 0) (i32.const 3) (i32.const 131070) (i32.const 64)) (i32.const -2))
                (then unreachable))
            i32.const 0)
        "#,
    );
    hook.run_before_request(&mut HookRequest::default())
        .expect("error codes, not traps");
}

#[test]
fn set_body_replaces_request_body() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "{\"signed\":true}")
        (func (export "before_request") (result i32)
            (call $req_set_body (i32.const 0) (i32.const 15)))
        "#,
    );
    let mut req = HookRequest {
        body: "old".into(),
        ..Default::default()
    };
    hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(req.body, r#"{"signed":true}"#);
}

#[test]
fn get_and_set_var_in_both_hook_kinds() {
    let body = r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "token")
        (data (i32.const 16) "copy")
        (data (i32.const 32) "nope")
        (func $copy (result i32)
            (local $n i32)
            (if (i32.ne (call $get_var (i32.const 32) (i32.const 4) (i32.const 256) (i32.const 64)) (i32.const -1))
                (then unreachable))
            (local.set $n (call $get_var (i32.const 0) (i32.const 5) (i32.const 256) (i32.const 64)))
            (if (i32.lt_s (local.get $n) (i32.const 0)) (then unreachable))
            (call $set_var (i32.const 16) (i32.const 4) (i32.const 256) (local.get $n)))
        (func (export "before_request") (result i32) (call $copy))
        (func (export "after_response") (result i32) (call $copy))
    "#;
    let hook = compile(body);

    let mut req = HookRequest {
        vars: BTreeMap::from([("token".to_string(), "abc123".to_string())]),
        ..Default::default()
    };
    hook.run_before_request(&mut req).expect("before_request");
    assert_eq!(req.vars.get("copy").map(String::as_str), Some("abc123"));

    let mut resp = HookResponse {
        status: 200,
        vars: BTreeMap::from([("token".to_string(), "xyz".to_string())]),
        ..Default::default()
    };
    hook.run_after_response(&mut resp).expect("after_response");
    assert_eq!(resp.vars.get("copy").map(String::as_str), Some("xyz"));
}

#[test]
fn resp_status_and_header_in_after_response() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "x-request-id")
        (data (i32.const 16) "rid")
        (data (i32.const 32) "status")
        (data (i32.const 48) "404")
        (func (export "after_response") (result i32)
            (local $n i32)
            (local.set $n (call $resp_get_header (i32.const 0) (i32.const 12) (i32.const 256) (i32.const 64)))
            (drop (call $set_var (i32.const 16) (i32.const 3) (i32.const 256) (local.get $n)))
            ;; request-only functions are unavailable
            (if (i32.ne (call $req_set_body (i32.const 0) (i32.const 1)) (i32.const -4)) (then unreachable))
            (if (i32.ne (call $req_get_header (i32.const 0) (i32.const 12) (i32.const 256) (i32.const 64)) (i32.const -4))
                (then unreachable))
            (if (i32.eq (call $resp_status) (i32.const 404))
                (then (drop (call $set_var (i32.const 32) (i32.const 6) (i32.const 48) (i32.const 3)))))
            i32.const 0)
        "#,
    );
    let mut resp = HookResponse {
        status: 404,
        headers: BTreeMap::from([("X-Request-Id".to_string(), "r-42".to_string())]),
        ..Default::default()
    };
    hook.run_after_response(&mut resp).expect("run hook");
    assert_eq!(resp.vars.get("rid").map(String::as_str), Some("r-42"));
    assert_eq!(resp.vars.get("status").map(String::as_str), Some("404"));
}

fn branch_hook(call: &str) -> WasmHook {
    compile(&format!(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "checkout")
        (data (i32.const 16) "rate limited")
        (func (export "after_response") (result i32)
            {call}
            i32.const 0)
        "#
    ))
}

#[test]
fn branch_skip_jump_abort() {
    let mut resp = HookResponse::default();
    assert_eq!(
        branch_hook("(drop (call $branch_skip))")
            .run_after_response(&mut resp)
            .expect("skip"),
        BranchAction::SkipStep
    );
    assert_eq!(
        branch_hook("(drop (call $branch_jump (i32.const 0) (i32.const 8)))")
            .run_after_response(&mut resp)
            .expect("jump"),
        BranchAction::JumpToStep("checkout".into())
    );
    assert_eq!(
        branch_hook("(drop (call $branch_abort (i32.const 16) (i32.const 12)))")
            .run_after_response(&mut resp)
            .expect("abort"),
        BranchAction::AbortIteration("rate limited".into())
    );
    // Last directive wins.
    assert_eq!(
        branch_hook(
            "(drop (call $branch_skip)) (drop (call $branch_jump (i32.const 0) (i32.const 8)))"
        )
        .run_after_response(&mut resp)
        .expect("last wins"),
        BranchAction::JumpToStep("checkout".into())
    );
}

#[test]
fn too_many_branch_calls_fail_invocation() {
    let hook = compile(&format!(
        r#"
        (memory (export "memory") 1)
        (func (export "before_request") (result i32)
            (local $i i32)
            (block $done
                (loop $again
                    (br_if $done (i32.ge_u (local.get $i) (i32.const {limit})))
                    (if (i32.ne (call $branch_skip) (i32.const 0)) (then unreachable))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br $again)))
            ;; the 65th call returns -5
            (if (i32.ne (call $branch_skip) (i32.const -5)) (then unreachable))
            i32.const 0)
        "#,
        limit = MAX_BRANCH_CALLS
    ));
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("branch cap");
    assert!(matches!(err, WasmHookError::InvalidBranch(_)), "{err:?}");
}

/// Escape arbitrary bytes as a WAT string body (`\\hh` per byte).
fn wat_escape(s: &str) -> String {
    s.bytes().map(|b| format!("\\{b:02x}")).collect()
}

/// Store each crypto helper's output for (`key`, `msg`) into a request var.
fn crypto_hook(key: &str, msg: &str) -> WasmHook {
    compile(&format!(
        r#"
        (memory (export "memory") 1)
        (data (i32.const 0) "{key_esc}")
        (data (i32.const 1024) "{msg_esc}")
        (data (i32.const 4000) "hmac_hex")
        (data (i32.const 4016) "hmac_b64")
        (data (i32.const 4032) "sha")
        (data (i32.const 4048) "b64")
        (func $store (param $name i32) (param $name_len i32) (param $n i32)
            (if (i32.lt_s (local.get $n) (i32.const 0)) (then unreachable))
            (drop (call $set_var (local.get $name) (local.get $name_len) (i32.const 8192) (local.get $n))))
        (func (export "before_request") (result i32)
            (call $store (i32.const 4000) (i32.const 8)
                (call $hmac_sha256_hex (i32.const 0) (i32.const {kl}) (i32.const 1024) (i32.const {ml}) (i32.const 8192) (i32.const 4096)))
            (call $store (i32.const 4016) (i32.const 8)
                (call $hmac_sha256_base64 (i32.const 0) (i32.const {kl}) (i32.const 1024) (i32.const {ml}) (i32.const 8192) (i32.const 4096)))
            (call $store (i32.const 4032) (i32.const 3)
                (call $sha256_hex (i32.const 1024) (i32.const {ml}) (i32.const 8192) (i32.const 4096)))
            (call $store (i32.const 4048) (i32.const 3)
                (call $base64_encode (i32.const 1024) (i32.const {ml}) (i32.const 8192) (i32.const 4096)))
            i32.const 0)
        "#,
        key_esc = wat_escape(key),
        msg_esc = wat_escape(msg),
        kl = key.len(),
        ml = msg.len(),
    ))
}

#[test]
fn crypto_helpers_match_common_known_answers() {
    let key = "test-secret-not-real";
    let msg = "GET\n/v1/orders\n1700000000000";
    let hook = crypto_hook(key, msg);
    let mut req = HookRequest::default();
    hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(req.vars["hmac_hex"], hmac_sha256_hex(key, msg));
    assert_eq!(req.vars["hmac_b64"], hmac_sha256_base64(key, msg));
    assert_eq!(req.vars["sha"], sha256_hex(msg));
    assert_eq!(req.vars["b64"], base64_encode(msg));

    // RFC 4231 test case 2 and the well-known SHA-256("abc") vector.
    let hook = crypto_hook("Jefe", "what do ya want for nothing?");
    let mut req = HookRequest::default();
    hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(
        req.vars["hmac_hex"],
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let hook = crypto_hook("k", "abc");
    let mut req = HookRequest::default();
    hook.run_before_request(&mut req).expect("run hook");
    assert_eq!(
        req.vars["sha"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(req.vars["b64"], "YWJj");
}

#[test]
fn unix_timestamp_is_available() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (func (export "before_request") (result i32)
            (if (i64.lt_s (call $unix_timestamp_ms) (i64.const 1600000000000)) (then unreachable))
            i32.const 0)
        "#,
    );
    hook.run_before_request(&mut HookRequest::default())
        .expect("timestamp");
}

#[test]
fn infinite_loop_exhausts_fuel_deterministically() {
    let hook = compile_raw(
        r#"(module (func (export "before_request") (result i32) (loop $l (br $l)) i32.const 0))"#,
        WasmHookConfig::with_max_fuel(5_000),
    )
    .expect("compile");
    for _ in 0..3 {
        let err = hook
            .run_before_request(&mut HookRequest::default())
            .expect_err("infinite loop");
        assert_eq!(err, WasmHookError::FuelExhausted { limit: 5_000 });
    }
}

#[test]
fn host_fuel_exhaustion_on_large_hash() {
    // 60 KiB input costs 1 + 960 fuel in the host call alone.
    let src = format!(
        r#"(module {PRELUDE}
            (memory (export "memory") 2)
            (func (export "before_request") (result i32)
                (drop (call $sha256_hex (i32.const 0) (i32.const 61440) (i32.const 65536) (i32.const 64)))
                i32.const 0))"#
    );
    let small = compile_raw(&src, WasmHookConfig::with_max_fuel(500)).expect("compile");
    let err = small
        .run_before_request(&mut HookRequest::default())
        .expect_err("host fuel");
    assert_eq!(err, WasmHookError::FuelExhausted { limit: 500 });

    let large = compile_raw(&src, WasmHookConfig::with_max_fuel(10_000)).expect("compile");
    large
        .run_before_request(&mut HookRequest::default())
        .expect("enough fuel");
}

#[test]
fn memory_growth_beyond_16_mib_fails_deterministically() {
    // Start at 1 page and request 256 more pages (> 16 MiB total): grow returns -1,
    // which the guest turns into a trap. The limiter records the denial.
    let hook = compile_raw(
        r#"(module
            (memory (export "memory") 1)
            (func (export "before_request") (result i32)
                (if (i32.eq (memory.grow (i32.const 256)) (i32.const -1)) (then unreachable))
                i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect("compile");
    for _ in 0..2 {
        let err = hook
            .run_before_request(&mut HookRequest::default())
            .expect_err("grow beyond cap");
        assert_eq!(err, WasmHookError::MemoryLimitExceeded);
    }

    // Growing within the cap works.
    let ok = compile_raw(
        r#"(module
            (memory (export "memory") 1)
            (func (export "before_request") (result i32)
                (if (i32.eq (memory.grow (i32.const 16)) (i32.const -1)) (then unreachable))
                i32.const 0))"#,
        WasmHookConfig::with_max_fuel(1_000_000),
    )
    .expect("compile");
    ok.run_before_request(&mut HookRequest::default())
        .expect("grow within cap");

    // An initial memory above the cap is rejected at load time.
    let err = compile_raw(
        r#"(module (memory 257) (func (export "before_request") (result i32) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect_err("initial memory too large");
    assert_eq!(err, WasmHookError::MemoryLimitExceeded);
}

#[test]
fn table_bomb_rejected() {
    let err = compile_raw(
        r#"(module (table 5000 funcref) (func (export "before_request") (result i32) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect_err("large table");
    assert!(
        matches!(err, WasmHookError::Compile(ref m) if m.contains("table")),
        "{err:?}"
    );

    let hook = compile_raw(
        r#"(module
            (table $t 1 funcref)
            (func (export "before_request") (result i32)
                (if (i32.eq (table.grow $t (ref.null func) (i32.const 2000)) (i32.const -1))
                    (then unreachable))
                i32.const 0))"#,
        WasmHookConfig::with_max_fuel(1_000_000),
    )
    .expect("compile");
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("table.grow beyond cap");
    assert!(
        matches!(err, WasmHookError::Trap(ref m) if m.contains("table")),
        "{err:?}"
    );
}

#[test]
fn deep_recursion_traps_without_panicking() {
    let hook = compile_raw(
        r#"(module
            (func $rec (param $n i32) (result i32)
                (if (result i32) (i32.eqz (local.get $n))
                    (then (i32.const 0))
                    (else (call $rec (i32.sub (local.get $n) (i32.const 1))))))
            (func (export "before_request") (result i32) (call $rec (i32.const 100))))"#,
        WasmHookConfig::with_max_fuel(1_000_000),
    )
    .expect("compile");
    let err = hook
        .run_before_request(&mut HookRequest::default())
        .expect_err("recursion depth");
    assert!(matches!(err, WasmHookError::Trap(_)), "{err:?}");

    // Shallow recursion within the limit succeeds.
    let shallow = compile_raw(
        r#"(module
            (func $rec (param $n i32) (result i32)
                (if (result i32) (i32.eqz (local.get $n))
                    (then (i32.const 0))
                    (else (call $rec (i32.sub (local.get $n) (i32.const 1))))))
            (func (export "before_request") (result i32) (call $rec (i32.const 10))))"#,
        WasmHookConfig::with_max_fuel(1_000_000),
    )
    .expect("compile");
    shallow
        .run_before_request(&mut HookRequest::default())
        .expect("shallow recursion");
}

#[test]
fn oversized_module_rejected() {
    let bytes = vec![0u8; MAX_WASM_MODULE_BYTES + 1];
    let err = WasmHook::compile(&bytes, WasmHookConfig::default()).expect_err("too large");
    assert_eq!(
        err,
        WasmHookError::ModuleTooLarge {
            size: MAX_WASM_MODULE_BYTES + 1,
            limit: MAX_WASM_MODULE_BYTES,
        }
    );
}

#[test]
fn wasi_import_forbidden() {
    let err = compile_raw(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "before_request") (result i32) i32.const 0))"#,
        WasmHookConfig::default(),
    )
    .expect_err("wasi");
    assert!(matches!(err, WasmHookError::ForbiddenImport(_)), "{err:?}");
}

#[test]
fn unknown_loadbench_import_forbidden() {
    for import in [
        r#"(import "loadbench" "random_u64" (func (result i64)))"#,
        r#"(import "loadbench" "memory" (memory 1))"#,
    ] {
        let err = compile_raw(
            &format!(
                r#"(module {import} (func (export "before_request") (result i32) i32.const 0))"#
            ),
            WasmHookConfig::default(),
        )
        .expect_err("unknown import");
        assert!(matches!(err, WasmHookError::ForbiddenImport(_)), "{err:?}");
    }
}

#[test]
fn inline_module_size_capped() {
    let too_big = BASE64_STANDARD.encode(vec![0u8; MAX_WASM_INLINE_BYTES + 1]);
    let err = WasmHook::decode_inline(&too_big).expect_err("inline too big");
    assert!(matches!(err, WasmHookError::InvalidInline(_)), "{err:?}");

    let bytes =
        wat::parse_str(r#"(module (func (export "before_request") (result i32) i32.const 0))"#)
            .expect("wat");
    let decoded = WasmHook::decode_inline(&BASE64_STANDARD.encode(&bytes)).expect("decode");
    WasmHook::compile(&decoded, WasmHookConfig::default()).expect("compile inline");
}

#[test]
fn no_state_leaks_between_invocations() {
    // A mutable global counter and a memory cell are incremented each call; with a fresh
    // instance per invocation both always start from their initial values.
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (global $counter (mut i32) (i32.const 0))
        (func (export "before_request") (result i32)
            (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
            (i32.store (i32.const 0) (i32.add (i32.load (i32.const 0)) (i32.const 1)))
            (if (i32.ne (global.get $counter) (i32.const 1)) (then unreachable))
            (if (i32.ne (i32.load (i32.const 0)) (i32.const 1)) (then unreachable))
            i32.const 0)
        "#,
    );
    for _ in 0..3 {
        hook.run_before_request(&mut HookRequest::default())
            .expect("fresh state each call");
    }
}

#[test]
fn hook_is_shareable_across_threads() {
    let hook = compile(
        r#"
        (memory (export "memory") 1)
        (func (export "before_request") (result i32) (drop (call $branch_skip)) i32.const 0)
        "#,
    );
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let hook = hook.clone();
            std::thread::spawn(move || hook.run_before_request(&mut HookRequest::default()))
        })
        .collect();
    for handle in handles {
        assert_eq!(
            handle.join().expect("thread").expect("run"),
            BranchAction::SkipStep
        );
    }
}
