//! M9 #156: adversarial MCP checks around WASM hooks. `--allow-wasm` must not open a Rhai
//! back door, hybrid hook values must be rejected, and `wasm_path` is confined to the jail
//! (outside-workspace, symlink escape and oversized modules).
#![cfg(feature = "wasm-hooks")]

use std::path::PathBuf;

use loadbench_core::config::ConfigError;
use loadbench_core::engine::RunnerOptions;
use loadbench_core::scripting::base64_encode_bytes;
use loadbench_mcp::sandbox::{MAX_JAILED_WASM_BYTES, McpSandbox, McpSandboxConfig, SandboxError};

/// `(module (func (export "before_request") (result i32) i32.const 0))`
const OK_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, 0x03,
    0x02, 0x01, 0x00, 0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'r', b'e',
    b'q', b'u', b'e', b's', b't', 0x00, 0x00, 0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b,
];

struct Dirs {
    root: PathBuf,
    workspace: PathBuf,
    outside: PathBuf,
}

impl Dirs {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "lb-mcp-bypass-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let workspace = root.join("ws");
        let outside = root.join("outside");
        std::fs::create_dir_all(workspace.join("hooks")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(workspace.join("hooks/ok.wasm"), OK_MODULE).unwrap();
        std::fs::write(outside.join("evil.wasm"), OK_MODULE).unwrap();
        std::fs::write(workspace.join("hooks/h.rhai"), "\"continue\"").unwrap();
        Self {
            root,
            workspace,
            outside,
        }
    }

    fn sandbox(&self, allow_rhai: bool, allow_wasm: bool) -> McpSandbox {
        McpSandbox::new(McpSandboxConfig {
            workspace_root: self.workspace.clone(),
            allow_rhai,
            allow_wasm,
            ..Default::default()
        })
        .unwrap()
    }

    fn preload(&self, sandbox: &McpSandbox, hook: &str) -> Result<(), SandboxError> {
        let validated = sandbox.validate_spec_yaml(&spec(hook), false)?;
        let spec_obj = validated.validated.spec.clone().expect("materialized spec");
        let mut options = RunnerOptions::default();
        sandbox.attach_jailed_wasm_modules(&spec_obj, &mut options)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn spec(hook: &str) -> String {
    format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
hooks:
  before_request:
{hook}
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#
    )
}

#[test]
fn hybrid_hook_values_are_rejected_even_with_both_runtimes_allowed() {
    let dirs = Dirs::new("hybrid");
    let sandbox = dirs.sandbox(true, true);
    for hook in [
        "    script: \"\\\"continue\\\"\"\n    wasm_path: \"hooks/ok.wasm\"",
        "    path: \"hooks/h.rhai\"\n    wasm_path: \"hooks/ok.wasm\"",
        "    script: \"\\\"continue\\\"\"\n    wasm_inline: \"AGFzbQEAAAA=\"",
        "    wasm_path: \"hooks/ok.wasm\"\n    wasm_inline: \"AGFzbQEAAAA=\"",
    ] {
        let result = sandbox.validate_spec_yaml(&spec(hook), false);
        let err = result.expect_err(&format!("hybrid hook value must be rejected: {hook}"));
        match err {
            SandboxError::Config(ConfigError::SchemaValidation(violations)) => assert!(
                violations
                    .iter()
                    .any(|v| v.instance_path.starts_with("/hooks/before_request")),
                "violation must point at the hybrid hook value for {hook}: {violations:?}"
            ),
            other => panic!("expected a hook shape (schema) error for {hook}, got {other:?}"),
        }
    }
}

#[test]
fn allow_wasm_cannot_smuggle_rhai_next_to_a_wasm_hook() {
    let dirs = Dirs::new("smuggle");
    let sandbox = dirs.sandbox(false, true);
    // A WASM hook is fine on its own...
    sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/ok.wasm\""), false)
        .expect("wasm-only hook allowed");
    // ...but a hybrid value (Rhai script plus wasm) is not, and neither is a Rhai-only value.
    for hook in [
        "    script: \"\\\"continue\\\"\"\n    wasm_path: \"hooks/ok.wasm\"",
        "    script: \"\\\"continue\\\"\"",
    ] {
        assert!(
            sandbox.validate_spec_yaml(&spec(hook), false).is_err(),
            "rhai must not ride along with allow_wasm: {hook}"
        );
    }
}

#[test]
fn wasm_path_outside_workspace_is_rejected_by_the_jail() {
    let dirs = Dirs::new("outside");
    let sandbox = dirs.sandbox(false, true);
    let abs = format!(
        "    wasm_path: \"{}\"",
        dirs.outside.join("evil.wasm").display()
    );
    for hook in [
        "    wasm_path: \"../outside/evil.wasm\"".to_string(),
        abs,
        "    wasm_path: \"hooks/../../outside/evil.wasm\"".to_string(),
    ] {
        let err = dirs
            .preload(&sandbox, &hook)
            .expect_err(&format!("escape must be rejected: {hook}"));
        assert!(
            !matches!(err, SandboxError::WasmModuleRejected { .. }),
            "jail, not module inspection, must reject: {err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_escape_is_rejected() {
    let dirs = Dirs::new("symlink");
    std::os::unix::fs::symlink(
        dirs.outside.join("evil.wasm"),
        dirs.workspace.join("hooks/link.wasm"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&dirs.outside, dirs.workspace.join("hooks/dir")).unwrap();
    let sandbox = dirs.sandbox(false, true);
    for hook in [
        "    wasm_path: \"hooks/link.wasm\"",
        "    wasm_path: \"hooks/dir/evil.wasm\"",
    ] {
        let err = dirs
            .preload(&sandbox, hook)
            .expect_err(&format!("symlink escape must be rejected: {hook}"));
        assert!(
            !matches!(err, SandboxError::WasmModuleRejected { .. }),
            "{err}"
        );
    }
}

/// A structurally valid module (`OK_MODULE` plus one custom section) of exactly `total` bytes.
fn padded_module(total: usize) -> Vec<u8> {
    // custom section: id 0, LEB128 size, name "x" (len-prefixed), zero padding.
    let mut out = OK_MODULE.to_vec();
    let header = 1 + 3; // section id + 3-byte LEB128 size (all test sizes are < 2 MiB * 2)
    let payload = total - out.len() - header;
    assert!(payload < (1 << 21), "3-byte LEB128 only");
    out.push(0x00);
    out.push(0x80 | (payload & 0x7f) as u8);
    out.push(0x80 | ((payload >> 7) & 0x7f) as u8);
    out.push(((payload >> 14) & 0x7f) as u8);
    out.push(1);
    out.push(b'x');
    out.resize(total, 0);
    out
}

#[test]
fn oversized_wasm_path_file_is_rejected_by_the_file_cap() {
    let dirs = Dirs::new("big-file");
    let sandbox = dirs.sandbox(false, true);

    // Control: a structurally valid module larger than the inline cap but within the file cap.
    std::fs::write(
        dirs.workspace.join("hooks/mid.wasm"),
        padded_module(1024 * 1024 + 4096),
    )
    .unwrap();
    dirs.preload(&sandbox, "    wasm_path: \"hooks/mid.wasm\"")
        .expect("valid module under the file cap is accepted");

    // The cap is 4 MiB: a valid module only the size makes invalid must fail on size.
    let mut big = padded_module(2 * 1024 * 1024);
    big.extend(std::iter::repeat_n(
        0u8,
        MAX_JAILED_WASM_BYTES + 1 - big.len(),
    ));
    std::fs::write(dirs.workspace.join("hooks/big.wasm"), &big).unwrap();
    let err = dirs
        .preload(&sandbox, "    wasm_path: \"hooks/big.wasm\"")
        .expect_err("oversized wasm_path module must be rejected");
    assert!(
        matches!(err, SandboxError::FileTooLarge { max_bytes, .. } if max_bytes == MAX_JAILED_WASM_BYTES),
        "expected FileTooLarge, got {err:?}"
    );
}

#[test]
fn oversized_wasm_inline_is_rejected_by_the_inline_cap() {
    use loadbench_core::scripting::{WasmHook, WasmHookError};
    const INLINE_CAP: usize = 1024 * 1024;

    // A valid inline module just under the YAML size cap is accepted end to end.
    let dirs = Dirs::new("big-inline");
    let sandbox = dirs.sandbox(false, true);
    let ok = format!(
        "    wasm_inline: \"{}\"",
        base64_encode_bytes(&padded_module(512 * 1024))
    );
    dirs.preload(&sandbox, &ok)
        .expect("valid inline module under the caps is accepted");

    // Through MCP the 1 MiB YAML cap fires before the inline cap can (base64 of a 1 MiB module
    // is ~1.4 MiB): the specific variant is `InputTooLarge`.
    let over = format!(
        "    wasm_inline: \"{}\"",
        base64_encode_bytes(&padded_module(INLINE_CAP + 1))
    );
    let err = dirs
        .preload(&sandbox, &over)
        .expect_err("oversized wasm_inline must be rejected");
    assert!(
        matches!(err, SandboxError::Config(ConfigError::InputTooLarge { .. })),
        "expected InputTooLarge, got {err:?}"
    );

    // The core inline cap itself (the one MCP's inspection and the runner both use).
    WasmHook::decode_inline(&base64_encode_bytes(&padded_module(INLINE_CAP)))
        .expect("exactly at the inline cap decodes");
    let err = WasmHook::decode_inline(&base64_encode_bytes(&padded_module(INLINE_CAP + 1)))
        .expect_err("one byte over the inline cap");
    assert!(matches!(err, WasmHookError::InvalidInline(_)), "{err:?}");
}

fn spec_with_hooks(hooks_block: &str) -> String {
    spec("    wasm_path: \"hooks/ok.wasm\"").replace(
        "hooks:\n  before_request:\n    wasm_path: \"hooks/ok.wasm\"\n",
        hooks_block,
    )
}

#[test]
fn disallowed_runtime_error_names_the_hook_kinds_present() {
    let dirs = Dirs::new("msg");
    let sandbox = dirs.sandbox(false, false);
    let wasm_only =
        spec_with_hooks("hooks:\n  before_request:\n    wasm_path: \"hooks/ok.wasm\"\n");
    let rhai_only = spec_with_hooks("hooks:\n  before_request: \"continue\"\n");
    // Mixed, with the Rhai key first and with the WASM key first.
    let mixed_a = spec_with_hooks(
        "hooks:\n  before_request: \"continue\"\n  after_response:\n    wasm_path: \"hooks/ok.wasm\"\n",
    );
    let mixed_b = spec_with_hooks(
        "hooks:\n  before_request:\n    wasm_path: \"hooks/ok.wasm\"\n  after_response: \"continue\"\n",
    );

    let err = sandbox.validate_spec_yaml(&wasm_only, false).unwrap_err();
    assert!(matches!(err, SandboxError::WasmDisabled), "{err:?}");
    let err = sandbox.validate_spec_yaml(&rhai_only, false).unwrap_err();
    assert!(matches!(err, SandboxError::RhaiDisabled), "{err:?}");
    for mixed in [&mixed_a, &mixed_b] {
        let err = sandbox.validate_spec_yaml(mixed, false).unwrap_err();
        assert!(matches!(err, SandboxError::RhaiAndWasmDisabled), "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains("--allow-rhai") && msg.contains("--allow-wasm"),
            "{msg}"
        );
    }
}

#[test]
fn empty_hooks_block_keeps_historical_rhai_requirement() {
    let dirs = Dirs::new("msg-empty");
    let sandbox = dirs.sandbox(false, false);
    let empty = spec_with_hooks("hooks: {}\n");
    // A hooks block without any WASM value keeps its historical Rhai requirement.
    assert!(matches!(
        sandbox.validate_spec_yaml(&empty, false),
        Err(SandboxError::RhaiDisabled)
    ));
}

#[test]
fn validate_spec_yaml_enforces_wasm_size_cap_start_fn_and_local_only_even_with_object_store() {
    let dirs = Dirs::new("validate-l3");
    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: dirs.workspace.clone(),
        allow_wasm: true,
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap();

    // 1. Oversized wasm_path (> MAX_JAILED_WASM_BYTES) fails directly inside validate_spec_yaml.
    let mut big = padded_module(2 * 1024 * 1024);
    big.extend(std::iter::repeat_n(
        0u8,
        MAX_JAILED_WASM_BYTES + 1 - big.len(),
    ));
    std::fs::write(dirs.workspace.join("hooks/big.wasm"), &big).unwrap();
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/big.wasm\""), false)
        .expect_err("oversized wasm_path must fail in validate_spec_yaml");
    assert!(
        matches!(err, SandboxError::FileTooLarge { max_bytes, .. } if max_bytes == MAX_JAILED_WASM_BYTES),
        "expected FileTooLarge, got {err:?}"
    );

    // 2. Module with a `start` function fails directly inside validate_spec_yaml.
    const START_FN_MODULE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x00, 0x01, 0x7f, 0x03, 0x03, 0x02, 0x00, 0x01, 0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f',
        b'o', b'r', b'e', b'_', b'r', b'e', b'q', b'u', b'e', b's', b't', 0x00, 0x01, 0x08, 0x01,
        0x00, 0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x00, 0x0b,
    ];
    std::fs::write(dirs.workspace.join("hooks/start.wasm"), START_FN_MODULE).unwrap();
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/start.wasm\""), false)
        .expect_err("start function module must fail in validate_spec_yaml");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "expected WasmModuleRejected, got {err:?}"
    );

    // 3. Remote URI in wasm_path is rejected even when allow_object_store=true.
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"s3://bucket/hook.wasm\""), false)
        .expect_err("remote wasm_path must always be rejected");
    assert!(
        matches!(err, SandboxError::ObjectStoreDisabled(_)),
        "expected ObjectStoreDisabled for remote wasm_path, got {err:?}"
    );
}
