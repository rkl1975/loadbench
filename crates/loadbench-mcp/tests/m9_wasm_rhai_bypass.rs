//! M9 #156: adversarial MCP checks around WASM hooks. `--allow-wasm` must not open a Rhai
//! back door, hybrid hook values must be rejected, and `wasm_path` is confined to the jail
//! (outside-workspace, symlink escape and oversized modules).
#![cfg(feature = "wasm-hooks")]

use std::path::PathBuf;

use loadbench_core::engine::RunnerOptions;
use loadbench_core::scripting::base64_encode;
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
        assert!(
            result.is_err(),
            "hybrid hook value must be rejected: {hook}"
        );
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

#[test]
fn oversized_modules_are_rejected() {
    let dirs = Dirs::new("big");
    let mut big = OK_MODULE.to_vec();
    big.resize(MAX_JAILED_WASM_BYTES + 1, 0);
    std::fs::write(dirs.workspace.join("hooks/big.wasm"), &big).unwrap();
    let sandbox = dirs.sandbox(false, true);
    dirs.preload(&sandbox, "    wasm_path: \"hooks/big.wasm\"")
        .expect_err("oversized wasm_path module must be rejected");

    // Inline modules are capped at 1 MiB decoded.
    let inline = base64_encode(&"A".repeat(1024 * 1024 + 1));
    let hook = format!("    wasm_inline: \"{inline}\"");
    let result = dirs.preload(&sandbox, &hook);
    assert!(result.is_err(), "oversized wasm_inline must be rejected");
}
