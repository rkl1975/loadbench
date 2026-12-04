//! M9 #155 / #156: `McpSandbox` `--allow-wasm` controls, structural Rhai-vs-WASM hook
//! rejection, jailed `wasm_path` pre-loading, and module inspection.
#![cfg(feature = "wasm-hooks")]

use std::path::PathBuf;

use loadbench_core::engine::RunnerOptions;
use loadbench_core::scripting::base64_encode_bytes;
use loadbench_mcp::sandbox::{MAX_JAILED_WASM_BYTES, McpSandbox, McpSandboxConfig, SandboxError};
use loadbench_mcp::{RunRegistry, dispatch_tool};

/// `(module (func (export "before_request") (result i32) i32.const 0))`
const OK_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x03, 0x02, 0x01, 0x00, // func 0 : type 0
    0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'r', b'e', b'q', b'u', b'e',
    b's', b't', 0x00, 0x00, // export "before_request" func 0
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b, // code: i32.const 0
];

/// Same hook, but importing `env.x` (outside the `loadbench` ABI).
const FORBIDDEN_IMPORT_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x02, 0x09, 0x01, 0x03, b'e', b'n', b'v', 0x01, b'x', 0x00, 0x00, // import env.x
    0x03, 0x02, 0x01, 0x00, // func 1 : type 0
    0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'r', b'e', b'q', b'u', b'e',
    b's', b't', 0x00, 0x01, // export "before_request" func 1
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b,
];

/// `(module (func $s) (start $s) (func (export "before_request") (result i32) i32.const 0))`
const START_FN_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x08, 0x02, 0x60, 0x00, 0x00, 0x60, 0x00, 0x01, 0x7f, // types: ()->(), ()->i32
    0x03, 0x03, 0x02, 0x00, 0x01, // func 0: type 0, func 1: type 1
    0x07, 0x12, 0x01, 0x0e, b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'r', b'e', b'q', b'u', b'e',
    b's', b't', 0x00, 0x01, // export "before_request" func 1
    0x08, 0x01, 0x00, // start func 0
    0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x00, 0x0b, // code
];

struct Workspace(PathBuf);

impl Workspace {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "lb-mcp-wasm-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("hooks")).unwrap();
        std::fs::write(dir.join("hooks/ok.wasm"), OK_MODULE).unwrap();
        std::fs::write(dir.join("hooks/bad.wasm"), FORBIDDEN_IMPORT_MODULE).unwrap();
        std::fs::write(dir.join("hooks/start.wasm"), START_FN_MODULE).unwrap();
        std::fs::write(dir.join("hooks/h.rhai"), "\"continue\"").unwrap();
        Self(dir)
    }

    fn sandbox(&self, allow_rhai: bool, allow_wasm: bool) -> McpSandbox {
        McpSandbox::new(McpSandboxConfig {
            workspace_root: self.0.clone(),
            allow_rhai,
            allow_wasm,
            ..Default::default()
        })
        .unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

const WASM_PATH: &str = "    wasm_path: \"hooks/ok.wasm\"";

#[test]
fn wasm_hooks_rejected_without_allow_wasm() {
    let ws = Workspace::new("off");
    for (rhai, label) in [(false, "default"), (true, "rhai-only")] {
        let sandbox = ws.sandbox(rhai, false);
        for hook in [WASM_PATH, "    wasm_inline: \"AGFzbQEAAAA=\""] {
            let err = sandbox
                .validate_spec_yaml(&spec(hook), false)
                .err()
                .unwrap_or_else(|| panic!("{label}: wasm hook must be rejected"));
            if rhai {
                // Rhai allowed: the WASM value itself is the rejection reason.
                assert!(matches!(err, SandboxError::WasmDisabled), "{label}: {err}");
                assert!(err.to_string().contains("McpSandboxRejected"));
            } else {
                // Both runtimes off: the whole `hooks` block is rejected before inspection.
                assert!(
                    matches!(err, SandboxError::RhaiDisabled | SandboxError::WasmDisabled),
                    "{label}: {err}"
                );
                assert!(err.to_string().contains("rejected in MCP mode"), "{err}");
            }
        }
    }
}

#[test]
fn allow_wasm_alone_still_rejects_rhai_hook_values() {
    let ws = Workspace::new("rhai-bypass");
    let sandbox = ws.sandbox(false, true);
    for hook in [
        "    \"continue\"",
        "    script: \"\\\"continue\\\"\"",
        "    path: \"hooks/h.rhai\"",
    ] {
        let yaml = spec(hook).replace(
            "before_request:\n    \"continue\"",
            "before_request: \"continue\"",
        );
        let err = sandbox
            .validate_spec_yaml(&yaml, false)
            .err()
            .unwrap_or_else(|| panic!("rhai value must be rejected: {hook}"));
        assert!(matches!(err, SandboxError::RhaiDisabled), "{hook}: {err}");
    }
}

#[test]
fn allow_wasm_preloads_jailed_modules_and_inspects_them() {
    let ws = Workspace::new("on");
    let sandbox = ws.sandbox(false, true);
    let validated = sandbox
        .validate_spec_yaml(&spec(WASM_PATH), false)
        .expect("wasm hook allowed with --allow-wasm");
    let spec_obj = validated.validated.spec.clone().expect("materialized spec");
    let mut options = RunnerOptions::default().with_allow_wasm(false);
    sandbox
        .attach_jailed_wasm_modules(&spec_obj, &mut options)
        .expect("jailed preload");
    assert!(options.allow_wasm);
    let modules = options.preloaded_wasm_modules.expect("preloaded map");
    assert_eq!(
        modules.get("hooks/ok.wasm").map(|b| b.to_vec()),
        Some(OK_MODULE.to_vec())
    );

    // Hookless specs still forbid filesystem module reads.
    let hookless = loadbench_core::config::validate_str(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:9\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
    )
    .unwrap();
    let hookless: loadbench_core::config::Spec = serde_json::from_value(hookless.value).unwrap();
    let mut options = RunnerOptions::default();
    sandbox
        .attach_jailed_wasm_modules(&hookless, &mut options)
        .unwrap();
    assert!(options.preloaded_wasm_modules.is_some_and(|m| m.is_empty()));
}

#[test]
fn forbidden_imports_and_path_escapes_are_rejected() {
    let ws = Workspace::new("bad");
    let sandbox = ws.sandbox(false, true);
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/bad.wasm\""), false)
        .expect_err("forbidden import must be rejected upfront by validate_spec_yaml");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("not permitted"), "{err}");

    // Defense-in-depth: attach_jailed_wasm_modules also rejects it if called directly.
    let parsed = loadbench_core::config::validate_str(&spec("    wasm_path: \"hooks/bad.wasm\""))
        .expect("schema-valid spec");
    let spec_obj: loadbench_core::config::Spec = serde_json::from_value(parsed.value).unwrap();
    let mut options = RunnerOptions::default();
    let err = sandbox
        .attach_jailed_wasm_modules(&spec_obj, &mut options)
        .expect_err("forbidden import must be rejected by attach_jailed_wasm_modules");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "{err}"
    );

    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"../outside.wasm\""), false)
        .expect_err("path escape must be rejected");
    assert!(matches!(err, SandboxError::PathTraversal { .. }), "{err}");
}

#[test]
fn start_function_oversized_wasm_path_and_bad_inline_rejected_in_validate_spec_yaml() {
    let ws = Workspace::new("l3");
    let sandbox = ws.sandbox(false, true);

    // 1. Module with a WASM `start` function is rejected upfront by validate_spec_yaml.
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/start.wasm\""), false)
        .expect_err("start function must be rejected upfront");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "expected WasmModuleRejected, got {err:?}"
    );

    // 2. Oversized wasm_path (> MAX_JAILED_WASM_BYTES) is rejected upfront by validate_spec_yaml.
    let mut big = OK_MODULE.to_vec();
    big.resize(MAX_JAILED_WASM_BYTES + 1, 0);
    std::fs::write(ws.0.join("hooks/big.wasm"), &big).unwrap();
    let err = sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"hooks/big.wasm\""), false)
        .expect_err("oversized wasm_path must be rejected upfront");
    assert!(
        matches!(err, SandboxError::FileTooLarge { max_bytes, .. } if max_bytes == MAX_JAILED_WASM_BYTES),
        "expected FileTooLarge, got {err:?}"
    );

    // 3. Forbidden-import wasm_inline is rejected upfront by validate_spec_yaml.
    let bad_inline = format!(
        "    wasm_inline: \"{}\"",
        base64_encode_bytes(FORBIDDEN_IMPORT_MODULE)
    );
    let err = sandbox
        .validate_spec_yaml(&spec(&bad_inline), false)
        .expect_err("bad wasm_inline must be rejected upfront");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "expected WasmModuleRejected, got {err:?}"
    );

    // 4. Unresolved ${UNSET_WASM} placeholder is skipped when allow_unresolved_env = true,
    //    while a concrete bad module alongside an unresolved phase rate is still rejected.
    sandbox
        .validate_spec_yaml(&spec("    wasm_path: \"${UNSET_WASM}\""), true)
        .expect("unresolved wasm_path placeholder skipped when allow_unresolved_env=true");
    let unresolved_rate_bad_wasm =
        spec("    wasm_path: \"hooks/bad.wasm\"").replace("vus: 1", "vus: \"${UNSET_VUS}\"");
    let err = sandbox
        .validate_spec_yaml(&unresolved_rate_bad_wasm, true)
        .expect_err("concrete bad.wasm with unresolved rate must still be rejected upfront");
    assert!(
        matches!(err, SandboxError::WasmModuleRejected { .. }),
        "expected WasmModuleRejected, got {err:?}"
    );
}

#[tokio::test]
async fn validate_spec_tool_formats_wasm_module_rejected_cleanly() {
    let ws = Workspace::new("tool-l3");
    let sandbox = ws.sandbox(false, true);
    let registry = RunRegistry::new();
    let args = serde_json::json!({
        "spec_yaml": spec("    wasm_path: \"hooks/bad.wasm\"")
    })
    .as_object()
    .cloned();
    let res = dispatch_tool("validate_spec", args, &sandbox, &registry)
        .await
        .unwrap();
    let text = res.content[0].as_text().unwrap().text.as_str();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["valid"], false, "{parsed}");
    let err_msg = parsed["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("not permitted") && err_msg.contains("wasm hook module rejected"),
        "unexpected error payload: {parsed}"
    );
}
