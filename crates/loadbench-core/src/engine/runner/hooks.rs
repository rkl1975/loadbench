//! Rhai and WASM hook loading, compilation, static validation, and per-step
//! invocation for [`ScenarioRunner`](super::ScenarioRunner), paired with a
//! zero-cost no-op stub when neither `scripting` nor `wasm-hooks` is enabled.

use std::collections::BTreeMap;

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::Spec;
use crate::engine::lifecycle::LifecycleError;

use super::types::RunnerError;

/// Control flow returned by `before_request` / `after_response` hooks.
#[cfg_attr(
    not(any(feature = "scripting", feature = "wasm-hooks")),
    allow(dead_code)
)]
pub(super) enum HookStepControl {
    Proceed,
    SkipStep,
    JumpTo(usize),
    AbortIteration(String),
}

/// Reject hook runtimes disabled by the MCP sandbox (Rhai via `allow_scripting`, WASM via
/// `allow_wasm`, independently).
#[allow(clippy::fn_params_excessive_bools)]
pub(super) fn hooks_sandbox_check(
    has_rhai: bool,
    allow_scripting: bool,
    has_wasm: bool,
    allow_wasm: bool,
) -> Result<(), RunnerError> {
    let _ = (has_rhai, allow_scripting, has_wasm, allow_wasm);
    #[cfg(feature = "scripting")]
    if has_rhai && !allow_scripting {
        return Err(RunnerError::Scripting(
            crate::scripting::RhaiHookError::McpSandboxRejected,
        ));
    }
    #[cfg(feature = "wasm-hooks")]
    if has_wasm && !allow_wasm {
        return Err(RunnerError::WasmHook(
            crate::scripting::WasmHookError::McpSandboxRejected,
        ));
    }
    Ok(())
}

/// Whether any `hooks` block needs the Rhai runtime (any Rhai value, or a block with no WASM
/// value at all).
pub(super) fn spec_has_rhai_hooks(spec: &Spec) -> bool {
    crate::config::spec_hooks_blocks(spec)
        .iter()
        .any(|(_, hooks)| hooks.needs_rhai())
}

pub(super) fn min_option_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(super) fn template_ctx_to_btree(
    ctx: &crate::feeders::template::TemplateContext,
) -> BTreeMap<String, String> {
    ctx.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub(super) fn pairs_to_btree(pairs: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.clone(), v.clone());
    }
    map
}

pub(super) fn btree_to_header_map(
    headers: &BTreeMap<String, String>,
) -> Result<HeaderMap, LifecycleError> {
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        let hdr_val = HeaderValue::from_str(value).map_err(|e| LifecycleError::InvalidHeader {
            name: name.clone(),
            detail: e.to_string(),
        })?;
        out.insert(hdr_name, hdr_val);
    }
    Ok(out)
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
mod active;
#[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
mod stub;

#[cfg(feature = "scripting")]
pub use active::validate_spec_rhai_hooks;
#[cfg(feature = "wasm-hooks")]
pub use active::{validate_spec_wasm_hooks, validate_spec_wasm_hooks_with_preloaded};

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
pub(super) use active::{
    CompiledStepHooks, HookCompileCtx, HookRequest, HookResponse, compile_step_hooks,
    invoke_after_response, invoke_before_request,
};
#[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
pub(super) use stub::{
    CompiledStepHooks, HookCompileCtx, HookRequest, HookResponse, compile_step_hooks,
    invoke_after_response, invoke_before_request,
};

#[cfg(all(test, not(any(feature = "scripting", feature = "wasm-hooks"))))]
#[path = "hooks_tests.rs"]
mod tests;
