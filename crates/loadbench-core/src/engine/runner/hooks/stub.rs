//! Zero-sized no-op hook stubs when neither `scripting` nor `wasm-hooks` is enabled.

use std::collections::{BTreeMap, HashMap};
use std::marker::PhantomData;

use crate::config::HooksConfig;
use crate::safety::{EphemeralTaintGuard, Redactor};

use super::super::runtime::RunnerRuntime;
use super::super::types::{CompiledScenario, RunnerError, RunnerOptions};
use super::HookStepControl;

pub(in super::super) struct HookRequest {
    pub(in super::super) method: String,
    pub(in super::super) path: String,
    pub(in super::super) headers: BTreeMap<String, String>,
    pub(in super::super) body: String,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in super::super) vars: BTreeMap<String, String>,
}

#[cfg_attr(
    not(any(feature = "scripting", feature = "wasm-hooks")),
    allow(dead_code)
)]
pub(in super::super) struct HookResponse {
    pub(in super::super) status: u16,
    pub(in super::super) headers: BTreeMap<String, String>,
    pub(in super::super) body: String,
    pub(in super::super) vars: BTreeMap<String, String>,
}

pub(in super::super) struct HookCompileCtx<'a>(PhantomData<&'a ()>);

impl<'a> HookCompileCtx<'a> {
    #[inline]
    pub(in super::super) fn new_for_runner(
        _redactor: &'a Redactor,
        _options: &'a RunnerOptions,
    ) -> Self {
        Self(PhantomData)
    }
}

#[derive(Debug, Clone, Default)]
pub(in super::super) struct CompiledStepHooks;

impl CompiledStepHooks {
    #[inline]
    pub(in super::super) const fn has_before_request(&self) -> bool {
        false
    }

    #[inline]
    pub(in super::super) const fn has_after_response(&self) -> bool {
        false
    }
}

#[inline]
pub(in super::super) fn compile_step_hooks(
    _spec_hooks: Option<&HooksConfig>,
    _step_hooks: Option<&HooksConfig>,
    _operator_cap: Option<u64>,
    _step_path: &str,
    _scenario_name: &str,
    _step_index_by_name: &HashMap<String, usize>,
    _hooks: &mut HookCompileCtx<'_>,
) -> Result<CompiledStepHooks, RunnerError> {
    Ok(CompiledStepHooks)
}

#[inline]
pub(in super::super) fn invoke_before_request(
    _rt: &RunnerRuntime,
    _scenario: &CompiledScenario,
    _step_hooks: &CompiledStepHooks,
    hook_req: HookRequest,
    _ctx: &mut crate::feeders::template::TemplateContext,
    _taint_guard: &mut EphemeralTaintGuard<'_>,
    _jump_count: &mut usize,
) -> Result<(HookRequest, HookStepControl), String> {
    Ok((hook_req, HookStepControl::Proceed))
}

#[inline]
pub(in super::super) fn invoke_after_response(
    _rt: &RunnerRuntime,
    _scenario: &CompiledScenario,
    _step_hooks: &CompiledStepHooks,
    _hook_resp: HookResponse,
    _ctx: &mut crate::feeders::template::TemplateContext,
    _taint_guard: &mut EphemeralTaintGuard<'_>,
    _jump_count: &mut usize,
) -> Result<HookStepControl, String> {
    Ok(HookStepControl::Proceed)
}
