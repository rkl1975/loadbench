//! Rhai and WASM hook loading, compilation, static validation, and per-step
//! invocation for [`ScenarioRunner`](super::ScenarioRunner), paired with a
//! zero-cost no-op stub when neither `scripting` nor `wasm-hooks` is enabled.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::Spec;
use crate::engine::lifecycle::LifecycleError;
use crate::metrics::{CounterDelta, PhaseStamp};
use crate::safety::EphemeralTaintGuard;

use super::runtime::RunnerRuntime;
use super::types::{CompiledScenario, CompiledScenarioStep, RunnerError};
use super::{record_agg_counters, record_step_error};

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
#[allow(clippy::fn_params_excessive_bools, unused_variables)]
pub(super) fn hooks_sandbox_check(
    has_rhai: bool,
    allow_scripting: bool,
    has_wasm: bool,
    allow_wasm: bool,
) -> Result<(), RunnerError> {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn record_pre_dispatch_hook_error(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    stamp: PhaseStamp,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    method: &str,
    url: &str,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
) {
    rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
    rt.scenario_metrics[scenario_idx]
        .http_reqs_total
        .fetch_add(1, Ordering::Relaxed);
    rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
    record_step_error(
        rt,
        scenario_idx,
        taint_guard,
        &scenario.name,
        &step.compiled.label,
        method,
        url,
        None,
        error,
        req_hdrs,
        req_body,
        &[],
        None,
    );
    record_agg_counters(
        &rt.histogram_aggregator,
        stamp,
        CounterDelta {
            http_reqs_total: 1,
            http_req_failed: 1,
            ..Default::default()
        },
    );
    if let Some(tracker) = &rt.abort_on
        && tracker.record(true)
    {
        rt.shutdown_signal.trigger_graceful_stop();
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
mod imp {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    use std::sync::atomic::Ordering;

    use crate::config::{ConfigError, HooksConfig, RhaiScriptSource, Spec};
    use crate::safety::{EphemeralTaintGuard, Redactor};
    use crate::scripting::{BranchAction, CompiledHook, DEFAULT_MAX_OPERATIONS};
    #[cfg(feature = "scripting")]
    use crate::scripting::{RhaiHook, RhaiHookConfig, RhaiHookError};
    #[cfg(feature = "wasm-hooks")]
    use crate::scripting::{WasmHook, WasmHookConfig, WasmHookError};

    pub(in super::super) use crate::scripting::{HookRequest, HookResponse};

    use super::super::runtime::RunnerRuntime;
    use super::super::types::{
        CompiledScenario, MAX_STEP_JUMPS_PER_ITERATION, RunnerError, RunnerOptions,
    };
    use super::{HookStepControl, min_option_u64};

    fn resolve_effective_max_hook_operations(
        operator_cap: Option<u64>,
        spec_cap: Option<u64>,
        instance_path: &str,
    ) -> Result<u64, RunnerError> {
        if operator_cap == Some(0) {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/safety/max_hook_operations".to_string(),
                message: "max_hook_operations must be greater than 0".to_string(),
            }));
        }
        if spec_cap == Some(0) {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/hooks/max_operations"),
                message: "hooks.max_operations must be greater than 0".to_string(),
            }));
        }
        let combined = min_option_u64(operator_cap, spec_cap).unwrap_or(DEFAULT_MAX_OPERATIONS);
        Ok(combined.clamp(1, DEFAULT_MAX_OPERATIONS))
    }

    #[cfg(feature = "scripting")]
    fn scrub_rhai_error(err: RhaiHookError, redactor: &Redactor) -> RhaiHookError {
        match err {
            RhaiHookError::Compile(msg) => RhaiHookError::Compile(redactor.scrub_str(&msg)),
            RhaiHookError::Runtime(msg) => RhaiHookError::Runtime(redactor.scrub_str(&msg)),
            RhaiHookError::InvalidBranchResult(msg) => {
                RhaiHookError::InvalidBranchResult(redactor.scrub_str(&msg))
            }
            other => other,
        }
    }

    #[cfg(feature = "scripting")]
    fn load_rhai_script_source(
        src: &RhaiScriptSource,
        instance_path: &str,
    ) -> Result<String, RunnerError> {
        match (&src.script, &src.path) {
            (Some(script), None) => {
                if script.trim().is_empty() {
                    return Err(RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/script"),
                        message: "rhai script source 'script' cannot be empty".to_string(),
                    }));
                }
                Ok(script.clone())
            }
            (None, Some(path)) => {
                if path.trim().is_empty() {
                    return Err(RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/path"),
                        message: "rhai script source 'path' cannot be empty".to_string(),
                    }));
                }
                let meta = std::fs::metadata(path).map_err(|e| {
                    RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/path"),
                        message: format!("failed to stat rhai script '{path}': {e}"),
                    })
                })?;
                if meta.len() > crate::config::MAX_YAML_BYTES as u64 {
                    return Err(RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/path"),
                        message: format!(
                            "rhai script '{path}' exceeds maximum size of {} bytes",
                            crate::config::MAX_YAML_BYTES
                        ),
                    }));
                }
                let content = std::fs::read_to_string(path).map_err(|e| {
                    RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/path"),
                        message: format!("failed to read rhai script '{path}': {e}"),
                    })
                })?;
                if content.trim().is_empty() {
                    return Err(RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/path"),
                        message: format!("rhai script '{path}' cannot be empty"),
                    }));
                }
                Ok(content)
            }
            (Some(_), Some(_)) => Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "rhai script source cannot specify both 'script' and 'path'".to_string(),
            })),
            (None, None) => Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "rhai script source must specify either 'script' or 'path'".to_string(),
            })),
        }
    }

    /// Pre-loaded `.wasm` hook modules keyed by the spec's `wasm_path` value (MCP jail reads,
    /// cluster `StreamWasmBundle`). When present, `wasm_path` never touches the filesystem.
    #[cfg(feature = "wasm-hooks")]
    type PreloadedWasmModules = BTreeMap<String, Arc<[u8]>>;

    /// Load the bytes of a WASM hook value (`wasm_inline` or `wasm_path`). Errors never contain
    /// module bytes.
    #[cfg(feature = "wasm-hooks")]
    fn load_wasm_module_bytes(
        src: &RhaiScriptSource,
        instance_path: &str,
        preloaded: Option<&PreloadedWasmModules>,
    ) -> Result<Arc<[u8]>, RunnerError> {
        if let Some(inline) = &src.wasm_inline {
            let bytes = WasmHook::decode_inline(inline)?;
            return Ok(Arc::from(bytes));
        }
        let Some(path) = src.wasm_path.as_deref() else {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "wasm hook source must specify either 'wasm_path' or 'wasm_inline'"
                    .to_string(),
            }));
        };
        let path_err = |message: String| {
            RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/wasm_path"),
                message,
            })
        };
        if let Some(modules) = preloaded {
            return modules.get(path).cloned().ok_or_else(|| {
                path_err(format!(
                    "wasm hook module '{path}' was not pre-loaded (filesystem reads are disabled)"
                ))
            });
        }
        let limit = crate::scripting::MAX_WASM_MODULE_BYTES;
        let meta = std::fs::metadata(path)
            .map_err(|e| path_err(format!("failed to stat wasm hook module '{path}': {e}")))?;
        if meta.len() > limit as u64 {
            return Err(RunnerError::WasmHook(WasmHookError::ModuleTooLarge {
                size: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                limit,
            }));
        }
        let bytes = std::fs::read(path)
            .map_err(|e| path_err(format!("failed to read wasm hook module '{path}': {e}")))?;
        Ok(Arc::from(bytes))
    }

    /// Which hook runtimes a compile pass should load.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HookKindFilter {
        All,
        #[cfg(feature = "scripting")]
        RhaiOnly,
        #[cfg(feature = "wasm-hooks")]
        WasmOnly,
    }

    impl HookKindFilter {
        fn includes(self, src: &RhaiScriptSource) -> bool {
            match self {
                Self::All => true,
                #[cfg(feature = "scripting")]
                Self::RhaiOnly => !src.is_wasm(),
                #[cfg(feature = "wasm-hooks")]
                Self::WasmOnly => src.is_wasm(),
            }
        }
    }

    /// Shared inputs for compiling every hook in a spec.
    pub(in super::super) struct HookCompileCtx<'a> {
        redactor: &'a Redactor,
        filter: HookKindFilter,
        #[cfg(feature = "wasm-hooks")]
        preloaded_wasm: Option<&'a PreloadedWasmModules>,
        cache: HashMap<(String, u64), Arc<CompiledHook>>,
    }

    impl<'a> HookCompileCtx<'a> {
        pub(in super::super) fn new_for_runner(
            redactor: &'a Redactor,
            options: &'a RunnerOptions,
        ) -> Self {
            #[cfg(not(feature = "wasm-hooks"))]
            let _ = options;
            Self::new(
                redactor,
                HookKindFilter::All,
                #[cfg(feature = "wasm-hooks")]
                options.preloaded_wasm_modules.as_deref(),
            )
        }

        fn new(
            redactor: &'a Redactor,
            filter: HookKindFilter,
            #[cfg(feature = "wasm-hooks")] preloaded_wasm: Option<&'a PreloadedWasmModules>,
        ) -> Self {
            Self {
                redactor,
                filter,
                #[cfg(feature = "wasm-hooks")]
                preloaded_wasm,
                cache: HashMap::new(),
            }
        }

        /// Compile one hook value (cached by source / module hash and fuel budget).
        fn compile_source(
            &mut self,
            src: &RhaiScriptSource,
            hook_path: &str,
            effective_max_ops: u64,
        ) -> Result<Arc<CompiledHook>, RunnerError> {
            src.check_shape().map_err(|(suffix, message)| {
                RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{hook_path}{suffix}"),
                    message: message.to_string(),
                })
            })?;
            if src.is_wasm() {
                #[cfg(feature = "wasm-hooks")]
                {
                    let bytes = load_wasm_module_bytes(src, hook_path, self.preloaded_wasm)?;
                    let key = (
                        format!("wasm:{}", crate::scripting::sha256_hex_bytes(&bytes)),
                        effective_max_ops,
                    );
                    if let Some(cached) = self.cache.get(&key) {
                        return Ok(Arc::clone(cached));
                    }
                    let compiled = WasmHook::compile(
                        &bytes,
                        WasmHookConfig::with_max_fuel(effective_max_ops),
                    )?;
                    let arc = Arc::new(CompiledHook::Wasm(compiled));
                    self.cache.insert(key, Arc::clone(&arc));
                    return Ok(arc);
                }
                #[cfg(not(feature = "wasm-hooks"))]
                return Err(RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "wasm-hooks",
                    capability: "wasm_hooks",
                    path: hook_path.to_string(),
                }));
            }
            #[cfg(feature = "scripting")]
            {
                let script = load_rhai_script_source(src, hook_path)?;
                let key = (format!("rhai:{script}"), effective_max_ops);
                if let Some(cached) = self.cache.get(&key) {
                    return Ok(Arc::clone(cached));
                }
                let compiled = RhaiHook::compile(
                    &script,
                    RhaiHookConfig::with_max_operations(effective_max_ops),
                )
                .map_err(|e| RunnerError::Scripting(scrub_rhai_error(e, self.redactor)))?;
                let arc = Arc::new(CompiledHook::Rhai(compiled));
                self.cache.insert(key, Arc::clone(&arc));
                Ok(arc)
            }
            #[cfg(not(feature = "scripting"))]
            {
                let _ = (self.redactor, effective_max_ops);
                Err(RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "scripting",
                    capability: "hooks",
                    path: hook_path.to_string(),
                }))
            }
        }
    }

    fn compile_single_hook(
        src_opt: Option<&RhaiScriptSource>,
        hook_field: &str,
        effective_max_ops: u64,
        step_path: &str,
        scenario_name: &str,
        step_index_by_name: &HashMap<String, usize>,
        hooks: &mut HookCompileCtx<'_>,
    ) -> Result<Option<Arc<CompiledHook>>, RunnerError> {
        let Some(src) = src_opt.filter(|src| hooks.filter.includes(src)) else {
            return Ok(None);
        };
        let hook_path = format!("{step_path}/hooks/{hook_field}");
        let hook = hooks.compile_source(src, &hook_path, effective_max_ops)?;
        for target in hook.static_jump_targets() {
            if !step_index_by_name.contains_key(&target) {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: hook_path,
                    message: format!(
                        "rhai hook jump target '{target}' does not match any named step in scenario '{scenario_name}'"
                    ),
                }));
            }
        }
        Ok(Some(hook))
    }

    #[derive(Debug, Clone, Default)]
    pub(in super::super) struct CompiledStepHooks {
        before_request: Option<Arc<CompiledHook>>,
        after_response: Option<Arc<CompiledHook>>,
    }

    impl CompiledStepHooks {
        #[inline]
        pub(in super::super) fn has_before_request(&self) -> bool {
            self.before_request.is_some()
        }

        #[inline]
        pub(in super::super) fn has_after_response(&self) -> bool {
            self.after_response.is_some()
        }
    }

    pub(in super::super) fn compile_step_hooks(
        spec_hooks: Option<&HooksConfig>,
        step_hooks: Option<&HooksConfig>,
        operator_cap: Option<u64>,
        step_path: &str,
        scenario_name: &str,
        step_index_by_name: &HashMap<String, usize>,
        hooks: &mut HookCompileCtx<'_>,
    ) -> Result<CompiledStepHooks, RunnerError> {
        let before_src = step_hooks
            .and_then(|h| h.before_request.as_ref())
            .or_else(|| spec_hooks.and_then(|h| h.before_request.as_ref()));
        let after_src = step_hooks
            .and_then(|h| h.after_response.as_ref())
            .or_else(|| spec_hooks.and_then(|h| h.after_response.as_ref()));
        let spec_cap = step_hooks
            .and_then(|h| h.max_operations)
            .or_else(|| spec_hooks.and_then(|h| h.max_operations));

        let effective_max_ops =
            resolve_effective_max_hook_operations(operator_cap, spec_cap, step_path)?;

        let before_request = compile_single_hook(
            before_src,
            "before_request",
            effective_max_ops,
            step_path,
            scenario_name,
            step_index_by_name,
            hooks,
        )?;
        let after_response = compile_single_hook(
            after_src,
            "after_response",
            effective_max_ops,
            step_path,
            scenario_name,
            step_index_by_name,
            hooks,
        )?;
        Ok(CompiledStepHooks {
            before_request,
            after_response,
        })
    }

    fn validate_spec_hooks_filtered(
        spec: &Spec,
        hooks: &mut HookCompileCtx<'_>,
    ) -> Result<(), RunnerError> {
        for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
            let mut step_index_by_name = HashMap::with_capacity(sc.steps.len());
            for (st_idx, st) in sc.steps.iter().enumerate() {
                if let Some(name) = st.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    step_index_by_name.entry(name.to_string()).or_insert(st_idx);
                }
            }
            for (st_idx, st) in sc.steps.iter().enumerate() {
                let path = format!("/scenarios/{sc_idx}/steps/{st_idx}");
                let _ = compile_step_hooks(
                    spec.hooks.as_ref(),
                    st.hooks.as_ref(),
                    None,
                    &path,
                    &sc.name,
                    &step_index_by_name,
                    hooks,
                )?;
            }
        }
        Ok(())
    }

    /// Compile and statically validate all Rhai hooks (including `.rhai` file readability/size
    /// and `jump_to` target step names) across `spec` without creating a full [`ScenarioRunner`](super::super::ScenarioRunner).
    /// WASM hook values are skipped (see `validate_spec_wasm_hooks`).
    #[cfg(feature = "scripting")]
    pub fn validate_spec_rhai_hooks(spec: &Spec, redactor: &Redactor) -> Result<(), RunnerError> {
        let mut hooks = HookCompileCtx::new(
            redactor,
            HookKindFilter::RhaiOnly,
            #[cfg(feature = "wasm-hooks")]
            None,
        );
        validate_spec_hooks_filtered(spec, &mut hooks)
    }

    /// Load and compile every WASM hook value (`wasm_path` file readability / size, `wasm_inline`
    /// base64 and 1 MiB cap, ABI v1 imports/exports, store limits) across `spec` without creating a
    /// full [`ScenarioRunner`](super::super::ScenarioRunner). Rhai hook values are skipped (see `validate_spec_rhai_hooks`).
    ///
    /// # Errors
    ///
    /// [`RunnerError::WasmHook`] for module errors (never containing module bytes) or
    /// [`RunnerError::Config`] for unreadable paths / invalid hook shapes.
    #[cfg(feature = "wasm-hooks")]
    pub fn validate_spec_wasm_hooks(spec: &Spec, redactor: &Redactor) -> Result<(), RunnerError> {
        let mut hooks = HookCompileCtx::new(redactor, HookKindFilter::WasmOnly, None);
        validate_spec_hooks_filtered(spec, &mut hooks)?;
        // Scenario steps are covered above; also validate the spec-level, setup, teardown and
        // `auth.step` hook blocks so a broken module there fails at validate time, not at run.
        for (block_path, block) in crate::config::spec_hooks_blocks(spec) {
            if block_path.starts_with("/scenarios/") {
                continue;
            }
            let max_ops =
                resolve_effective_max_hook_operations(None, block.max_operations, &block_path)?;
            for (field, src) in [
                ("before_request", block.before_request.as_ref()),
                ("after_response", block.after_response.as_ref()),
            ] {
                if let Some(src) = src.filter(|src| hooks.filter.includes(src)) {
                    hooks.compile_source(src, &format!("{block_path}/{field}"), max_ops)?;
                }
            }
        }
        Ok(())
    }

    fn resolve_hook_branch_control(
        branch: BranchAction,
        scenario: &CompiledScenario,
        jump_count: &mut usize,
    ) -> HookStepControl {
        match branch {
            BranchAction::Continue => HookStepControl::Proceed,
            BranchAction::SkipStep => HookStepControl::SkipStep,
            BranchAction::AbortIteration(reason) => HookStepControl::AbortIteration(reason),
            BranchAction::JumpToStep(target) => {
                let Some(&target_idx) = scenario.step_index_by_name.get(&target) else {
                    return HookStepControl::AbortIteration(format!(
                        "rhai hook jump target '{target}' does not match any named step in scenario '{}'",
                        scenario.name
                    ));
                };
                *jump_count += 1;
                if *jump_count > MAX_STEP_JUMPS_PER_ITERATION {
                    return HookStepControl::AbortIteration(format!(
                        "rhai hook exceeded maximum of {MAX_STEP_JUMPS_PER_ITERATION} step jumps per iteration"
                    ));
                }
                HookStepControl::JumpTo(target_idx)
            }
        }
    }

    fn taint_hook_vars(
        prev_vars: &BTreeMap<String, String>,
        new_vars: &BTreeMap<String, String>,
        taint_guard: &mut EphemeralTaintGuard<'_>,
    ) {
        for (k, v) in new_vars {
            if prev_vars.get(k) != Some(v) {
                taint_guard.taint_header_secret(k, v);
            }
        }
    }

    fn sync_hook_vars_into_ctx(
        prev_vars: &BTreeMap<String, String>,
        new_vars: &BTreeMap<String, String>,
        ctx: &mut crate::feeders::template::TemplateContext,
        taint_guard: &mut EphemeralTaintGuard<'_>,
    ) {
        for (k, v) in new_vars {
            if prev_vars.get(k) != Some(v) {
                taint_guard.taint_header_secret(k, v);
                ctx.insert(k.clone(), v.clone());
            }
        }
    }

    fn taint_hook_headers(
        headers: &BTreeMap<String, String>,
        taint_guard: &mut EphemeralTaintGuard<'_>,
    ) {
        for (k, v) in headers {
            taint_guard.taint_header_secret(k, v);
        }
    }

    /// Runtime re-check of the MCP sandbox toggles for the hook's runtime.
    fn hook_runtime_allowed(rt: &RunnerRuntime, hook: &CompiledHook) -> Result<(), String> {
        match hook {
            #[cfg(feature = "scripting")]
            CompiledHook::Rhai(_) => {
                if !rt.allow_scripting.load(Ordering::Relaxed) {
                    return Err(RhaiHookError::McpSandboxRejected.to_string());
                }
            }
            #[cfg(feature = "wasm-hooks")]
            CompiledHook::Wasm(_) => {
                if !rt.allow_wasm.load(Ordering::Relaxed) {
                    return Err(WasmHookError::McpSandboxRejected.to_string());
                }
            }
        }
        Ok(())
    }

    pub(in super::super) fn invoke_before_request(
        rt: &RunnerRuntime,
        scenario: &CompiledScenario,
        step_hooks: &CompiledStepHooks,
        mut hook_req: HookRequest,
        ctx: &mut crate::feeders::template::TemplateContext,
        taint_guard: &mut EphemeralTaintGuard<'_>,
        jump_count: &mut usize,
    ) -> Result<(HookRequest, HookStepControl), String> {
        let Some(hook) = &step_hooks.before_request else {
            return Ok((hook_req, HookStepControl::Proceed));
        };
        hook_runtime_allowed(rt, hook)?;
        let prev_vars = hook_req.vars.clone();
        match hook.run_before_request(&mut hook_req) {
            Ok(branch) => {
                sync_hook_vars_into_ctx(&prev_vars, &hook_req.vars, ctx, taint_guard);
                taint_hook_headers(&hook_req.headers, taint_guard);
                let ctrl = resolve_hook_branch_control(branch, scenario, jump_count);
                Ok((hook_req, ctrl))
            }
            Err(err) => {
                taint_hook_vars(&prev_vars, &hook_req.vars, taint_guard);
                taint_hook_headers(&hook_req.headers, taint_guard);
                Err(taint_guard.scrub_str(&err.to_string()))
            }
        }
    }

    pub(in super::super) fn invoke_after_response(
        rt: &RunnerRuntime,
        scenario: &CompiledScenario,
        step_hooks: &CompiledStepHooks,
        mut hook_resp: HookResponse,
        ctx: &mut crate::feeders::template::TemplateContext,
        taint_guard: &mut EphemeralTaintGuard<'_>,
        jump_count: &mut usize,
    ) -> Result<HookStepControl, String> {
        let Some(hook) = &step_hooks.after_response else {
            return Ok(HookStepControl::Proceed);
        };
        hook_runtime_allowed(rt, hook)?;
        let prev_vars = hook_resp.vars.clone();
        match hook.run_after_response(&mut hook_resp) {
            Ok(branch) => {
                sync_hook_vars_into_ctx(&prev_vars, &hook_resp.vars, ctx, taint_guard);
                Ok(resolve_hook_branch_control(branch, scenario, jump_count))
            }
            Err(err) => {
                taint_hook_vars(&prev_vars, &hook_resp.vars, taint_guard);
                Err(taint_guard.scrub_str(&err.to_string()))
            }
        }
    }
}

#[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
mod imp {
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
        #[allow(dead_code)]
        pub(in super::super) vars: BTreeMap<String, String>,
    }

    #[allow(dead_code)]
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
}

#[cfg(feature = "scripting")]
pub use imp::validate_spec_rhai_hooks;
#[cfg(feature = "wasm-hooks")]
pub use imp::validate_spec_wasm_hooks;

pub(super) use imp::{
    CompiledStepHooks, HookCompileCtx, HookRequest, HookResponse, compile_step_hooks,
    invoke_after_response, invoke_before_request,
};

#[cfg(all(test, not(any(feature = "scripting", feature = "wasm-hooks"))))]
mod tests {
    use super::{CompiledStepHooks, HookCompileCtx};

    #[test]
    fn hook_stubs_are_zero_sized() {
        assert_eq!(std::mem::size_of::<CompiledStepHooks>(), 0);
        assert_eq!(std::mem::size_of::<HookCompileCtx<'_>>(), 0);
    }
}
