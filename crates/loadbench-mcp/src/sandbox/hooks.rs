//! Rhai and WASM hook capability gating, jailed loading, and structural inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use loadbench_core::config::{ConfigError, HooksConfig, MAX_YAML_BYTES, RhaiScriptSource, Spec};
use saphyr::{MarkedYaml, Scalar, YamlData};

use super::{McpSandbox, SandboxError};

const RHAI_FORBIDDEN_KEYS: &[&str] = &["rhai", "before_request", "after_response", "hooks"];

/// Hook keys that select the WASM runtime; rejected unless `--allow-wasm`.
const WASM_HOOK_KEYS: &[&str] = &["wasm_path", "wasm_inline"];

/// Maximum size of a jailed `.wasm` hook module read in MCP mode (4 MiB, the runtime cap).
pub const MAX_JAILED_WASM_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HookScanCtx {
    None,
    InHooksObject,
    InHookSourceObject,
}

impl McpSandbox {
    /// Resolve all `hooks.*.path` entries inside `spec` via [`super::WorkspaceJail`] (`cap-std`) and
    /// inline them into `RhaiScriptSource::script` so `ScenarioRunner` never opens `.rhai` paths
    /// with `std::fs`.
    pub fn resolve_jailed_hooks(&self, spec: &mut Spec) -> Result<(), SandboxError> {
        self.check_hook_runtimes(spec)?;
        if !self.config.allow_rhai {
            return Ok(());
        }

        if let Some(hooks) = spec.hooks.as_mut() {
            self.resolve_hooks_config(hooks, "/hooks")?;
        }
        for (idx, step) in spec.setup.iter_mut().enumerate() {
            if let Some(hooks) = step.hooks.as_mut() {
                self.resolve_hooks_config(hooks, &format!("/setup/{idx}/hooks"))?;
            }
        }
        for (idx, step) in spec.teardown.iter_mut().enumerate() {
            if let Some(hooks) = step.hooks.as_mut() {
                self.resolve_hooks_config(hooks, &format!("/teardown/{idx}/hooks"))?;
            }
        }
        if let Some(auth) = spec.auth.as_mut()
            && let Some(hooks) = auth.step.as_mut().and_then(|st| st.hooks.as_mut())
        {
            self.resolve_hooks_config(hooks, "/auth/step/hooks")?;
        }
        for (s_idx, scenario) in spec.scenarios.iter_mut().enumerate() {
            for (st_idx, step) in scenario.steps.iter_mut().enumerate() {
                if let Some(hooks) = step.hooks.as_mut() {
                    self.resolve_hooks_config(
                        hooks,
                        &format!("/scenarios/{s_idx}/steps/{st_idx}/hooks"),
                    )?;
                }
            }
        }

        Ok(())
    }

    fn resolve_hooks_config(
        &self,
        hooks: &mut HooksConfig,
        instance_path: &str,
    ) -> Result<(), SandboxError> {
        for (field_name, slot) in [
            ("before_request", &mut hooks.before_request),
            ("after_response", &mut hooks.after_response),
        ] {
            if let Some(src) = slot
                && !src.is_wasm()
                && let Some(path) = src.path.as_deref()
            {
                let script = self.jail.read_to_string_capped(
                    path,
                    self.config.allow_object_store,
                    MAX_YAML_BYTES,
                )?;
                if script.trim().is_empty() {
                    return Err(SandboxError::Config(ConfigError::SemanticValidation {
                        instance_path: format!("{instance_path}/{field_name}/path"),
                        message: format!("rhai script '{path}' cannot be empty"),
                    }));
                }
                *src = RhaiScriptSource {
                    script: Some(script),
                    path: None,
                    ..Default::default()
                };
            }
        }
        Ok(())
    }

    /// Structural Rhai-vs-WASM hook gate (ADR-0015): Rhai values (bare string, `script`,
    /// `path`, or a block without any WASM value) need `allow_rhai`; `wasm_path` /
    /// `wasm_inline` values need `allow_wasm`. The two switches are independent.
    ///
    /// # Errors
    /// [`SandboxError::RhaiDisabled`] / [`SandboxError::WasmDisabled`].
    pub fn check_hook_runtimes(&self, spec: &Spec) -> Result<(), SandboxError> {
        let (mut rhai, mut wasm) = (false, false);
        for (_, hooks) in loadbench_core::config::spec_hooks_blocks(spec) {
            rhai |= hooks.needs_rhai();
            wasm |= hooks.has_wasm();
        }
        self.check_hook_value_kinds(rhai, wasm)
    }

    /// Load every WASM hook module referenced by `spec` strictly through the [`super::WorkspaceJail`]
    /// (`read_bytes_capped`, <= [`MAX_JAILED_WASM_BYTES`]), structurally inspect each module
    /// (no `start` function, only `loadbench` ABI imports, memory / table limits) and install
    /// them as the runner's only WASM source, so `wasm_path` never touches `std::fs`. Also sets
    /// `RunnerOptions::allow_wasm` from `--allow-wasm`. Always forbids filesystem module reads,
    /// even when no modules are referenced.
    ///
    /// # Errors
    /// [`SandboxError::WasmDisabled`], jail errors, or [`SandboxError::WasmModuleRejected`].
    pub fn attach_jailed_wasm_modules(
        &self,
        spec: &Spec,
        options: &mut loadbench_core::engine::RunnerOptions,
    ) -> Result<(), SandboxError> {
        self.check_hook_runtimes(spec)?;
        options.allow_wasm = self.config.allow_wasm;
        let mut modules: BTreeMap<String, Arc<[u8]>> = BTreeMap::new();
        for (block_path, hooks) in loadbench_core::config::spec_hooks_blocks(spec) {
            for (field, src) in hooks.sources() {
                let path = format!("{block_path}/{field}");
                if let Some(raw) = &src.wasm_path {
                    if modules.contains_key(raw) {
                        continue;
                    }
                    let bytes = self
                        .jail
                        .read_bytes_capped(raw, false, MAX_JAILED_WASM_BYTES)?;
                    inspect_wasm_module(&bytes, &format!("{path}/wasm_path"))?;
                    modules.insert(raw.clone(), Arc::from(bytes));
                } else if let Some(inline) = &src.wasm_inline {
                    inspect_inline_wasm_module(inline, &format!("{path}/wasm_inline"))?;
                }
            }
        }
        options.preloaded_wasm_modules = Some(Arc::new(modules));
        Ok(())
    }

    pub(super) fn validate_spec_hook_paths(&self, spec: &Spec) -> Result<(), SandboxError> {
        let check_hooks = |hooks: Option<&HooksConfig>| -> Result<(), SandboxError> {
            if let Some(h) = hooks {
                for slot in [&h.before_request, &h.after_response].into_iter().flatten() {
                    if let Some(path) = slot.path.as_deref() {
                        self.jail.validate_readable_capped(
                            path,
                            self.config.allow_object_store,
                            MAX_YAML_BYTES,
                        )?;
                    }
                }
            }
            Ok(())
        };

        check_hooks(spec.hooks.as_ref())?;
        for step in &spec.setup {
            check_hooks(step.hooks.as_ref())?;
        }
        for step in &spec.teardown {
            check_hooks(step.hooks.as_ref())?;
        }
        if let Some(step) = spec.auth.as_ref().and_then(|a| a.step.as_ref()) {
            check_hooks(step.hooks.as_ref())?;
        }
        for scenario in &spec.scenarios {
            for step in &scenario.steps {
                check_hooks(step.hooks.as_ref())?;
            }
        }
        Ok(())
    }

    pub(super) fn validate_json_file_paths_capped_for_wasm(
        &self,
        value: &serde_json::Value,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        let check = |path_val: &str| -> Result<(), SandboxError> {
            if has_unresolved_env && path_val.contains("${") {
                return Ok(());
            }
            self.jail
                .validate_readable_capped(path_val, false, MAX_JAILED_WASM_BYTES)
        };
        match value {
            serde_json::Value::String(path_val) => check(path_val),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(path_val) = item.as_str() {
                        check(path_val)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub(super) fn validate_spec_wasm_modules(
        &self,
        spec: &Spec,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        let mut checked_paths: BTreeSet<String> = BTreeSet::new();
        for (block_path, hooks) in loadbench_core::config::spec_hooks_blocks(spec) {
            for (field, src) in hooks.sources() {
                let path = format!("{block_path}/{field}");
                if let Some(raw) = &src.wasm_path {
                    if has_unresolved_env && raw.contains("${") {
                        continue;
                    }
                    if !checked_paths.insert(raw.clone()) {
                        continue;
                    }
                    let bytes = self
                        .jail
                        .read_bytes_capped(raw, false, MAX_JAILED_WASM_BYTES)?;
                    inspect_wasm_module(&bytes, &format!("{path}/wasm_path"))?;
                } else if let Some(inline) = &src.wasm_inline {
                    if has_unresolved_env && inline.contains("${") {
                        continue;
                    }
                    inspect_inline_wasm_module(inline, &format!("{path}/wasm_inline"))?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_document_wasm_modules(
        &self,
        doc: &serde_json::Value,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        use serde_json::Value;
        let mut blocks: Vec<(String, &Value)> = Vec::new();
        if let Some(h) = doc.get("hooks").filter(|v| !v.is_null()) {
            blocks.push(("/hooks".to_string(), h));
        }
        for section in ["setup", "teardown"] {
            if let Some(steps) = doc.get(section).and_then(Value::as_array) {
                for (idx, step) in steps.iter().enumerate() {
                    if let Some(h) = step.get("hooks").filter(|v| !v.is_null()) {
                        blocks.push((format!("/{section}/{idx}/hooks"), h));
                    }
                }
            }
        }
        if let Some(h) = doc
            .get("auth")
            .and_then(|a| a.get("step"))
            .and_then(|s| s.get("hooks"))
            .filter(|v| !v.is_null())
        {
            blocks.push(("/auth/step/hooks".to_string(), h));
        }
        if let Some(scenarios) = doc.get("scenarios").and_then(Value::as_array) {
            for (s_idx, scenario) in scenarios.iter().enumerate() {
                if let Some(steps) = scenario.get("steps").and_then(Value::as_array) {
                    for (st_idx, step) in steps.iter().enumerate() {
                        if let Some(h) = step.get("hooks").filter(|v| !v.is_null()) {
                            blocks.push((format!("/scenarios/{s_idx}/steps/{st_idx}/hooks"), h));
                        }
                    }
                }
            }
        }

        let mut checked_paths: BTreeSet<String> = BTreeSet::new();
        for (block_path, hooks) in blocks {
            for field in ["before_request", "after_response"] {
                let Some(obj) = hooks.get(field).and_then(Value::as_object) else {
                    continue;
                };
                if let Some(raw) = obj.get("wasm_path").and_then(Value::as_str) {
                    if has_unresolved_env && raw.contains("${") {
                        continue;
                    }
                    if !checked_paths.insert(raw.to_string()) {
                        continue;
                    }
                    let bytes = self
                        .jail
                        .read_bytes_capped(raw, false, MAX_JAILED_WASM_BYTES)?;
                    inspect_wasm_module(&bytes, &format!("{block_path}/{field}/wasm_path"))?;
                } else if let Some(inline) = obj.get("wasm_inline").and_then(Value::as_str) {
                    if has_unresolved_env && inline.contains("${") {
                        continue;
                    }
                    inspect_inline_wasm_module(
                        inline,
                        &format!("{block_path}/{field}/wasm_inline"),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Key-level hook gate shared by the YAML pre-flight and JSON scans.
    pub(super) fn check_hook_key(
        &self,
        key_lower: &str,
        hook_ctx: HookScanCtx,
    ) -> Result<(), SandboxError> {
        if WASM_HOOK_KEYS.contains(&key_lower) {
            if !self.config.allow_wasm {
                return Err(SandboxError::WasmDisabled);
            }
            return Ok(());
        }
        if self.config.allow_rhai {
            return Ok(());
        }
        if key_lower == "rhai" {
            return Err(SandboxError::RhaiDisabled);
        }
        if RHAI_FORBIDDEN_KEYS.contains(&key_lower) && !self.config.allow_wasm {
            return Err(SandboxError::RhaiDisabled);
        }
        // `--allow-wasm` without `--allow-rhai`: Rhai source keys inside a hook value.
        if hook_ctx == HookScanCtx::InHookSourceObject
            && (key_lower == "script" || key_lower == "path")
        {
            return Err(SandboxError::RhaiDisabled);
        }
        Ok(())
    }

    /// Structural hook value check: a bare string or `{script|path}` is Rhai.
    pub(super) fn check_json_hook_value(
        &self,
        value: &serde_json::Value,
    ) -> Result<(), SandboxError> {
        let (rhai, wasm) = json_hook_kinds(value);
        self.check_hook_value_kinds(rhai, wasm)
    }

    pub(super) fn check_yaml_hook_value(&self, node: &MarkedYaml<'_>) -> Result<(), SandboxError> {
        let (rhai, wasm) = yaml_hook_kinds(node);
        self.check_hook_value_kinds(rhai, wasm)
    }

    fn check_hook_value_kinds(&self, rhai: bool, wasm: bool) -> Result<(), SandboxError> {
        match (
            rhai && !self.config.allow_rhai,
            wasm && !self.config.allow_wasm,
        ) {
            (true, true) => Err(SandboxError::RhaiAndWasmDisabled),
            (true, false) => Err(SandboxError::RhaiDisabled),
            (false, true) => Err(SandboxError::WasmDisabled),
            (false, false) => Ok(()),
        }
    }

    /// Classify a whole `hooks` block before any key-level scan so the error names the
    /// disallowed runtime(s) regardless of key order.
    pub(super) fn check_json_hooks_block(
        &self,
        block: &serde_json::Value,
    ) -> Result<(), SandboxError> {
        let (mut rhai, mut wasm) = (false, false);
        if let serde_json::Value::Object(map) = block {
            for (k, v) in map {
                let k = k.to_ascii_lowercase();
                if k == "before_request" || k == "after_response" {
                    let (r, w) = json_hook_kinds(v);
                    rhai |= r;
                    wasm |= w;
                }
            }
        }
        self.check_hook_value_kinds(rhai, wasm)
    }

    pub(super) fn check_yaml_hooks_block(
        &self,
        block: &MarkedYaml<'_>,
    ) -> Result<(), SandboxError> {
        let (mut rhai, mut wasm) = (false, false);
        if let YamlData::Mapping(map) = &block.data {
            for (k, v) in map {
                if let YamlData::Value(Scalar::String(key)) = &k.data {
                    let key = key.to_ascii_lowercase();
                    if key == "before_request" || key == "after_response" {
                        let (r, w) = yaml_hook_kinds(v);
                        rhai |= r;
                        wasm |= w;
                    }
                }
            }
        }
        self.check_hook_value_kinds(rhai, wasm)
    }
}

/// `(needs_rhai, has_wasm)` for one hook value (JSON).
fn json_hook_kinds(value: &serde_json::Value) -> (bool, bool) {
    match value {
        serde_json::Value::Object(map) => (
            map.keys().any(|k| {
                let k = k.to_ascii_lowercase();
                k == "script" || k == "path"
            }),
            map.keys()
                .any(|k| WASM_HOOK_KEYS.contains(&k.to_ascii_lowercase().as_str())),
        ),
        serde_json::Value::Null => (false, false),
        _ => (true, false),
    }
}

/// `(needs_rhai, has_wasm)` for one hook value (YAML).
fn yaml_hook_kinds(node: &MarkedYaml<'_>) -> (bool, bool) {
    match &node.data {
        YamlData::Mapping(map) => {
            let keys: Vec<String> = map
                .keys()
                .filter_map(|k| match &k.data {
                    YamlData::Value(Scalar::String(key)) => Some(key.to_ascii_lowercase()),
                    _ => None,
                })
                .collect();
            (
                keys.iter().any(|k| k == "script" || k == "path"),
                keys.iter().any(|k| WASM_HOOK_KEYS.contains(&k.as_str())),
            )
        }
        YamlData::Value(Scalar::Null) => (false, false),
        _ => (true, false),
    }
}

/// Structurally inspect a WASM hook module with the ABI v1 compiler (no `start` function,
/// only `loadbench` imports, memory / table limits). Errors never contain module bytes.
#[cfg(feature = "wasm-hooks")]
fn inspect_wasm_module(bytes: &[u8], path: &str) -> Result<(), SandboxError> {
    loadbench_core::scripting::WasmHook::compile(
        bytes,
        loadbench_core::scripting::WasmHookConfig::default(),
    )
    .map(|_| ())
    .map_err(|err| SandboxError::WasmModuleRejected {
        path: path.to_string(),
        reason: err.to_string(),
    })
}

#[cfg(not(feature = "wasm-hooks"))]
fn inspect_wasm_module(_bytes: &[u8], _path: &str) -> Result<(), SandboxError> {
    Err(SandboxError::WasmDisabled)
}

#[cfg(feature = "wasm-hooks")]
fn inspect_inline_wasm_module(b64: &str, path: &str) -> Result<(), SandboxError> {
    let bytes = loadbench_core::scripting::WasmHook::decode_inline(b64).map_err(|err| {
        SandboxError::WasmModuleRejected {
            path: path.to_string(),
            reason: err.to_string(),
        }
    })?;
    inspect_wasm_module(&bytes, path)
}

#[cfg(not(feature = "wasm-hooks"))]
fn inspect_inline_wasm_module(_b64: &str, _path: &str) -> Result<(), SandboxError> {
    Err(SandboxError::WasmDisabled)
}
