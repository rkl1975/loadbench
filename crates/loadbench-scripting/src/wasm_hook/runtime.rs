use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use wasmi::{
    CompilationMode, Config, EnforcedLimits, Engine, ExternType, Linker, Module, Store, TrapCode,
    ValType,
};

use super::abi::{EXPORT_MEMORY, build_linker, validate_imports};
use super::config::{
    HookCtx, HostState, MAX_BRANCH_CALLS, MAX_TABLE_ELEMENTS, MAX_WASM_INLINE_BYTES,
    MAX_WASM_MODULE_BYTES, WASM_ABI_VERSION, WasmHookConfig, WasmHookError,
};
use crate::common::{BranchAction, HookRequest, HookResponse};

const EXPORT_BEFORE_REQUEST: &str = "before_request";
const EXPORT_AFTER_RESPONSE: &str = "after_response";

struct WasmHookInner {
    engine: Engine,
    module: Module,
    linker: Linker<HostState>,
    module_size: usize,
    has_before_request: bool,
    has_after_response: bool,
}

/// Compiled, thread-safe (`Send + Sync`, cheap to clone) WASM hook module.
#[derive(Clone)]
pub struct WasmHook {
    inner: Arc<WasmHookInner>,
    config: WasmHookConfig,
}

impl fmt::Debug for WasmHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmHook")
            .field("module_size", &self.inner.module_size)
            .field("has_before_request", &self.inner.has_before_request)
            .field("has_after_response", &self.inner.has_after_response)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WasmHook {
    /// Validate and compile a `.wasm` module against the `loadbench` ABI v1.
    ///
    /// # Errors
    ///
    /// - [`WasmHookError::ModuleTooLarge`] if `bytes` exceeds [`MAX_WASM_MODULE_BYTES`].
    /// - [`WasmHookError::Compile`] if the module is invalid, declares a `start` function, or
    ///   cannot be instantiated within the store limits (e.g. too many table elements).
    /// - [`WasmHookError::ForbiddenImport`] for any import outside the ABI v1.
    /// - [`WasmHookError::MissingExport`] if no valid hook export / required `memory` is found.
    /// - [`WasmHookError::MemoryLimitExceeded`] if the initial memory exceeds the cap.
    pub fn compile(bytes: &[u8], config: WasmHookConfig) -> Result<Self, WasmHookError> {
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(WasmHookError::ModuleTooLarge {
                size: bytes.len(),
                limit: MAX_WASM_MODULE_BYTES,
            });
        }

        let mut wasm_config = Config::default();
        wasm_config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .allow_start_fn(false)
            .set_max_recursion_depth(config.effective_call_depth())
            .enforced_limits(EnforcedLimits::strict());
        let engine = Engine::new(&wasm_config);
        // Validate the whole binary before translation: wasmi's translator debug-asserts on
        // some invalid bodies (e.g. an opcode after a function's final `end`, found by
        // fuzzing), so untrusted bytes must never reach `Module::new` unvalidated.
        Module::validate(&engine, bytes).map_err(|err| WasmHookError::Compile(err.to_string()))?;
        let module =
            Module::new(&engine, bytes).map_err(|err| WasmHookError::Compile(err.to_string()))?;

        let needs_memory = validate_imports(&module)?;
        let has_before_request = validate_hook_export(&module, EXPORT_BEFORE_REQUEST)?;
        let has_after_response = validate_hook_export(&module, EXPORT_AFTER_RESPONSE)?;
        if !has_before_request && !has_after_response {
            return Err(WasmHookError::MissingExport(format!(
                "module must export `{EXPORT_BEFORE_REQUEST}` or `{EXPORT_AFTER_RESPONSE}` \
                 with type () -> i32"
            )));
        }
        if needs_memory
            && !matches!(
                module.get_export(EXPORT_MEMORY),
                Some(ExternType::Memory(_))
            )
        {
            return Err(WasmHookError::MissingExport(format!(
                "module imports pointer-taking host functions and must export `{EXPORT_MEMORY}`"
            )));
        }

        let linker = build_linker(&engine)?;
        let hook = Self {
            inner: Arc::new(WasmHookInner {
                engine,
                module,
                linker,
                module_size: bytes.len(),
                has_before_request,
                has_after_response,
            }),
            config,
        };

        // Dry-run instantiation surfaces memory/table limit violations at load time.
        let mut store = hook.new_store(HookCtx::None)?;
        if let Err(err) = hook
            .inner
            .linker
            .instantiate_and_start(&mut store, &hook.inner.module)
        {
            let state = store.data();
            return Err(if state.limiter.memory_denied {
                WasmHookError::MemoryLimitExceeded
            } else if err.as_trap_code() == Some(TrapCode::OutOfFuel) {
                WasmHookError::FuelExhausted {
                    limit: hook.config.max_fuel,
                }
            } else if state.limiter.table_denied {
                WasmHookError::Compile(format!(
                    "table exceeds the {MAX_TABLE_ELEMENTS} element limit: {err}"
                ))
            } else {
                WasmHookError::Compile(format!("instantiation failed: {err}"))
            });
        }

        Ok(hook)
    }

    /// Decode a standard-base64 inline module (ASCII whitespace ignored).
    ///
    /// # Errors
    ///
    /// [`WasmHookError::InvalidInline`] if the input is not valid base64 or decodes to more
    /// than [`MAX_WASM_INLINE_BYTES`].
    pub fn decode_inline(b64: &str) -> Result<Vec<u8>, WasmHookError> {
        let max_encoded = MAX_WASM_INLINE_BYTES.div_ceil(3) * 4;
        let compact: Vec<u8> = b64
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .take(max_encoded + 1)
            .collect();
        if compact.len() > max_encoded {
            return Err(WasmHookError::InvalidInline(format!(
                "inline module exceeds the {MAX_WASM_INLINE_BYTES} byte limit"
            )));
        }
        let decoded = BASE64_STANDARD
            .decode(&compact)
            .map_err(|err| WasmHookError::InvalidInline(err.to_string()))?;
        if decoded.len() > MAX_WASM_INLINE_BYTES {
            return Err(WasmHookError::InvalidInline(format!(
                "inline module is {} bytes, exceeding the {MAX_WASM_INLINE_BYTES} byte limit",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    /// Whether the module exports `before_request`.
    #[must_use]
    pub fn has_before_request(&self) -> bool {
        self.inner.has_before_request
    }

    /// Whether the module exports `after_response`.
    #[must_use]
    pub fn has_after_response(&self) -> bool {
        self.inner.has_after_response
    }

    /// Return the configured execution limits for this hook.
    #[must_use]
    pub fn config(&self) -> WasmHookConfig {
        self.config
    }

    /// Execute `before_request`. Returns [`BranchAction::Continue`] without running anything if
    /// the module does not export it. Mutations are written back to `request` even on error
    /// (matching `RhaiHook`).
    ///
    /// # Errors
    ///
    /// See [`WasmHookError`]; never panics on guest input.
    pub fn run_before_request(
        &self,
        request: &mut HookRequest,
    ) -> Result<BranchAction, WasmHookError> {
        if !self.inner.has_before_request {
            return Ok(BranchAction::Continue);
        }
        let (ctx, result) =
            self.invoke(HookCtx::Request(request.clone()), EXPORT_BEFORE_REQUEST)?;
        if let HookCtx::Request(updated) = ctx {
            *request = updated;
        }
        result
    }

    /// Execute `after_response`. Returns [`BranchAction::Continue`] without running anything if
    /// the module does not export it. Mutations (vars) are written back to `response` even on
    /// error (matching `RhaiHook`).
    ///
    /// # Errors
    ///
    /// See [`WasmHookError`]; never panics on guest input.
    pub fn run_after_response(
        &self,
        response: &mut HookResponse,
    ) -> Result<BranchAction, WasmHookError> {
        if !self.inner.has_after_response {
            return Ok(BranchAction::Continue);
        }
        let (ctx, result) =
            self.invoke(HookCtx::Response(response.clone()), EXPORT_AFTER_RESPONSE)?;
        if let HookCtx::Response(updated) = ctx {
            *response = updated;
        }
        result
    }

    fn new_store(&self, ctx: HookCtx) -> Result<Store<HostState>, WasmHookError> {
        let mut store = Store::new(&self.inner.engine, HostState::new(ctx, &self.config));
        store.limiter(|state| &mut state.limiter);
        store
            .set_fuel(self.config.max_fuel)
            .map_err(|err| WasmHookError::HostCall(err.to_string()))?;
        Ok(store)
    }

    /// Run `export` in a fresh store. The outer `Err` means the store could not be created (the
    /// context is lost and nothing should be written back); otherwise the (possibly mutated)
    /// context is returned alongside the invocation result.
    fn invoke(
        &self,
        ctx: HookCtx,
        export: &str,
    ) -> Result<(HookCtx, Result<BranchAction, WasmHookError>), WasmHookError> {
        let mut store = self.new_store(ctx)?;
        let outcome = self
            .inner
            .linker
            .instantiate_and_start(&mut store, &self.inner.module)
            .and_then(|instance| instance.get_typed_func::<(), i32>(&store, export))
            .and_then(|func| func.call(&mut store, ()));
        let state = store.into_data();

        let result = if state.branch_overflow {
            Err(WasmHookError::InvalidBranch(format!(
                "more than {MAX_BRANCH_CALLS} branch calls in one invocation"
            )))
        } else {
            match outcome {
                Ok(0) => Ok(state.branch.clone()),
                Ok(other) => Err(WasmHookError::InvalidBranch(format!(
                    "`{export}` returned reserved value {other}; \
                     ABI v{WASM_ABI_VERSION} defines only 0"
                ))),
                Err(err) => Err(self.map_runtime_error(&err, &state)),
            }
        };
        Ok((state.ctx, result))
    }

    fn map_runtime_error(&self, err: &wasmi::Error, state: &HostState) -> WasmHookError {
        if err.as_trap_code() == Some(TrapCode::OutOfFuel) {
            WasmHookError::FuelExhausted {
                limit: self.config.max_fuel,
            }
        } else if state.limiter.memory_denied {
            WasmHookError::MemoryLimitExceeded
        } else if state.limiter.table_denied {
            WasmHookError::Trap(format!(
                "table exceeded the {MAX_TABLE_ELEMENTS} element limit: {err}"
            ))
        } else {
            WasmHookError::Trap(err.to_string())
        }
    }
}

/// Returns `true` if `name` is exported with type `() -> i32`, `false` if absent.
fn validate_hook_export(module: &Module, name: &str) -> Result<bool, WasmHookError> {
    match module.get_export(name) {
        None => Ok(false),
        Some(ExternType::Func(ty)) if ty.params().is_empty() && ty.results() == [ValType::I32] => {
            Ok(true)
        }
        Some(_) => Err(WasmHookError::MissingExport(format!(
            "`{name}` must be a function of type () -> i32"
        ))),
    }
}
