use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use rhai::module_resolvers::DummyModuleResolver;
use rhai::{AST, ASTNode, CallFnOptions, Dynamic, Engine, EvalAltResult, Expr, Map, Scope};

use super::config::{RhaiHookConfig, RhaiHookError};
use super::handles::{
    RequestHandle, RequestState, ResponseHandle, ResponseState, register_handles,
};
use crate::common::{
    BranchAction, HookRequest, HookResponse, base64_encode, hmac_sha256_base64, hmac_sha256_hex,
    sha256_hex, unix_timestamp_ms,
};

thread_local! {
    static THREAD_ENGINE: RefCell<Engine> = RefCell::new(build_sandboxed_engine());
}

fn build_sandboxed_engine() -> Engine {
    let mut engine = Engine::new();

    // Disable stdout/debug side channels, dynamic `eval`, and filesystem module imports.
    engine.set_module_resolver(DummyModuleResolver::new());
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});
    engine.disable_symbol("eval");

    // Register cryptographic, encoding, and timestamp helpers (pure-Rust, no I/O).
    engine.register_fn("hmac_sha256_hex", hmac_sha256_hex);
    engine.register_fn("hmac_sha256_base64", hmac_sha256_base64);
    engine.register_fn("sha256_hex", sha256_hex);
    engine.register_fn("base64_encode", base64_encode);
    engine.register_fn("unix_timestamp_ms", unix_timestamp_ms);

    register_handles(&mut engine);

    engine
}

fn apply_limits(engine: &mut Engine, config: &RhaiHookConfig) {
    engine.set_max_operations(config.max_operations);
    engine.set_max_call_levels(config.max_call_levels);
    engine.set_max_expr_depths(config.max_expr_depth, config.max_function_expr_depth);
    engine.set_max_string_size(config.max_string_size);
    engine.set_max_array_size(config.max_array_size);
    engine.set_max_map_size(config.max_map_size);
}

/// Compiled, thread-safe (`Send + Sync`) Rhai hook executed on thread-local `Engine` instances.
#[derive(Debug, Clone)]
pub struct RhaiHook {
    ast: Arc<AST>,
    config: RhaiHookConfig,
}

impl RhaiHook {
    /// Compile a Rhai hook script using the current thread's sandboxed `Engine`.
    pub fn compile(source: &str, config: RhaiHookConfig) -> Result<Self, RhaiHookError> {
        let ast = THREAD_ENGINE.with(|cell| {
            let mut engine = cell.borrow_mut();
            apply_limits(&mut engine, &config);
            engine
                .compile(source)
                .map_err(|err| RhaiHookError::Compile(err.to_string()))
        })?;

        Ok(Self {
            ast: Arc::new(ast),
            config,
        })
    }

    /// Return the configured execution limits for this hook.
    pub fn config(&self) -> RhaiHookConfig {
        self.config
    }

    /// Extract statically determinable `JumpToStep` target step names from this hook's AST.
    #[must_use]
    pub fn static_jump_targets(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut targets = Vec::new();
        let mut record = |target: &str| {
            if !target.is_empty() && seen.insert(target.to_string()) {
                targets.push(target.to_string());
            }
        };

        self.ast.walk(&mut |nodes| {
            if let Some(ASTNode::Expr(expr)) = nodes.last() {
                match expr {
                    Expr::MethodCall(call, _) | Expr::FnCall(call, _)
                        if call.name == "jump_to" && call.args.len() == 1 =>
                    {
                        if let Some(target) = expr_string_literal(&call.args[0]) {
                            record(&target);
                        }
                    }
                    Expr::StringConstant(s, _) => {
                        if let Some(target) = s.strip_prefix("jump:") {
                            record(target);
                        }
                    }
                    Expr::Map(items, _) => {
                        let mut action: Option<String> = None;
                        let mut step: Option<String> = None;
                        for (ident, val_expr) in &items.0 {
                            let val = expr_string_literal(val_expr);
                            if ident.name == "action" {
                                action = val;
                            } else if ident.name == "step" {
                                step = val;
                            }
                        }
                        for (k, v) in &items.1 {
                            let val = v.clone().try_cast::<String>();
                            if k == "action" {
                                action = val;
                            } else if k == "step" {
                                step = val;
                            }
                        }
                        if matches!(action.as_deref(), Some("jump" | "jump_to_step"))
                            && let Some(target) = step
                        {
                            record(&target);
                        }
                    }
                    Expr::DynamicConstant(dyn_val, _) => {
                        if let Some(s) = dyn_val.clone().try_cast::<String>() {
                            if let Some(target) = s.strip_prefix("jump:") {
                                record(target);
                            }
                        } else if let Some(map) = dyn_val.clone().try_cast::<Map>() {
                            let action = map
                                .get("action")
                                .and_then(|v| v.clone().try_cast::<String>());
                            let step = map.get("step").and_then(|v| v.clone().try_cast::<String>());
                            if matches!(action.as_deref(), Some("jump" | "jump_to_step"))
                                && let Some(target) = step
                            {
                                record(&target);
                            }
                        }
                    }
                    _ => {}
                }
            }
            true
        });

        targets
    }

    /// Execute the `before_request` hook (or top-level script with `req` in scope).
    pub fn run_before_request(
        &self,
        request: &mut HookRequest,
    ) -> Result<BranchAction, RhaiHookError> {
        let handle = RequestHandle(Arc::new(Mutex::new(RequestState {
            request: request.clone(),
            branch: BranchAction::Continue,
        })));

        let has_fn = self.has_fn("before_request", 1);
        let result = THREAD_ENGINE.with(|cell| {
            let mut engine = cell.borrow_mut();
            apply_limits(&mut engine, &self.config);
            let mut scope = Scope::new();
            if has_fn {
                engine.call_fn_with_options::<Dynamic>(
                    CallFnOptions::new().eval_ast(false),
                    &mut scope,
                    &self.ast,
                    "before_request",
                    (handle.clone(),),
                )
            } else {
                scope.push("req", handle.clone());
                engine.eval_ast_with_scope::<Dynamic>(&mut scope, &self.ast)
            }
        });

        let state = handle.0.lock().expect("request lock");
        *request = state.request.clone();
        let value = result.map_err(|err| map_eval_error(*err, self.config.max_operations))?;
        resolve_branch_action(value, &state.branch)
    }

    /// Execute the `after_response` hook (or top-level script with `resp` in scope).
    pub fn run_after_response(
        &self,
        response: &mut HookResponse,
    ) -> Result<BranchAction, RhaiHookError> {
        let handle = ResponseHandle(Arc::new(Mutex::new(ResponseState {
            response: response.clone(),
            branch: BranchAction::Continue,
        })));

        let has_fn = self.has_fn("after_response", 1);
        let result = THREAD_ENGINE.with(|cell| {
            let mut engine = cell.borrow_mut();
            apply_limits(&mut engine, &self.config);
            let mut scope = Scope::new();
            if has_fn {
                engine.call_fn_with_options::<Dynamic>(
                    CallFnOptions::new().eval_ast(false),
                    &mut scope,
                    &self.ast,
                    "after_response",
                    (handle.clone(),),
                )
            } else {
                scope.push("resp", handle.clone());
                engine.eval_ast_with_scope::<Dynamic>(&mut scope, &self.ast)
            }
        });

        let state = handle.0.lock().expect("response lock");
        *response = state.response.clone();
        let value = result.map_err(|err| map_eval_error(*err, self.config.max_operations))?;
        resolve_branch_action(value, &state.branch)
    }

    fn has_fn(&self, name: &str, arity: usize) -> bool {
        self.ast
            .iter_functions()
            .any(|f| f.name == name && f.params.len() == arity)
    }
}

fn expr_string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::StringConstant(s, _) => Some(s.to_string()),
        Expr::DynamicConstant(d, _) => d.clone().try_cast::<String>(),
        _ => None,
    }
}

fn map_eval_error(err: EvalAltResult, limit: u64) -> RhaiHookError {
    match err {
        EvalAltResult::ErrorTooManyOperations(_) => {
            RhaiHookError::OperationsLimitExceeded { limit }
        }
        other => RhaiHookError::Runtime(other.to_string()),
    }
}

fn resolve_branch_action(
    value: Dynamic,
    ctx_branch: &BranchAction,
) -> Result<BranchAction, RhaiHookError> {
    if value.is_unit() {
        return Ok(ctx_branch.clone());
    }

    if let Some(s) = value.clone().try_cast::<String>() {
        return parse_branch_string(&s);
    }

    if let Some(map) = value.clone().try_cast::<Map>() {
        let action = map
            .get("action")
            .and_then(|v| v.clone().try_cast::<String>())
            .ok_or_else(|| {
                RhaiHookError::InvalidBranchResult("branch map must contain string 'action'".into())
            })?;
        return match action.as_str() {
            "continue" => Ok(BranchAction::Continue),
            "skip" | "skip_step" => Ok(BranchAction::SkipStep),
            "jump" | "jump_to_step" => {
                let step = map
                    .get("step")
                    .and_then(|v| v.clone().try_cast::<String>())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RhaiHookError::InvalidBranchResult(
                            "jump action requires non-empty 'step'".into(),
                        )
                    })?;
                Ok(BranchAction::JumpToStep(step))
            }
            "abort" | "abort_iteration" => {
                let reason = map
                    .get("reason")
                    .and_then(|v| v.clone().try_cast::<String>())
                    .unwrap_or_else(|| "aborted by script".to_string());
                Ok(BranchAction::AbortIteration(reason))
            }
            other => Err(RhaiHookError::InvalidBranchResult(format!(
                "unknown branch action '{other}'"
            ))),
        };
    }

    // Non-branch return values (e.g. a trailing expression) fall back to the context branch
    // if the script didn't return a branch directive explicitly.
    Ok(ctx_branch.clone())
}

fn parse_branch_string(raw: &str) -> Result<BranchAction, RhaiHookError> {
    if raw == "continue" {
        Ok(BranchAction::Continue)
    } else if raw == "skip" || raw == "skip_step" {
        Ok(BranchAction::SkipStep)
    } else if let Some(step) = raw.strip_prefix("jump:") {
        if step.is_empty() {
            return Err(RhaiHookError::InvalidBranchResult(
                "jump:<step> requires a non-empty step name".into(),
            ));
        }
        Ok(BranchAction::JumpToStep(step.to_string()))
    } else if raw == "abort" {
        Ok(BranchAction::AbortIteration(
            "aborted by script".to_string(),
        ))
    } else if let Some(reason) = raw.strip_prefix("abort:") {
        Ok(BranchAction::AbortIteration(reason.to_string()))
    } else {
        Err(RhaiHookError::InvalidBranchResult(format!(
            "unrecognized branch directive '{raw}'"
        )))
    }
}
