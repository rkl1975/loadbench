//! Sandboxed `rhai` hook runtime with one `Engine` per thread and `set_max_operations` cap.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rhai::{AST, ASTNode, CallFnOptions, Dynamic, Engine, EvalAltResult, Expr, Map, Scope};
use ring::{digest, hmac};
use thiserror::Error;

/// Default maximum number of Rhai operations per hook invocation.
pub const DEFAULT_MAX_OPERATIONS: u64 = 10_000;

/// Errors returned by sandboxed Rhai hook compilation or execution.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RhaiHookError {
    #[error("failed to compile rhai hook: {0}")]
    Compile(String),
    #[error("rhai hook exceeded maximum operations cap ({limit})")]
    OperationsLimitExceeded { limit: u64 },
    #[error("rhai hook execution failed: {0}")]
    Runtime(String),
    #[error("invalid branch directive returned by rhai hook: {0}")]
    InvalidBranchResult(String),
    #[error("rhai scripting hooks are rejected in MCP mode")]
    McpSandboxRejected,
}

/// Resource and execution limits applied to the thread-local Rhai `Engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RhaiHookConfig {
    pub max_operations: u64,
    pub max_call_levels: usize,
    pub max_expr_depth: usize,
    pub max_function_expr_depth: usize,
    pub max_string_size: usize,
    pub max_array_size: usize,
    pub max_map_size: usize,
}

impl Default for RhaiHookConfig {
    fn default() -> Self {
        Self {
            max_operations: DEFAULT_MAX_OPERATIONS,
            max_call_levels: 16,
            max_expr_depth: 32,
            max_function_expr_depth: 32,
            max_string_size: 64 * 1024,
            max_array_size: 1024,
            max_map_size: 1024,
        }
    }
}

impl RhaiHookConfig {
    /// Create a configuration with a custom `max_operations` cap and default structural limits.
    pub fn with_max_operations(max_operations: u64) -> Self {
        Self {
            max_operations,
            ..Self::default()
        }
    }
}

/// Dynamic branching directive produced by a `before_request` or `after_response` hook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BranchAction {
    /// Proceed normally with the current step.
    #[default]
    Continue,
    /// Skip the current step (in `before_request`) or remaining steps as configured.
    SkipStep,
    /// Jump to a named step within the current scenario.
    JumpToStep(String),
    /// Abort the current VU iteration with a reason.
    AbortIteration(String),
}

/// Mutable HTTP request context passed into `before_request` hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub vars: BTreeMap<String, String>,
}

/// HTTP response context passed into `after_response` hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct RequestState {
    request: HookRequest,
    branch: BranchAction,
}

#[derive(Debug, Clone)]
struct RequestHandle(Arc<Mutex<RequestState>>);

#[derive(Debug, Clone)]
struct ResponseState {
    response: HookResponse,
    branch: BranchAction,
}

#[derive(Debug, Clone)]
struct ResponseHandle(Arc<Mutex<ResponseState>>);

impl RequestHandle {
    fn get_method(&mut self) -> String {
        self.0.lock().expect("request lock").request.method.clone()
    }

    fn set_method(&mut self, method: String) {
        self.0.lock().expect("request lock").request.method = method;
    }

    fn get_path(&mut self) -> String {
        self.0.lock().expect("request lock").request.path.clone()
    }

    fn set_path(&mut self, path: String) {
        self.0.lock().expect("request lock").request.path = path;
    }

    fn get_body(&mut self) -> String {
        self.0.lock().expect("request lock").request.body.clone()
    }

    fn set_body(&mut self, body: String) {
        self.0.lock().expect("request lock").request.body = body;
    }

    fn get_headers(&mut self) -> Map {
        let guard = self.0.lock().expect("request lock");
        headers_to_rhai_map(&guard.request.headers)
    }

    fn get_vars(&mut self) -> Map {
        let guard = self.0.lock().expect("request lock");
        btree_to_rhai_map(&guard.request.vars)
    }

    fn header(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("request lock");
        guard
            .request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn set_header(&mut self, name: &str, value: &str) {
        let mut guard = self.0.lock().expect("request lock");
        guard
            .request
            .headers
            .retain(|k, _| !k.eq_ignore_ascii_case(name));
        guard
            .request
            .headers
            .insert(name.to_string(), value.to_string());
    }

    fn remove_header(&mut self, name: &str) {
        self.0
            .lock()
            .expect("request lock")
            .request
            .headers
            .retain(|k, _| !k.eq_ignore_ascii_case(name));
    }

    fn var(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("request lock");
        guard.request.vars.get(name).cloned().unwrap_or_default()
    }

    fn set_var(&mut self, name: &str, value: &str) {
        self.0
            .lock()
            .expect("request lock")
            .request
            .vars
            .insert(name.to_string(), value.to_string());
    }

    fn skip(&mut self) {
        self.0.lock().expect("request lock").branch = BranchAction::SkipStep;
    }

    fn jump_to(&mut self, step: &str) {
        self.0.lock().expect("request lock").branch = BranchAction::JumpToStep(step.to_string());
    }

    fn abort(&mut self, reason: &str) {
        self.0.lock().expect("request lock").branch =
            BranchAction::AbortIteration(reason.to_string());
    }
}

impl ResponseHandle {
    fn get_status(&mut self) -> i64 {
        i64::from(self.0.lock().expect("response lock").response.status)
    }

    fn get_body(&mut self) -> String {
        self.0.lock().expect("response lock").response.body.clone()
    }

    fn get_headers(&mut self) -> Map {
        let guard = self.0.lock().expect("response lock");
        headers_to_rhai_map(&guard.response.headers)
    }

    fn get_vars(&mut self) -> Map {
        let guard = self.0.lock().expect("response lock");
        btree_to_rhai_map(&guard.response.vars)
    }

    fn header(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("response lock");
        guard
            .response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn var(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("response lock");
        guard.response.vars.get(name).cloned().unwrap_or_default()
    }

    fn set_var(&mut self, name: &str, value: &str) {
        self.0
            .lock()
            .expect("response lock")
            .response
            .vars
            .insert(name.to_string(), value.to_string());
    }

    fn skip(&mut self) {
        self.0.lock().expect("response lock").branch = BranchAction::SkipStep;
    }

    fn jump_to(&mut self, step: &str) {
        self.0.lock().expect("response lock").branch = BranchAction::JumpToStep(step.to_string());
    }

    fn abort(&mut self, reason: &str) {
        self.0.lock().expect("response lock").branch =
            BranchAction::AbortIteration(reason.to_string());
    }
}

fn btree_to_rhai_map(map: &BTreeMap<String, String>) -> Map {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone().into(), Dynamic::from(v.clone()));
    }
    out
}

fn headers_to_rhai_map(map: &BTreeMap<String, String>) -> Map {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.to_ascii_lowercase().into(), Dynamic::from(v.clone()));
    }
    out
}

/// Return the current Unix epoch timestamp in milliseconds.
pub fn unix_timestamp_ms() -> i64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(ms).unwrap_or(i64::MAX)
}

/// Compute lowercase hexadecimal HMAC-SHA256(`secret`, `message`).
pub fn hmac_sha256_hex(secret: &str, message: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, message.as_bytes());
    bytes_to_lower_hex(tag.as_ref())
}

/// Compute standard Base64 HMAC-SHA256(`secret`, `message`).
pub fn hmac_sha256_base64(secret: &str, message: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, message.as_bytes());
    BASE64_STANDARD.encode(tag.as_ref())
}

/// Compute lowercase hexadecimal SHA-256(`input`).
pub fn sha256_hex(input: &str) -> String {
    let sum = digest::digest(&digest::SHA256, input.as_bytes());
    bytes_to_lower_hex(sum.as_ref())
}

/// Encode `input` as standard Base64.
pub fn base64_encode(input: &str) -> String {
    BASE64_STANDARD.encode(input.as_bytes())
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

thread_local! {
    static THREAD_ENGINE: RefCell<Engine> = RefCell::new(build_sandboxed_engine());
}

fn build_sandboxed_engine() -> Engine {
    let mut engine = Engine::new();

    // Disable stdout/debug side channels and dynamic `eval`.
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});
    engine.disable_symbol("eval");

    // Register cryptographic, encoding, and timestamp helpers (pure-Rust, no I/O).
    engine.register_fn("hmac_sha256_hex", hmac_sha256_hex);
    engine.register_fn("hmac_sha256_base64", hmac_sha256_base64);
    engine.register_fn("sha256_hex", sha256_hex);
    engine.register_fn("base64_encode", base64_encode);
    engine.register_fn("unix_timestamp_ms", unix_timestamp_ms);

    // Register RequestHandle API.
    engine
        .register_type_with_name::<RequestHandle>("Request")
        .register_get_set(
            "method",
            RequestHandle::get_method,
            RequestHandle::set_method,
        )
        .register_get_set("path", RequestHandle::get_path, RequestHandle::set_path)
        .register_get_set("body", RequestHandle::get_body, RequestHandle::set_body)
        .register_get("headers", RequestHandle::get_headers)
        .register_get("vars", RequestHandle::get_vars)
        .register_fn("header", RequestHandle::header)
        .register_fn("set_header", RequestHandle::set_header)
        .register_fn("remove_header", RequestHandle::remove_header)
        .register_fn("get_var", RequestHandle::var)
        .register_fn("set_var", RequestHandle::set_var)
        .register_fn("skip", RequestHandle::skip)
        .register_fn("jump_to", RequestHandle::jump_to)
        .register_fn("abort", RequestHandle::abort);

    // Register ResponseHandle API.
    engine
        .register_type_with_name::<ResponseHandle>("Response")
        .register_get("status", ResponseHandle::get_status)
        .register_get("body", ResponseHandle::get_body)
        .register_get("headers", ResponseHandle::get_headers)
        .register_get("vars", ResponseHandle::get_vars)
        .register_fn("header", ResponseHandle::header)
        .register_fn("get_var", ResponseHandle::var)
        .register_fn("set_var", ResponseHandle::set_var)
        .register_fn("skip", ResponseHandle::skip)
        .register_fn("jump_to", ResponseHandle::jump_to)
        .register_fn("abort", ResponseHandle::abort);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminates_runaway_infinite_loop_at_operation_cap() {
        let hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                loop {}
            }
            "#,
            RhaiHookConfig::with_max_operations(500),
        )
        .expect("compile loop hook");

        let mut req = HookRequest {
            method: "GET".to_string(),
            path: "/health".to_string(),
            ..Default::default()
        };

        let err = hook
            .run_before_request(&mut req)
            .expect_err("infinite loop must terminate at operation cap");
        assert_eq!(err, RhaiHookError::OperationsLimitExceeded { limit: 500 });
    }

    #[test]
    fn exposes_zero_filesystem_or_network_or_eval_access() {
        let disallowed_scripts = [
            r#"fn before_request(req) { open_file("/etc/passwd"); }"#,
            r#"fn before_request(req) { read_file("/etc/passwd"); }"#,
            r#"fn before_request(req) { write_file("/tmp/x", "y"); }"#,
            r#"fn before_request(req) { http_get("http://127.0.0.1"); }"#,
            r#"fn before_request(req) { tcp_connect("127.0.0.1:80"); }"#,
            r#"fn before_request(req) { eval("1 + 1"); }"#,
        ];

        for src in disallowed_scripts {
            let err = match RhaiHook::compile(src, RhaiHookConfig::default()) {
                Err(compile_err) => compile_err,
                Ok(hook) => {
                    let mut req = HookRequest::default();
                    hook.run_before_request(&mut req)
                        .expect_err("I/O and eval functions must not exist in sandbox")
                }
            };
            assert!(
                matches!(err, RhaiHookError::Compile(_) | RhaiHookError::Runtime(_)),
                "expected Compile or Runtime error for `{src}`, got {err:?}"
            );
        }
    }

    #[test]
    fn before_request_hmac_sha256_signing_mutates_header() {
        let hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                let payload = req.method + "\n" + req.path + "\n" + req.body;
                let sig_hex = hmac_sha256_hex(req.get_var("hmac_secret"), payload);
                let sig_b64 = hmac_sha256_base64(req.get_var("hmac_secret"), payload);
                req.set_header("x-signature-hex", sig_hex);
                req.set_header("x-signature-b64", sig_b64);
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile signing hook");

        let mut req = HookRequest {
            method: "POST".to_string(),
            path: "/v1/orders".to_string(),
            body: r#"{"id":42}"#.to_string(),
            vars: BTreeMap::from([("hmac_secret".to_string(), "super-secret".to_string())]),
            ..Default::default()
        };

        let branch = hook.run_before_request(&mut req).expect("run signing hook");
        assert_eq!(branch, BranchAction::Continue);

        let expected_payload = "POST\n/v1/orders\n{\"id\":42}";
        assert_eq!(
            req.headers.get("x-signature-hex").map(String::as_str),
            Some(hmac_sha256_hex("super-secret", expected_payload).as_str())
        );
        assert_eq!(
            req.headers.get("x-signature-b64").map(String::as_str),
            Some(hmac_sha256_base64("super-secret", expected_payload).as_str())
        );
    }

    #[test]
    fn after_response_hmac_verification_and_dynamic_branching() {
        let hook = RhaiHook::compile(
            r#"
            fn after_response(resp) {
                let expected = hmac_sha256_hex(resp.get_var("hmac_secret"), resp.body);
                if resp.header("x-signature") != expected {
                    return #{ action: "abort", reason: "bad response signature" };
                }
                if resp.status == 202 {
                    return "jump:poll_status";
                }
                if resp.status == 204 {
                    resp.skip();
                    return;
                }
                resp.set_var("verified", "true");
                "continue"
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile after_response hook");

        let body = r#"{"ok":true}"#.to_string();
        let valid_sig = hmac_sha256_hex("k1", &body);

        // 1. Valid 200 -> Continue + var set
        let mut resp_ok = HookResponse {
            status: 200,
            headers: BTreeMap::from([("x-signature".to_string(), valid_sig.clone())]),
            body: body.clone(),
            vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
        };
        assert_eq!(
            hook.run_after_response(&mut resp_ok).expect("200"),
            BranchAction::Continue
        );
        assert_eq!(
            resp_ok.vars.get("verified").map(String::as_str),
            Some("true")
        );

        // 2. Valid 202 -> JumpToStep("poll_status")
        let mut resp_jump = HookResponse {
            status: 202,
            headers: BTreeMap::from([("x-signature".to_string(), valid_sig.clone())]),
            body: body.clone(),
            vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
        };
        assert_eq!(
            hook.run_after_response(&mut resp_jump).expect("202"),
            BranchAction::JumpToStep("poll_status".to_string())
        );

        // 3. Valid 204 -> SkipStep via resp.skip()
        let mut resp_skip = HookResponse {
            status: 204,
            headers: BTreeMap::from([("x-signature".to_string(), valid_sig)]),
            body: body.clone(),
            vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
        };
        assert_eq!(
            hook.run_after_response(&mut resp_skip).expect("204"),
            BranchAction::SkipStep
        );

        // 4. Tampered signature -> AbortIteration
        let mut resp_bad = HookResponse {
            status: 200,
            headers: BTreeMap::from([("x-signature".to_string(), "deadbeef".to_string())]),
            body,
            vars: BTreeMap::from([("hmac_secret".to_string(), "k1".to_string())]),
        };
        assert_eq!(
            hook.run_after_response(&mut resp_bad).expect("bad sig"),
            BranchAction::AbortIteration("bad response signature".to_string())
        );
    }

    #[test]
    fn thread_local_engines_execute_compiled_hook_concurrently() {
        let hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                let sig = hmac_sha256_hex("thread-key", req.path);
                req.set_header("x-sig", sig);
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile hook");

        let mut handles = Vec::new();
        for i in 0..4 {
            let h = hook.clone();
            handles.push(std::thread::spawn(move || {
                let mut req = HookRequest {
                    method: "GET".to_string(),
                    path: format!("/items/{i}"),
                    ..Default::default()
                };
                h.run_before_request(&mut req).expect("thread hook");
                assert_eq!(
                    req.headers.get("x-sig").map(String::as_str),
                    Some(hmac_sha256_hex("thread-key", &format!("/items/{i}")).as_str())
                );
            }));
        }

        for h in handles {
            h.join().expect("join thread");
        }
    }

    #[test]
    fn unix_timestamp_ms_is_available_in_sandboxed_hooks() {
        let hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                let ts = unix_timestamp_ms();
                req.set_var("ts", ts.to_string());
                req.set_header("x-timestamp", ts.to_string());
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile timestamp hook");

        let mut req = HookRequest::default();
        hook.run_before_request(&mut req)
            .expect("run timestamp hook");
        let ts_val: i64 = req
            .vars
            .get("ts")
            .expect("ts var")
            .parse()
            .expect("integer timestamp");
        assert!(ts_val > 1_700_000_000_000);
        assert_eq!(
            req.headers.get("x-timestamp").map(String::as_str),
            Some(req.vars.get("ts").unwrap().as_str())
        );
    }

    #[test]
    fn headers_are_case_insensitive_and_deduplicated_while_vars_preserve_case() {
        let hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                let existing = req.header("X-API-KEY");
                let from_map = req.headers["x-api-key"];
                req.set_var("SeenKey", existing + ":" + from_map);
                req.set_header("x-api-key", "rotated_secret_999");
                req.remove_header("X-REMOVE-ME");
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile header hook");

        let mut req = HookRequest {
            headers: BTreeMap::from([
                ("X-Api-Key".to_string(), "initial_secret_123".to_string()),
                ("x-remove-me".to_string(), "bye".to_string()),
            ]),
            ..Default::default()
        };
        hook.run_before_request(&mut req).expect("run header hook");
        assert_eq!(
            req.vars.get("SeenKey").map(String::as_str),
            Some("initial_secret_123:initial_secret_123")
        );
        // Case-variant duplicate must be removed.
        assert!(!req.headers.contains_key("X-Api-Key"));
        assert_eq!(
            req.headers.get("x-api-key").map(String::as_str),
            Some("rotated_secret_999")
        );
        assert!(!req.headers.contains_key("x-remove-me"));

        let resp_hook = RhaiHook::compile(
            r#"
            fn after_response(resp) {
                resp.set_var("SigCheck", resp.header("X-SIGNATURE") + ":" + resp.headers["x-signature"]);
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile resp header hook");
        let mut resp = HookResponse {
            status: 200,
            headers: BTreeMap::from([("X-Signature".to_string(), "abc123".to_string())]),
            ..Default::default()
        };
        resp_hook
            .run_after_response(&mut resp)
            .expect("run resp header hook");
        assert_eq!(
            resp.vars.get("SigCheck").map(String::as_str),
            Some("abc123:abc123")
        );
    }

    #[test]
    fn static_jump_targets_extracts_all_forms_and_ignores_comments() {
        let hook = RhaiHook::compile(
            r#"
            // resp.jump_to("commented_out_step");
            /* return "jump:also_commented"; */
            fn after_response(resp) {
                if resp.status == 202 {
                    resp.jump_to("step_a");
                    return;
                }
                if resp.status == 203 {
                    return "jump:step_b";
                }
                if resp.status == 204 {
                    return #{ action: "jump", step: "step_c" };
                }
                if resp.status == 205 {
                    return #{ action: "jump_to_step", step: "step_d" };
                }
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile jump hook");

        let targets = hook.static_jump_targets();
        assert_eq!(
            targets,
            vec![
                "step_a".to_string(),
                "step_b".to_string(),
                "step_c".to_string(),
                "step_d".to_string(),
            ]
        );
    }

    #[test]
    fn before_request_preserves_vars_and_headers_on_runtime_error_and_ops_limit() {
        let rt_hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                req.set_var("api_token", "var_secret_rt_1");
                req.set_header("Authorization", "Bearer hdr_secret_rt_2");
                throw "boom";
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile runtime error hook");
        let mut req_rt = HookRequest::default();
        let err_rt = rt_hook
            .run_before_request(&mut req_rt)
            .expect_err("throw must return Runtime error");
        assert!(matches!(err_rt, RhaiHookError::Runtime(_)));
        assert_eq!(
            req_rt.vars.get("api_token").map(String::as_str),
            Some("var_secret_rt_1")
        );
        assert_eq!(
            req_rt.headers.get("Authorization").map(String::as_str),
            Some("Bearer hdr_secret_rt_2")
        );

        let ops_hook = RhaiHook::compile(
            r#"
            fn before_request(req) {
                req.set_var("api_token", "var_secret_ops_1");
                req.set_header("X-Api-Key", "hdr_secret_ops_2");
                loop {}
            }
            "#,
            RhaiHookConfig::with_max_operations(50),
        )
        .expect("compile ops limit hook");
        let mut req_ops = HookRequest::default();
        let err_ops = ops_hook
            .run_before_request(&mut req_ops)
            .expect_err("loop must hit OperationsLimitExceeded");
        assert_eq!(
            err_ops,
            RhaiHookError::OperationsLimitExceeded { limit: 50 }
        );
        assert_eq!(
            req_ops.vars.get("api_token").map(String::as_str),
            Some("var_secret_ops_1")
        );
        assert_eq!(
            req_ops.headers.get("X-Api-Key").map(String::as_str),
            Some("hdr_secret_ops_2")
        );
    }

    #[test]
    fn after_response_preserves_vars_on_runtime_error_and_ops_limit() {
        let rt_hook = RhaiHook::compile(
            r#"
            fn after_response(resp) {
                resp.set_var("session_secret", "resp_var_secret_rt_1");
                throw "boom";
            }
            "#,
            RhaiHookConfig::default(),
        )
        .expect("compile after_response runtime error hook");
        let mut resp_rt = HookResponse {
            status: 200,
            ..Default::default()
        };
        let err_rt = rt_hook
            .run_after_response(&mut resp_rt)
            .expect_err("throw must return Runtime error");
        assert!(matches!(err_rt, RhaiHookError::Runtime(_)));
        assert_eq!(
            resp_rt.vars.get("session_secret").map(String::as_str),
            Some("resp_var_secret_rt_1")
        );

        let ops_hook = RhaiHook::compile(
            r#"
            fn after_response(resp) {
                resp.set_var("session_secret", "resp_var_secret_ops_2");
                loop {}
            }
            "#,
            RhaiHookConfig::with_max_operations(50),
        )
        .expect("compile after_response ops limit hook");
        let mut resp_ops = HookResponse {
            status: 200,
            ..Default::default()
        };
        let err_ops = ops_hook
            .run_after_response(&mut resp_ops)
            .expect_err("loop must hit OperationsLimitExceeded");
        assert_eq!(
            err_ops,
            RhaiHookError::OperationsLimitExceeded { limit: 50 }
        );
        assert_eq!(
            resp_ops.vars.get("session_secret").map(String::as_str),
            Some("resp_var_secret_ops_2")
        );
    }
}
