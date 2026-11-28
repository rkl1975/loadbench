//! Workload lifecycle execution: `setup`, periodic `auth.refresh_interval` via `arc-swap`,
//! and best-effort `teardown` bounded by `timeouts.graceful_stop` with two-stage `SIGINT`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;
use serde_json_path::JsonPath;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::checks::{CheckFailure, CompiledJsonPathCheck, compile_jsonpath};
use crate::config::{AuthConfig, CheckConfig, ConfigError, ExtractConfig, StepConfig};
use crate::feeders::template::{CompiledTemplate, TemplateContext, TemplateError};
use crate::safety::{Redactor, SsrfPolicy, is_sensitive_field_name};
use crate::transport::{
    RequestBody, ShutdownController, TransportError, TransportPool, TransportRequest,
    TransportResponse, VuCookieJar, execute_with_redirects,
};

/// Shared lock-free variable map updated by `setup` and background `auth` refreshes.
pub type SharedVars = Arc<ArcSwap<TemplateContext>>;

/// Errors raised during `setup`, `auth`, or step compilation/execution.
#[derive(Debug, Error)]
pub enum LifecycleError {
    #[error("configuration error in lifecycle step: {0}")]
    Config(#[from] ConfigError),
    #[error("template error in '{field}': {source}")]
    Template {
        field: String,
        #[source]
        source: TemplateError,
    },
    #[error("invalid HTTP method '{method}': {detail}")]
    InvalidMethod { method: String, detail: String },
    #[error("invalid target URI '{uri}': {detail}")]
    InvalidUri { uri: String, detail: String },
    #[error("invalid HTTP header '{name}': {detail}")]
    InvalidHeader { name: String, detail: String },
    #[error("transport error in step '{step}': {source}")]
    Transport {
        step: String,
        #[source]
        source: TransportError,
    },
    #[error("step '{step}' failed HTTP status {status}")]
    HttpStatus { step: String, status: u16 },
    #[error("step '{step}' check failed: {source}")]
    Check {
        step: String,
        #[source]
        source: CheckFailure,
    },
    #[error("step '{step}' failed to extract '{var}': {reason}")]
    Extract {
        step: String,
        var: String,
        reason: String,
    },
}

/// Pre-compiled extractor for a scenario/lifecycle step.
#[derive(Debug, Clone)]
pub struct CompiledExtractor {
    pub name: String,
    pub expr: String,
    pub path: JsonPath,
    pub secret: bool,
}

/// Pre-compiled check for a scenario/lifecycle step.
#[derive(Debug, Clone)]
pub struct CompiledCheck {
    pub status: Option<u16>,
    pub jsonpath: Option<CompiledJsonPathCheck>,
}

/// Pre-compiled HTTP step ready for zero-reparse hot-path rendering and evaluation.
#[derive(Debug, Clone)]
pub struct CompiledStep {
    pub label: String,
    pub method: Method,
    pub raw_path: String,
    pub path_template: CompiledTemplate,
    pub headers: Vec<(String, CompiledTemplate)>,
    pub body_template: Option<CompiledTemplate>,
    pub is_json_body: bool,
    pub extracts: Vec<CompiledExtractor>,
    pub checks: Vec<CompiledCheck>,
}

impl CompiledStep {
    /// Compile a [`StepConfig`] into a [`CompiledStep`].
    pub fn compile(
        step: &StepConfig,
        step_idx: usize,
        instance_path: &str,
    ) -> Result<Self, LifecycleError> {
        let (method_str, raw_path) = step.http_method_and_path(instance_path)?;
        let method = Method::from_bytes(method_str.as_bytes()).map_err(|e| {
            LifecycleError::InvalidMethod {
                method: method_str.to_string(),
                detail: e.to_string(),
            }
        })?;
        let label =
            crate::metrics::derive_step_label(step.name.as_deref(), step_idx, method_str, raw_path);
        let path_template =
            CompiledTemplate::compile(raw_path).map_err(|source| LifecycleError::Template {
                field: format!("{instance_path}/path"),
                source,
            })?;

        let mut headers = Vec::with_capacity(step.headers.len());
        for (k, v) in &step.headers {
            let tmpl = CompiledTemplate::compile(v).map_err(|source| LifecycleError::Template {
                field: format!("{instance_path}/headers/{k}"),
                source,
            })?;
            headers.push((k.clone(), tmpl));
        }

        let (body_template, is_json_body) = if let Some(json_val) = &step.json {
            let serialized =
                serde_json::to_string(json_val).map_err(|e| ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/json"),
                    message: format!("failed to serialize json body: {e}"),
                })?;
            let tmpl = CompiledTemplate::compile(&serialized).map_err(|source| {
                LifecycleError::Template {
                    field: format!("{instance_path}/json"),
                    source,
                }
            })?;
            (Some(tmpl), true)
        } else if let Some(raw_body) = &step.body {
            let tmpl =
                CompiledTemplate::compile(raw_body).map_err(|source| LifecycleError::Template {
                    field: format!("{instance_path}/body"),
                    source,
                })?;
            (Some(tmpl), false)
        } else {
            (None, false)
        };

        let mut extracts = Vec::with_capacity(step.extract.len());
        for (var_name, ExtractConfig { path, secret }) in &step.extract {
            let compiled = compile_jsonpath(path, &format!("{instance_path}/extract/{var_name}"))?;
            extracts.push(CompiledExtractor {
                name: var_name.clone(),
                expr: path.clone(),
                path: compiled,
                secret: *secret,
            });
        }

        let mut checks = Vec::with_capacity(step.checks.len());
        for (idx, chk) in step.checks.iter().enumerate() {
            checks.push(compile_check(
                chk,
                &format!("{instance_path}/checks/{idx}"),
            )?);
        }

        Ok(Self {
            label,
            method,
            raw_path: raw_path.to_string(),
            path_template,
            headers,
            body_template,
            is_json_body,
            extracts,
            checks,
        })
    }

    /// Render this step into a [`TransportRequest`] using `target_base` and `ctx`.
    pub fn render_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(TransportRequest, String), LifecycleError> {
        let rendered_path = self
            .path_template
            .render(|k| ctx.get(k))
            .map_err(|source| LifecycleError::Template {
                field: format!("{}/path", self.label),
                source,
            })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
        })?;

        let mut headers = HeaderMap::new();
        for (name, tmpl) in &self.headers {
            let val_str =
                tmpl.render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/headers/{name}", self.label),
                        source,
                    })?;
            let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                LifecycleError::InvalidHeader {
                    name: name.clone(),
                    detail: e.to_string(),
                }
            })?;
            let hdr_val =
                HeaderValue::from_str(&val_str).map_err(|e| LifecycleError::InvalidHeader {
                    name: name.clone(),
                    detail: e.to_string(),
                })?;
            headers.insert(hdr_name, hdr_val);
        }

        let body = if let Some(body_tmpl) = &self.body_template {
            let rendered_body =
                body_tmpl
                    .render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/body", self.label),
                        source,
                    })?;
            if self.is_json_body && !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            RequestBody::Bytes(Bytes::from(rendered_body))
        } else {
            RequestBody::Empty
        };

        Ok((
            TransportRequest {
                method: self.method.clone(),
                uri,
                headers,
                body,
            },
            full_url,
        ))
    }
}

fn compile_check(check: &CheckConfig, instance_path: &str) -> Result<CompiledCheck, ConfigError> {
    let jsonpath = CompiledJsonPathCheck::compile(check, instance_path)?;
    Ok(CompiledCheck {
        status: check.status,
        jsonpath,
    })
}

/// Join `target_base` (e.g. `http://127.0.0.1:8080`) with a rendered `path_or_url`.
#[must_use]
pub fn join_target_and_path(target_base: &str, path_or_url: &str) -> String {
    if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
        return path_or_url.to_string();
    }
    let base = target_base.trim_end_matches('/');
    if path_or_url.is_empty() {
        return base.to_string();
    }
    if path_or_url.starts_with('/') {
        format!("{base}{path_or_url}")
    } else {
        format!("{base}/{path_or_url}")
    }
}

/// Evaluate pre-compiled checks against an HTTP status code and optional parsed JSON body.
pub fn evaluate_compiled_checks(
    checks: &[CompiledCheck],
    status: u16,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        if let Some(expected) = chk.status
            && status != expected
        {
            return Err(CheckFailure::StatusMismatch {
                expected,
                actual: status,
            });
        }
        if let Some(jp) = &chk.jsonpath {
            let body = json_body.ok_or_else(|| CheckFailure::MissingJsonBody {
                expr: jp.expr.clone(),
            })?;
            jp.evaluate(body)?;
        }
    }
    Ok(())
}

/// Extract JSONPath variables from `json_body`, returning `(name, value, is_secret)` pairs.
pub fn extract_from_json(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
) -> Result<Vec<(String, String, bool)>, LifecycleError> {
    if extracts.is_empty() {
        return Ok(Vec::new());
    }
    let body = json_body.ok_or_else(|| LifecycleError::Extract {
        step: step_label.to_string(),
        var: extracts[0].name.clone(),
        reason: "response body is not valid JSON".to_string(),
    })?;

    let mut out = Vec::with_capacity(extracts.len());
    for ext in extracts {
        let nodes = ext.path.query(body);
        let Some(first) = nodes.first() else {
            return Err(LifecycleError::Extract {
                step: step_label.to_string(),
                var: ext.name.clone(),
                reason: format!("jsonpath '{}' matched 0 nodes", ext.expr),
            });
        };
        let value_str = match first {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => {
                return Err(LifecycleError::Extract {
                    step: step_label.to_string(),
                    var: ext.name.clone(),
                    reason: format!("jsonpath '{}' matched null", ext.expr),
                });
            }
            other => serde_json::to_string(other).unwrap_or_default(),
        };
        out.push((ext.name.clone(), value_str, ext.secret));
    }
    Ok(out)
}

/// Execute a single compiled HTTP step on `pool` (using `execute_with_redirects` when `ssrf_policy`
/// is present).
pub async fn execute_compiled_step(
    pool: &TransportPool,
    vu_id: u64,
    slot: usize,
    req: TransportRequest,
    cookies: Option<&VuCookieJar>,
    ssrf_policy: Option<&SsrfPolicy>,
) -> Result<TransportResponse, TransportError> {
    if let Some(policy) = ssrf_policy {
        execute_with_redirects(pool, vu_id, slot, req, cookies, policy).await
    } else {
        pool.execute(vu_id, slot, req, cookies).await
    }
}

/// Two-stage `SIGINT` / shutdown coordinator.
///
/// - State `0`: Running normally.
/// - State `1`: First `SIGINT` (or graceful stop) -> stops load traffic and allows `teardown`
///   to run best-effort up to `timeouts.graceful_stop`.
/// - State `2`: Second `SIGINT` -> forces immediate hard-stop, aborting `teardown` as well.
#[derive(Debug)]
pub struct ShutdownSignal {
    state: AtomicU8,
    sigint_received: AtomicBool,
    tx: watch::Sender<u8>,
    rx: watch::Receiver<u8>,
    workload_shutdown: Arc<ShutdownController>,
    teardown_shutdown: Arc<ShutdownController>,
}

impl ShutdownSignal {
    /// Create a new [`ShutdownSignal`] bound to the workload and teardown [`ShutdownController`]s.
    #[must_use]
    pub fn new(
        workload_shutdown: Arc<ShutdownController>,
        teardown_shutdown: Arc<ShutdownController>,
    ) -> Arc<Self> {
        let (tx, rx) = watch::channel(0u8);
        Arc::new(Self {
            state: AtomicU8::new(0),
            sigint_received: AtomicBool::new(false),
            tx,
            rx,
            workload_shutdown,
            teardown_shutdown,
        })
    }

    /// Current signal stage (`0` = running, `1` = graceful stop, `2` = hard abort).
    #[must_use]
    pub fn stage(&self) -> u8 {
        self.state.load(Ordering::SeqCst)
    }

    /// Whether an OS `SIGINT` (via [`handle_sigint`](Self::handle_sigint)) triggered shutdown.
    #[must_use]
    pub fn sigint_triggered(&self) -> bool {
        self.sigint_received.load(Ordering::SeqCst)
    }

    /// Subscribe to stage transitions (`0 -> 1 -> 2`).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u8> {
        self.rx.clone()
    }

    /// Trigger graceful stop (first `SIGINT` or run completion / threshold fail / `abort_on`).
    pub fn trigger_graceful_stop(&self) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.workload_shutdown.trigger_shutdown();
            let _ = self.tx.send(1);
        }
    }

    /// Trigger immediate hard-stop (second `SIGINT`), aborting any in-flight `teardown`.
    pub fn trigger_hard_stop(&self) {
        let prev = self.state.swap(2, Ordering::SeqCst);
        if prev < 2 {
            self.workload_shutdown.trigger_shutdown();
            self.teardown_shutdown.trigger_shutdown();
            let _ = self.tx.send(2);
        }
    }

    /// Record an incoming `SIGINT` (1st -> graceful stop, 2nd -> hard stop).
    pub fn handle_sigint(&self) -> u8 {
        self.sigint_received.store(true, Ordering::SeqCst);
        if self.stage() == 0 {
            self.trigger_graceful_stop();
            1
        } else {
            self.trigger_hard_stop();
            2
        }
    }

    /// Spawn a background task listening for OS `SIGINT` (`Ctrl-C`).
    pub fn spawn_ctrl_c_listener(self: &Arc<Self>) -> JoinHandle<()> {
        let signal = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    break;
                }
                let stage = signal.handle_sigint();
                if stage >= 2 {
                    break;
                }
            }
        })
    }
}

/// Execute `setup` steps sequentially before load phases begin.
///
/// Extracted variables are inserted into `shared_vars` (via `ArcSwap`), and any sensitive
/// extracted values (`extract.secret` or sensitive field name) are registered in `redactor`.
pub async fn run_setup(
    setup: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
    cookies: Option<&VuCookieJar>,
) -> Result<(), LifecycleError> {
    if setup.is_empty() {
        return Ok(());
    }

    let mut ctx = (**shared_vars.load()).clone();
    for (idx, step) in setup.iter().enumerate() {
        let compiled = CompiledStep::compile(step, idx, &format!("/setup/{idx}"))?;
        let (req, _url) = compiled.render_request(target_base, &ctx)?;
        let resp = execute_compiled_step(pool, 0, 0, req, cookies, ssrf_policy)
            .await
            .map_err(|source| LifecycleError::Transport {
                step: compiled.label.clone(),
                source,
            })?;

        let status = resp.status.as_u16();
        let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

        if compiled.checks.is_empty() {
            if status >= 400 {
                return Err(LifecycleError::HttpStatus {
                    step: compiled.label,
                    status,
                });
            }
        } else {
            evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref()).map_err(
                |source| LifecycleError::Check {
                    step: compiled.label.clone(),
                    source,
                },
            )?;
        }

        let extracted = extract_from_json(&compiled.label, &compiled.extracts, json_body.as_ref())?;
        for (name, val, is_secret) in extracted {
            if is_secret || is_sensitive_field_name(&name) {
                redactor.add_global_secret(&val);
            }
            ctx.insert(name, val);
        }
    }

    shared_vars.store(Arc::new(ctx));
    Ok(())
}

/// Handle to the background `auth.refresh_interval` refresher task.
pub struct AuthRefresher {
    stop_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl AuthRefresher {
    /// Stop the background auth refresh task and await its completion.
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.handle.await;
    }
}

/// Execute `auth.step` once immediately (so initial tokens are available before traffic starts)
/// and spawn a background refresher running every `auth.refresh_interval` using `arc-swap`.
pub async fn start_auth_refresh(
    auth: &AuthConfig,
    target_base: &str,
    pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    shared_vars: SharedVars,
    redactor: Redactor,
) -> Result<AuthRefresher, LifecycleError> {
    let interval_dur = auth.refresh_interval_duration()?;
    let compiled = Arc::new(CompiledStep::compile(&auth.step, 0, "/auth/step")?);

    // Run initial auth step synchronously before load phases begin.
    run_auth_once(
        &compiled,
        target_base,
        &pool,
        ssrf_policy.as_ref(),
        &shared_vars,
        &redactor,
    )
    .await?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let target = target_base.to_string();
    let handle = tokio::spawn(async move {
        let start = tokio::time::Instant::now() + interval_dur;
        let mut ticker = tokio::time::interval_at(start, interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let _ = run_auth_once(
                        &compiled,
                        &target,
                        &pool,
                        ssrf_policy.as_ref(),
                        &shared_vars,
                        &redactor,
                    ).await;
                }
            }
        }
    });

    Ok(AuthRefresher { stop_tx, handle })
}

async fn run_auth_once(
    compiled: &CompiledStep,
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
) -> Result<(), LifecycleError> {
    let current = shared_vars.load();
    let (req, _url) = compiled.render_request(target_base, &current)?;
    let resp = execute_compiled_step(pool, 0, 0, req, None, ssrf_policy)
        .await
        .map_err(|source| LifecycleError::Transport {
            step: compiled.label.clone(),
            source,
        })?;

    let status = resp.status.as_u16();
    let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

    if compiled.checks.is_empty() {
        if status >= 400 {
            return Err(LifecycleError::HttpStatus {
                step: compiled.label.clone(),
                status,
            });
        }
    } else {
        evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref()).map_err(
            |source| LifecycleError::Check {
                step: compiled.label.clone(),
                source,
            },
        )?;
    }

    let extracted = extract_from_json(&compiled.label, &compiled.extracts, json_body.as_ref())?;
    let mut next_ctx = (**shared_vars.load()).clone();
    for (name, val, is_secret) in extracted {
        if is_secret || is_sensitive_field_name(&name) {
            redactor.add_global_secret(&val);
        }
        next_ctx.insert(name, val);
    }
    shared_vars.store(Arc::new(next_ctx));
    Ok(())
}

/// Summary of best-effort `teardown` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeardownReport {
    pub attempted_steps: usize,
    pub succeeded_steps: usize,
    pub failed_steps: usize,
    pub timed_out: bool,
    pub hard_aborted: bool,
    pub errors: Vec<String>,
}

/// Execute `teardown` steps best-effort, bounded by `graceful_stop` and aborted immediately
/// if a second `SIGINT` (`signal.stage() >= 2`) arrives.
#[allow(clippy::too_many_arguments)]
pub async fn run_teardown(
    teardown: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
    graceful_stop: Duration,
    signal: &ShutdownSignal,
) -> TeardownReport {
    if teardown.is_empty() || signal.stage() >= 2 {
        return TeardownReport {
            hard_aborted: signal.stage() >= 2,
            ..Default::default()
        };
    }

    let mut stage_rx = signal.subscribe();
    let exec_fut = execute_teardown_steps(
        teardown,
        target_base,
        pool,
        ssrf_policy,
        shared_vars,
        redactor,
    );

    tokio::select! {
        biased;
        _ = wait_for_hard_stop(&mut stage_rx) => {
            TeardownReport {
                hard_aborted: true,
                ..Default::default()
            }
        }
        _ = tokio::time::sleep(graceful_stop) => {
            TeardownReport {
                timed_out: true,
                ..Default::default()
            }
        }
        report = exec_fut => report,
    }
}

async fn wait_for_hard_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() < 2 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn execute_teardown_steps(
    teardown: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
) -> TeardownReport {
    let mut report = TeardownReport::default();
    let mut ctx = (**shared_vars.load()).clone();

    for (idx, step) in teardown.iter().enumerate() {
        report.attempted_steps += 1;
        let compiled = match CompiledStep::compile(step, idx, &format!("/teardown/{idx}")) {
            Ok(c) => c,
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
                continue;
            }
        };

        let (req, _) = match compiled.render_request(target_base, &ctx) {
            Ok(r) => r,
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
                continue;
            }
        };

        match execute_compiled_step(pool, 0, 0, req, None, ssrf_policy).await {
            Ok(resp) => {
                let status = resp.status.as_u16();
                let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                if let Err(err) =
                    evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref())
                {
                    report.failed_steps += 1;
                    report.errors.push(redactor.scrub_str(&err.to_string()));
                } else if compiled.checks.is_empty() && status >= 400 {
                    report.failed_steps += 1;
                    report.errors.push(format!(
                        "teardown step '{}' returned HTTP {status}",
                        compiled.label
                    ));
                } else {
                    if let Ok(extracted) =
                        extract_from_json(&compiled.label, &compiled.extracts, json_body.as_ref())
                    {
                        for (name, val, is_secret) in extracted {
                            if is_secret || is_sensitive_field_name(&name) {
                                redactor.add_global_secret(&val);
                            }
                            ctx.insert(name, val);
                        }
                    }
                    report.succeeded_steps += 1;
                }
            }
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
            }
        }
    }

    report
}

/// Create an initial [`SharedVars`] seeded with optional static key-value pairs.
#[must_use]
pub fn new_shared_vars(initial: BTreeMap<String, String>) -> SharedVars {
    let mut ctx = TemplateContext::new();
    for (k, v) in initial {
        ctx.insert(k, v);
    }
    Arc::new(ArcSwap::from_pointee(ctx))
}
