//! Two-stage shutdown coordination, `setup` execution, best-effort `teardown`, and shared
//! variable initialization.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::StepConfig;
use crate::feeders::template::TemplateContext;
use crate::safety::{Redactor, SsrfPolicy, is_sensitive_field_name};
use crate::transport::{ShutdownController, TransportPool, VuCookieJar};

use super::render::{
    evaluate_compiled_checks, execute_compiled_step, extract_from_response, header_map_to_pairs,
};
use super::types::{CompiledStep, LifecycleError, SharedVars};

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

        let extracted = extract_from_response(
            &compiled.label,
            &compiled.extracts,
            json_body.as_ref(),
            &header_map_to_pairs(&resp.headers),
        )?;
        for (name, val, is_secret) in extracted {
            if is_secret || is_sensitive_field_name(&name) {
                redactor.add_header_secret(&val);
            }
            ctx.insert(name, val);
        }
    }

    shared_vars.store(Arc::new(ctx));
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
                    if let Ok(extracted) = extract_from_response(
                        &compiled.label,
                        &compiled.extracts,
                        json_body.as_ref(),
                        &header_map_to_pairs(&resp.headers),
                    ) {
                        for (name, val, is_secret) in extracted {
                            if is_secret || is_sensitive_field_name(&name) {
                                redactor.add_header_secret(&val);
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
