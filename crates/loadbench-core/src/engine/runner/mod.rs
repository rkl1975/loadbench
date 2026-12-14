//! Multi-scenario workload runner: weighted selection, `extract` chaining,
//! `think_time` distributions, per-VU cookie isolation, feeders, retries, and `abort_on`.

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::Ordering;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

#[cfg(test)]
use serde_json::Value;
use tokio::sync::watch;

use crate::config::Spec;
#[cfg(test)]
use crate::config::{ConfigError, ExecutorKind, ExtractFailurePolicy, PhaseConfig};
#[cfg(test)]
use crate::engine::lifecycle::ShutdownSignal;
use crate::engine::lifecycle::{
    AuthRefresher, CompiledStepKind, join_target_and_path, run_setup, run_teardown,
    start_auth_refresh,
};
use crate::engine::pacer::{PacerConfig, PhaseSchedule, run_phase_controlled};
use crate::feeders::{Feeder, FeederOutcome};
#[cfg(all(test, any(feature = "protocols", feature = "http3")))]
use crate::metrics::MetricKey;
#[cfg(test)]
use crate::metrics::StatusClass;
use crate::metrics::error_ring::RawErrorSample;
#[cfg(test)]
use crate::metrics::histogram::new_u64_aggregate;
use crate::metrics::{CounterDelta, PhaseStamp};
#[cfg(all(test, feature = "protocols"))]
use crate::protocols::ProtocolConnector;
use crate::safety::{EffectivePolicy, EphemeralTaintGuard, Redactor, SsrfPolicy};
#[cfg(test)]
use crate::transport::ShutdownController;
use crate::transport::{TransportConfig, VuCookieJar};

mod dispatch;
mod helpers;
mod hooks;
mod init;
mod runtime;
mod snapshot;
mod telemetry;
mod thresholds;
mod types;

#[cfg(test)]
mod tests;

#[cfg(feature = "scripting")]
pub use hooks::validate_spec_rhai_hooks;
#[cfg(feature = "wasm-hooks")]
pub use hooks::validate_spec_wasm_hooks;
pub use snapshot::latency_stats_from_hist;
pub use thresholds::{
    evaluate_run_thresholds, evaluate_run_thresholds_detailed, evaluate_thresholds_with_stats,
};
pub use types::{
    BreakerMargin, DEFAULT_ABORT_ON_MIN_SAMPLES, DetailedRunSummary, DryRunSummary, ErrorTailEntry,
    LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP, LatencyStatsMs, LiveMetricsSnapshot,
    MAX_STEP_JUMPS_PER_ITERATION, RateOverrideOutcome, RunSummary, RunThresholdOutcome,
    RunnerError, RunnerOptions, ScenarioRunStats, SmokeStepTrace, SmokeTrace, StepLatencySnapshot,
    TeardownSummary, ThinkTime,
};

#[cfg(test)]
use dispatch::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
use dispatch::{
    LoadStepMode, SmokeStepMode, StepDispatchFlow, StepExecCtx, StepExecutionMode, execute_step,
};
#[cfg(feature = "protocols")]
use helpers::ensure_grpc_pool;
use helpers::{
    AtomicCounterGuard, build_phase_schedule, dispatch_lag_p99_ms, phase_has_zero_workload,
    record_agg_counters, record_dispatch_lag, wait_for_hard_stop, wait_for_stop,
};
use hooks::{hooks_sandbox_check, spec_has_rhai_hooks};
#[cfg(test)]
use init::register_step_sensitive_headers;
use runtime::RunnerRuntime;
use telemetry::start_telemetry_run;
use types::{CompiledScenario, CompiledScenarioStep};

/// End-to-end scenario runner coordinating `setup`, `auth`, `phases`, `teardown`, and metrics.
pub struct ScenarioRunner {
    spec: Spec,
    effective_policy: EffectivePolicy,
    runtime: Arc<RunnerRuntime>,
    sleep_zero_work_phases: bool,
}

impl ScenarioRunner {
    /// Construct a [`ScenarioRunner`] from a validated [`Spec`], [`EffectivePolicy`],
    /// optional [`SsrfPolicy`], [`Redactor`], and [`TransportConfig`].
    pub async fn new(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
    ) -> Result<Self, RunnerError> {
        Self::new_with_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            RunnerOptions::default(),
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] with explicit [`RunnerOptions`], opening configured feeders.
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_options(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        options: RunnerOptions,
    ) -> Result<Self, RunnerError> {
        crate::config::check_spec_features(&spec)?;
        hooks_sandbox_check(
            spec_has_rhai_hooks(&spec),
            options.allow_scripting,
            crate::config::spec_has_wasm_hooks(&spec),
            options.allow_wasm,
        )?;

        let feeders = init::open_spec_feeders(
            &spec,
            &effective_policy,
            ssrf_policy.as_ref(),
            &redactor,
            &transport_config,
            &dns,
            &options,
        )
        .await?;
        Self::new_with_feeders_and_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
            options,
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] using pre-opened [`Feeder`] instances (e.g. opened via `cap-std`).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_feeders(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        feeders: Vec<(String, Arc<Feeder>)>,
    ) -> Result<Self, RunnerError> {
        Self::new_with_feeders_and_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
            RunnerOptions::default(),
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] using pre-opened [`Feeder`] instances and [`RunnerOptions`]
    /// (e.g. pre-loaded `cap_std` gRPC descriptors for MCP or `ProtoBundle` for cluster workers).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_feeders_and_options(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        feeders: Vec<(String, Arc<Feeder>)>,
        options: RunnerOptions,
    ) -> Result<Self, RunnerError> {
        let sleep_zero_work_phases = options.sleep_zero_work_phases;
        let runtime = init::build_runner_runtime(
            &spec,
            &effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
            options,
        )
        .await?;
        Ok(Self {
            spec,
            effective_policy,
            runtime,
            sleep_zero_work_phases,
        })
    }

    /// Control whether Rhai scripting hooks are permitted (`true` by default).
    ///
    /// When `false`, specs containing `hooks` fail with
    /// `RunnerError::Scripting(RhaiHookError::McpSandboxRejected)` in `dry_run`,
    /// `run_smoke`, and `run`, while hookless specs continue to succeed.
    #[must_use]
    pub fn with_allow_scripting(self, allow: bool) -> Self {
        self.runtime.allow_scripting.store(allow, Ordering::SeqCst);
        self
    }

    /// Control whether WASM hooks are permitted (`true` by default, independent of Rhai).
    ///
    /// When `false`, specs containing WASM hook values fail with
    /// `RunnerError::WasmHook(WasmHookError::McpSandboxRejected)` in `dry_run`, `run_smoke`,
    /// and `run`.
    #[must_use]
    pub fn with_allow_wasm(self, allow: bool) -> Self {
        self.runtime.allow_wasm.store(allow, Ordering::SeqCst);
        self
    }

    fn ensure_scripting_allowed(&self) -> Result<(), RunnerError> {
        hooks_sandbox_check(
            self.runtime.has_rhai_hooks,
            self.runtime.allow_scripting.load(Ordering::SeqCst),
            self.runtime.has_wasm_hooks,
            self.runtime.allow_wasm.load(Ordering::SeqCst),
        )
    }

    /// Execute the full `setup` -> `auth` -> `phases` -> `teardown` lifecycle and return
    /// [`DetailedRunSummary`] with genuine histogram distributions, per-scenario stats,
    /// and threshold outcomes.
    pub async fn run_with_details(
        &self,
        install_ctrl_c: bool,
    ) -> Result<DetailedRunSummary, RunnerError> {
        let summary = self.run(install_ctrl_c).await?;
        let service_latency = self.service_latency_stats();
        let co_latency = self.co_latency_stats();
        let scenario_stats = self.scenario_stats();
        let (thresholds_passed, threshold_outcomes) = evaluate_thresholds_with_stats(
            &self.spec.thresholds,
            &summary,
            &service_latency,
            Some(&co_latency),
            Some(&scenario_stats),
        );
        Ok(DetailedRunSummary {
            summary,
            service_latency,
            co_latency,
            scenario_stats,
            thresholds_passed,
            threshold_outcomes,
        })
    }

    /// Execute `--dry-run`: compile everything, pull 1 preview row from each feeder,
    /// render step templates without sending any network traffic.
    pub async fn dry_run(&self) -> Result<DryRunSummary, RunnerError> {
        self.ensure_scripting_allowed()?;
        self.runtime.telemetry.validate_dry_run()?;

        let mut taint_guard = self.runtime.redactor.ephemeral_guard();
        let mut ctx = (**self.runtime.shared_vars.load()).clone();
        let mut feeder_cols = BTreeMap::new();
        for (name, feeder) in &self.runtime.feeders {
            feeder_cols.insert(name.clone(), feeder.headers().len());
            if let FeederOutcome::Row(row) = feeder.peek_row(0).await? {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(name, &row.values);
            }
        }

        let mut rendered_preview_urls = Vec::new();
        for sc in &self.runtime.scenarios {
            for st in &sc.steps {
                let preview = render_step_preview_url(
                    st,
                    st.compiled.target_base(&self.runtime.target_base),
                    &ctx,
                );
                rendered_preview_urls.push(taint_guard.scrub_url(&preview));
            }
        }

        Ok(DryRunSummary {
            target: taint_guard.scrub_url(&self.spec.target),
            scenarios: self.runtime.scenarios.len(),
            phases: self.spec.phases.len(),
            feeders: feeder_cols,
            rendered_preview_urls,
        })
    }

    /// Execute `--smoke`: 1 VU for 1 iteration, returning a redacted [`SmokeTrace`].
    pub async fn run_smoke(&self) -> Result<SmokeTrace, RunnerError> {
        self.ensure_scripting_allowed()?;
        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher = self.start_auth_if_configured().await?;

        #[cfg(feature = "protocols")]
        if crate::config::spec_requires_grpc(&self.spec)
            && self.runtime.max_grpc_connections != Some(0)
            && let Err(err) = ensure_grpc_pool(&self.runtime).await
        {
            if let Some(auth) = auth_refresher {
                auth.stop().await;
            }
            return Err(err);
        }

        let mut trace_steps = Vec::new();
        let mut all_ok = true;
        // Prefer the first active (weight > 0) scenario so `weight: 0` mutation scenarios are skipped.
        if let Some(sc) = self
            .runtime
            .scenarios
            .iter()
            .find(|sc| sc.weight > 0)
            .or_else(|| self.runtime.scenarios.first())
        {
            let mut taint_guard = self.runtime.redactor.ephemeral_guard();
            let mut ctx = (**self.runtime.shared_vars.load()).clone();
            bind_smoke_feeders(&self.runtime, &mut ctx, &mut taint_guard).await?;
            let cookies = self.runtime.cookies.get_or_create(0);

            let mut step_idx = 0usize;
            let mut jump_count = 0usize;
            while step_idx < sc.steps.len() {
                let st = &sc.steps[step_idx];
                let step_start = Instant::now();
                let mut exec_ctx = StepExecCtx {
                    scenario: sc,
                    cookies: &cookies,
                    ctx: &mut ctx,
                    taint_guard: &mut taint_guard,
                    step_idx: &mut step_idx,
                    jump_count: &mut jump_count,
                };
                match execute_step(
                    &self.runtime,
                    st,
                    &mut exec_ctx,
                    StepExecutionMode::Smoke(SmokeStepMode {
                        step_start,
                        trace_steps: &mut trace_steps,
                        all_ok: &mut all_ok,
                    }),
                )
                .await
                {
                    StepDispatchFlow::Continue => {}
                    StepDispatchFlow::NextStep => continue,
                    StepDispatchFlow::BreakLoop => break,
                    #[cfg(feature = "protocols")]
                    StepDispatchFlow::ReturnIteration => break,
                }
                step_idx += 1;
            }
        }

        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }
        let _ = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            self.runtime.graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        Ok(SmokeTrace {
            passed: all_ok,
            steps: trace_steps,
        })
    }

    /// Execute the full `setup` -> `auth` -> `phases` -> `teardown` lifecycle.
    pub async fn run(&self, install_ctrl_c: bool) -> Result<RunSummary, RunnerError> {
        self.ensure_scripting_allowed()?;
        let ctrl_c_handle = if install_ctrl_c {
            Some(self.runtime.shutdown_signal.spawn_ctrl_c_listener())
        } else {
            None
        };

        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher = self.start_auth_if_configured().await?;

        #[cfg(feature = "protocols")]
        if crate::config::spec_requires_grpc(&self.spec)
            && self.runtime.max_grpc_connections != Some(0)
            && let Err(err) = ensure_grpc_pool(&self.runtime).await
        {
            if let Some(auth) = auth_refresher {
                auth.stop().await;
            }
            if let Some(h) = ctrl_c_handle {
                h.abort();
            }
            return Err(err);
        }

        let graceful_stop = self.runtime.graceful_stop;
        let telemetry_handle = match start_telemetry_run(&self.runtime).await {
            Ok(h) => h,
            Err(err) => {
                if let Some(auth) = auth_refresher {
                    auth.stop().await;
                }
                if let Some(h) = ctrl_c_handle {
                    h.abort();
                }
                return Err(err);
            }
        };

        let (dispatch_cancel_rx, force_cancel_rx, cancel_bridge) =
            self.spawn_cancel_bridge(graceful_stop);

        self.runtime.live_clock_mut().start_run();
        let phases_result = self.run_phases(dispatch_cancel_rx, force_cancel_rx).await;

        #[cfg(feature = "protocols")]
        if let Some(ws) = &self.runtime.ws {
            ws.clients.close_all().await;
        }

        cancel_bridge.abort();
        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }

        telemetry_handle.finish(&self.runtime, graceful_stop).await;

        let teardown_report = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        if let Some(h) = ctrl_c_handle {
            h.abort();
        }

        let total_dropped = phases_result?;
        Ok(self.build_run_summary(total_dropped, teardown_report.into()))
    }

    async fn start_auth_if_configured(&self) -> Result<Option<AuthRefresher>, RunnerError> {
        let Some(auth) = &self.spec.auth else {
            return Ok(None);
        };
        let refresher = start_auth_refresh(
            auth,
            &self.runtime.target_base,
            Arc::clone(&self.runtime.pool),
            self.runtime.ssrf_policy.clone(),
            Arc::clone(&self.runtime.shared_vars),
            self.runtime.redactor.clone(),
            &self.runtime.secret_files,
        )
        .await?;
        Ok(Some(refresher))
    }

    fn spawn_cancel_bridge(
        &self,
        graceful_stop: std::time::Duration,
    ) -> (
        watch::Receiver<bool>,
        watch::Receiver<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (dispatch_cancel_tx, dispatch_cancel_rx) = watch::channel(false);
        let (force_cancel_tx, force_cancel_rx) = watch::channel(false);
        let mut sig_rx = self.runtime.shutdown_signal.subscribe();
        let has_llm_steps = self.runtime.has_llm_steps();
        let cancel_bridge = tokio::spawn(async move {
            loop {
                if *sig_rx.borrow() >= 1 {
                    let _ = dispatch_cancel_tx.send(true);
                    if !has_llm_steps || *sig_rx.borrow() >= 2 {
                        let _ = force_cancel_tx.send(true);
                    } else {
                        tokio::select! {
                            biased;
                            _ = wait_for_hard_stop(&mut sig_rx) => {}
                            () = tokio::time::sleep(graceful_stop) => {}
                        }
                        let _ = force_cancel_tx.send(true);
                    }
                    break;
                }
                if sig_rx.changed().await.is_err() {
                    break;
                }
            }
        });
        (dispatch_cancel_rx, force_cancel_rx, cancel_bridge)
    }

    async fn run_phases(
        &self,
        dispatch_cancel_rx: watch::Receiver<bool>,
        force_cancel_rx: watch::Receiver<bool>,
    ) -> Result<u64, RunnerError> {
        let mut total_dropped = 0u64;
        for (phase_idx, phase) in self.spec.phases.iter().enumerate() {
            if self.runtime.shutdown_signal.stage() >= 1 {
                break;
            }
            let schedule =
                build_phase_schedule(phase, phase_idx, self.effective_policy.max_in_flight)?;
            if phase_has_zero_workload(phase)
                || phase.max_in_flight == Some(0)
                || self.effective_policy.max_in_flight == Some(0)
                || (crate::config::spec_requires_grpc(&self.spec)
                    && self.runtime.max_grpc_connections == Some(0))
                || (crate::config::spec_requires_ws(&self.spec)
                    && self.runtime.max_ws_connections == Some(0))
            {
                if self.sleep_zero_work_phases {
                    self.sleep_zero_work_phase(
                        schedule,
                        dispatch_cancel_rx.clone(),
                        force_cancel_rx.clone(),
                    )
                    .await;
                }
                continue;
            }
            let record_metrics = phase.record_metrics;
            let phase_id = phase_idx as u32;
            let rt = Arc::clone(&self.runtime);

            self.runtime.live_clock_mut().begin_phase(schedule);
            let summary = run_phase_controlled(
                schedule,
                PacerConfig::default(),
                dispatch_cancel_rx.clone(),
                force_cancel_rx.clone(),
                self.runtime.pacer_control.subscribe(),
                move |iter_ctx| {
                    let rt = Arc::clone(&rt);
                    async move {
                        execute_iteration(rt, iter_ctx, phase_id, record_metrics).await;
                    }
                },
            )
            .await;
            self.runtime.live_clock_mut().end_phase();

            total_dropped = total_dropped.saturating_add(summary.dropped_iterations);
            check_phase_outcome(phase_idx, &summary)?;
        }
        Ok(total_dropped)
    }

    async fn sleep_zero_work_phase(
        &self,
        schedule: PhaseSchedule,
        mut d_rx: watch::Receiver<bool>,
        mut f_rx: watch::Receiver<bool>,
    ) {
        let phase_dur = schedule.duration();
        if phase_dur.is_zero() {
            return;
        }
        self.runtime.live_clock_mut().begin_phase(schedule);
        if !*d_rx.borrow() && !*f_rx.borrow() {
            tokio::select! {
                biased;
                _ = tokio::time::sleep(phase_dur) => {}
                () = async {
                    while !*d_rx.borrow() {
                        if d_rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => {}
                () = async {
                    while !*f_rx.borrow() {
                        if f_rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => {}
            }
        }
        self.runtime.live_clock_mut().end_phase();
    }

    fn build_run_summary(&self, total_dropped: u64, teardown: TeardownSummary) -> RunSummary {
        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };

        let (p50, p95, p99) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
            )
        };
        let p95_co = {
            let h = self
                .runtime
                .co_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            h.value_at_quantile(0.95) as f64 / 1000.0
        };

        RunSummary {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            dropped_iterations: total_dropped,
            interrupted_iterations: self.runtime.pool.shutdown().interrupted_iterations(),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            p95_co_ms: p95_co,
            aborted_by_circuit_breaker: self.circuit_breaker_tripped(),
            aborted_by_sigint: self.runtime.shutdown_signal.sigint_triggered(),
            feeder_exhausted_error: self.runtime.feeder_exhausted_error.load(Ordering::Relaxed),
            teardown,
            errors: self.runtime.error_ring.snapshot(),
            dispatch_lag_p99_ms: dispatch_lag_p99_ms(&self.runtime.dispatch_lag_hist),
            llm: self.llm_summary(),
            agentic: self.agentic_summary(),
            llm_cost: self.llm_cost(),
        }
    }
}

fn check_phase_outcome(
    phase_index: usize,
    summary: &crate::engine::pacer::PhaseSummary,
) -> Result<(), RunnerError> {
    if summary.failed_tasks > 0 {
        return Err(RunnerError::PacerTaskFailure {
            phase_index,
            failed_tasks: summary.failed_tasks,
        });
    }
    Ok(())
}

fn render_step_preview_url(
    st: &CompiledScenarioStep,
    target_base: &str,
    ctx: &crate::feeders::template::TemplateContext,
) -> String {
    match &st.compiled.kind {
        CompiledStepKind::Http { raw_path, .. } => st
            .compiled
            .render_request(target_base, ctx)
            .map(|(_, url)| url)
            .unwrap_or_else(|_| join_target_and_path(target_base, raw_path)),
        CompiledStepKind::Grpc { method, .. } => {
            let _ = st.compiled.render_grpc_request(ctx, &[]);
            join_target_and_path(target_base, method)
        }
        CompiledStepKind::Ws { raw_path, .. } => st
            .compiled
            .render_ws_request(target_base, ctx)
            .map(|(_, _, _, url)| url)
            .unwrap_or_else(|_| join_target_and_path(target_base, raw_path)),
        CompiledStepKind::Sse { raw_path, .. } => st
            .compiled
            .render_sse_request(target_base, ctx)
            .map(|(_, _, _, _, url)| url)
            .unwrap_or_else(|_| join_target_and_path(target_base, raw_path)),
    }
}

async fn bind_smoke_feeders(
    rt: &RunnerRuntime,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> Result<(), RunnerError> {
    for (name, feeder) in &rt.feeders {
        if let FeederOutcome::Row(row) = feeder.peek_row(0).await? {
            for val in row.sensitive_values() {
                taint_guard.add_ephemeral_secret(val);
            }
            ctx.insert_feeder_row(name, &row.values);
        }
    }
    Ok(())
}

/// Feeder binding outcome for one load iteration.
enum FeederBindOutcome {
    Ready,
    StopIteration,
}

/// Phase 1 of [`execute_iteration`]: pull one row from each configured feeder and bind it
/// into the iteration's template context while tainting sensitive columns.
async fn bind_iteration_feeders(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    vu_id: usize,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> FeederBindOutcome {
    for (feeder_name, feeder) in &rt.feeders {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(feeder_name, &row.values);
            }
            Ok(FeederOutcome::ExhaustedStop) => {
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
            Ok(FeederOutcome::ExhaustedError) => {
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
            Err(err) => {
                rt.error_ring.record_with_guard(
                    RawErrorSample {
                        scenario: &scenario.name,
                        step: "feeder",
                        method: "FEEDER",
                        url: feeder_name,
                        status: None,
                        error: &err.to_string(),
                        request_headers: &[],
                        request_body: None,
                        response_headers: &[],
                        response_body: None,
                    },
                    taint_guard,
                );
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
        }
    }
    FeederBindOutcome::Ready
}

/// Phase 2 of [`execute_iteration`]: enforce `max_rps` policy rate limit before dispatching a step.
/// Returns `true` when the step was throttled and should be skipped.
fn check_step_rate_limit(rt: &RunnerRuntime, stamp: PhaseStamp) -> bool {
    if rt.limiter.load().check().is_ok() {
        return false;
    }
    rt.policy_throttled_total.fetch_add(1, Ordering::Relaxed);
    record_agg_counters(
        &rt.histogram_aggregator,
        stamp,
        CounterDelta {
            policy_throttled_total: 1,
            ..Default::default()
        },
    );
    true
}

/// Phase 4 of [`execute_iteration`]: evaluate `abort_on` circuit breaker and execute `think_time`
/// with graceful-stop interruption. Returns `true` when the scenario loop should break.
async fn apply_post_step_controls(
    rt: &RunnerRuntime,
    step: &CompiledScenarioStep,
    step_failed: bool,
    aborted_by_extract: bool,
) -> bool {
    if aborted_by_extract {
        if let Some(tracker) = &rt.abort_on
            && tracker.record(true)
        {
            rt.shutdown_signal.trigger_graceful_stop();
        }
        return true;
    }

    if let Some(tracker) = &rt.abort_on
        && tracker.record(step_failed)
    {
        rt.shutdown_signal.trigger_graceful_stop();
        return true;
    }

    if let Some(think) = step.think_time {
        let dur = {
            let mut rng = rand::rng();
            think.sample(&mut rng)
        };
        if !dur.is_zero() {
            let mut sig_rx = rt.shutdown_signal.subscribe();
            tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => return true,
                _ = tokio::time::sleep(dur) => {}
            }
        }
    }
    false
}

async fn execute_iteration(
    rt: Arc<RunnerRuntime>,
    mut iter_ctx: crate::engine::pacer::IterationContext,
    phase_id: u32,
    record_metrics: bool,
) {
    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }
    record_dispatch_lag(&rt.dispatch_lag_hist, &iter_ctx, record_metrics);
    let _active_vu_guard = AtomicCounterGuard::enter(&rt.active_vus);
    let stamp = PhaseStamp {
        phase_id,
        record_metrics,
    };
    let scenario_idx = {
        let mut rng = rand::rng();
        rt.selector.select(&mut rng)
    };
    let scenario = &rt.scenarios[scenario_idx];
    let sc_metrics = &rt.scenario_metrics[scenario_idx];
    let vu_id = iter_ctx.vu_id;
    let cookies = rt.cookies.get_or_create(vu_id);

    let mut taint_guard = rt.redactor.ephemeral_guard();
    let mut ctx = (**rt.shared_vars.load()).clone();

    if matches!(
        bind_iteration_feeders(&rt, scenario, vu_id, &mut ctx, &mut taint_guard).await,
        FeederBindOutcome::StopIteration
    ) {
        return;
    }

    let mut step_idx = 0usize;
    let mut jump_count = 0usize;
    while step_idx < scenario.steps.len() {
        let step = &scenario.steps[step_idx];
        if rt.shutdown_signal.stage() >= 1 {
            break;
        }
        if check_step_rate_limit(&rt, stamp) {
            step_idx += 1;
            continue;
        }

        let mut step_failed = false;
        let mut aborted_by_extract = false;
        let mut exec_ctx = StepExecCtx {
            scenario,
            cookies: &cookies,
            ctx: &mut ctx,
            taint_guard: &mut taint_guard,
            step_idx: &mut step_idx,
            jump_count: &mut jump_count,
        };
        match execute_step(
            &rt,
            step,
            &mut exec_ctx,
            StepExecutionMode::Load(LoadStepMode {
                scenario_idx,
                sc_metrics,
                stamp,
                record_metrics,
                vu_id,
                iter_ctx: &mut iter_ctx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            }),
        )
        .await
        {
            StepDispatchFlow::Continue => {}
            StepDispatchFlow::NextStep => continue,
            StepDispatchFlow::BreakLoop => break,
            #[cfg(feature = "protocols")]
            StepDispatchFlow::ReturnIteration => return,
        }

        if apply_post_step_controls(&rt, step, step_failed, aborted_by_extract).await {
            break;
        }
        step_idx += 1;
    }

    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }

    rt.completed_iterations.fetch_add(1, Ordering::Relaxed);
}
