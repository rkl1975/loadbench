//! [`ScenarioRunner`] construction, lifecycle orchestration (`setup`, `auth`, `phases`,
//! `teardown`), cancellation bridging, and final run summary assembly.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::sync::watch;

use crate::config::Spec;
use crate::engine::lifecycle::{AuthRefresher, run_setup, run_teardown, start_auth_refresh};
use crate::engine::pacer::{PacerConfig, PhaseSchedule, run_phase_controlled};
use crate::feeders::Feeder;
use crate::safety::{EffectivePolicy, Redactor, SsrfPolicy};
use crate::transport::{TransportConfig, VuCookieJar};

use super::ScenarioRunner;
use super::hooks::{hooks_sandbox_check, spec_has_rhai_hooks};
use super::init;
use super::iteration::execute_iteration;
use super::metrics_rec::dispatch_lag_p99_ms;
#[cfg(feature = "protocols")]
use super::schedule_util::ensure_grpc_pool;
use super::schedule_util::{build_phase_schedule, phase_has_zero_workload, wait_for_hard_stop};
use super::telemetry::start_telemetry_run;
use super::thresholds::evaluate_thresholds_with_stats;
use super::types::{DetailedRunSummary, RunSummary, RunnerError, RunnerOptions, TeardownSummary};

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
    // allow-public-api: ADR-0010 public constructor used by feeder_shard_core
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

    pub(super) fn ensure_scripting_allowed(&self) -> Result<(), RunnerError> {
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
        let total_dropped = self.run_phases(dispatch_cancel_rx, force_cancel_rx).await?;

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

        Ok(self.build_run_summary(total_dropped, teardown_report.into()))
    }

    pub(super) async fn start_auth_if_configured(
        &self,
    ) -> Result<Option<AuthRefresher>, RunnerError> {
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
