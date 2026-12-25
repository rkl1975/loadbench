//! `--dry-run` template preview and single-VU `--smoke` execution on
//! [`ScenarioRunner`](super::ScenarioRunner).

use std::collections::BTreeMap;
use std::time::Instant;

use crate::engine::lifecycle::{CompiledStepKind, join_target_and_path, run_setup, run_teardown};
use crate::feeders::FeederOutcome;
use crate::transport::VuCookieJar;

use super::ScenarioRunner;
use super::dispatch::{
    SmokeStepMode, StepDispatchFlow, StepExecCtx, StepExecutionMode, execute_step,
};
use super::feeders::bind_smoke_feeders;
#[cfg(feature = "protocols")]
use super::schedule_util::ensure_grpc_pool;
use super::types::{CompiledScenarioStep, DryRunSummary, RunnerError, SmokeTrace};

impl ScenarioRunner {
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
