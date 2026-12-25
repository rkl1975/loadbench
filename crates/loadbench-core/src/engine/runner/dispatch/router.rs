//! Protocol dispatch router unifying `execute_iteration` and `run_smoke`.

use std::sync::Arc;

use crate::engine::lifecycle::CompiledStepKind;
#[cfg(not(feature = "protocols"))]
use crate::engine::lifecycle::join_target_and_path;

use super::super::runtime::RunnerRuntime;
use super::super::types::CompiledScenarioStep;
use super::http;
use super::types::{StepDispatchFlow, StepExecCtx, StepExecutionMode};
#[cfg(feature = "protocols")]
use super::{grpc, sse_llm, ws};

/// Dispatch one scenario step to its protocol executor under the given [`StepExecutionMode`].
///
/// Unifies the 4-protocol (`Http`, `Grpc`, `Ws`, `Sse`) dispatch tree shared by
/// `execute_iteration` (`StepExecutionMode::Load`) and `ScenarioRunner::run_smoke`
/// (`StepExecutionMode::Smoke`).
pub(in crate::engine::runner) async fn execute_step(
    rt: &Arc<RunnerRuntime>,
    step: &CompiledScenarioStep,
    exec_ctx: &mut StepExecCtx<'_, '_>,
    mode: StepExecutionMode<'_>,
) -> StepDispatchFlow {
    match &step.compiled.kind {
        CompiledStepKind::Http { .. } => match mode {
            StepExecutionMode::Load(load) => {
                let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                http::execute_http_step_iteration(&mut iter_exec).await
            }
            StepExecutionMode::Smoke(smoke) => {
                let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                http::execute_http_step_smoke(&mut smoke_exec).await
            }
        },
        #[cfg(feature = "protocols")]
        CompiledStepKind::Grpc {
            method,
            calls_per_connection,
            ..
        } => {
            let method = method.clone();
            let calls_per_connection = *calls_per_connection;
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    grpc::execute_grpc_step_iteration(&mut iter_exec, &method, calls_per_connection)
                        .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    grpc::execute_grpc_step_smoke(&mut smoke_exec, &method, calls_per_connection)
                        .await
                }
            }
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Ws {
            frames,
            ping_interval,
            send_interval,
            ..
        } => {
            let frames = *frames;
            let ping_interval = *ping_interval;
            let send_interval = *send_interval;
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    ws::execute_ws_step_iteration(
                        &mut iter_exec,
                        frames,
                        ping_interval,
                        send_interval,
                    )
                    .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    ws::execute_ws_step_smoke(&mut smoke_exec, frames, ping_interval, send_interval)
                        .await
                }
            }
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Sse {
            max_events,
            collect_events,
            graphql,
            ..
        } => {
            let max_events = *max_events;
            let collect_events = *collect_events;
            let graphql = *graphql;
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    sse_llm::execute_sse_step_iteration(
                        &mut iter_exec,
                        max_events,
                        collect_events,
                        graphql,
                    )
                    .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    sse_llm::execute_sse_step_smoke(
                        &mut smoke_exec,
                        max_events,
                        collect_events,
                        graphql,
                    )
                    .await
                }
            }
        }
        #[cfg(not(feature = "protocols"))]
        _ => match mode {
            StepExecutionMode::Load(_) => StepDispatchFlow::BreakLoop,
            StepExecutionMode::Smoke(smoke) => {
                let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                let url = join_target_and_path(
                    step.compiled.target_base(&rt.target_base),
                    step.compiled.raw_target_path(),
                );
                let method = step.compiled.method_str().to_string();
                smoke_exec.push_error_trace(
                    method,
                    &url,
                    &[],
                    "protocol execution is not enabled in this build",
                );
                StepDispatchFlow::BreakLoop
            }
        },
    }
}
