//! Outcome, context, and state types for step outcome accounting.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::metrics::{PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::{GraphQlWsOutcome, GrpcStreamOutcome};
use crate::safety::EphemeralTaintGuard;

use crate::engine::runner::runtime::{RunnerRuntime, ScenarioMetricsRuntime};
use crate::engine::runner::types::{CompiledScenario, CompiledScenarioStep};

pub(in crate::engine::runner) enum StepPostOutcome {
    Continue,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    NextStep,
    BreakLoop,
}

pub(in crate::engine::runner) enum PrimaryLatencies<'a> {
    Single(Duration),
    #[cfg(feature = "protocols")]
    Slice(&'a [Duration]),
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

pub(in crate::engine::runner) enum ExtraSeries<'a> {
    None,
    #[cfg(feature = "http3")]
    QuicHandshake(Duration),
    #[cfg(feature = "protocols")]
    GrpcStream(&'a GrpcStreamOutcome),
    #[cfg(feature = "protocols")]
    Ws {
        graphql: Option<&'a GraphQlWsOutcome>,
        ping_rtts: &'a [Duration],
    },
    #[cfg(feature = "protocols")]
    Sse {
        ttfe: Option<Duration>,
        inter_event_shard: &'a crate::metrics::histogram::LatencyShard,
    },
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

pub(in crate::engine::runner) enum StepCheckResult {
    Passed,
    CheckFailed(String),
    ProtocolStatusFailed(String),
}

pub(in crate::engine::runner) struct StepSuccessOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    pub(in crate::engine::runner) latencies: PrimaryLatencies<'a>,
    pub(in crate::engine::runner) status_class: StatusClass,
    pub(in crate::engine::runner) status_for_error: Option<u16>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in crate::engine::runner) hook_status: u16,
    pub(in crate::engine::runner) extra_series: ExtraSeries<'a>,
    pub(in crate::engine::runner) resp_hdrs: Vec<(String, String)>,
    pub(in crate::engine::runner) resp_body_bytes: Option<&'a [u8]>,
    pub(in crate::engine::runner) err_resp_body: Option<&'a [u8]>,
    pub(in crate::engine::runner) resp_body_truncated: bool,
    pub(in crate::engine::runner) json_body: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in crate::engine::runner) hook_taint_json_override: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in crate::engine::runner) hook_body_override: Option<String>,
    pub(in crate::engine::runner) check_fn: F,
}

pub(in crate::engine::runner) enum StepOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    Success(StepSuccessOutcome<'a, F>),
    Interrupted,
    ProtocolError {
        status: Option<u16>,
        status_class: StatusClass,
        message: String,
        resp_hdrs: Vec<(String, String)>,
        resp_body: Option<&'a [u8]>,
        resp_body_truncated: bool,
    },
}

pub(in crate::engine::runner) struct StepAccountingCtx<'a> {
    pub(in crate::engine::runner) rt: &'a RunnerRuntime,
    pub(in crate::engine::runner) scenario_idx: usize,
    pub(in crate::engine::runner) scenario: &'a CompiledScenario,
    pub(in crate::engine::runner) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(in crate::engine::runner) step: &'a CompiledScenarioStep,
    pub(in crate::engine::runner) stamp: PhaseStamp,
    pub(in crate::engine::runner) record_metrics: bool,
    pub(in crate::engine::runner) url: &'a str,
    pub(in crate::engine::runner) req_method: &'a str,
    pub(in crate::engine::runner) req_hdrs: &'a [(String, String)],
    pub(in crate::engine::runner) req_body_bytes: Option<&'a [u8]>,
    pub(in crate::engine::runner) attempt_start: Instant,
    pub(in crate::engine::runner) http_reqs_total: u64,
    pub(in crate::engine::runner) retries_total: u64,
}

pub(in crate::engine::runner) struct StepAccountingState<'a, 't> {
    pub(in crate::engine::runner) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(in crate::engine::runner) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(in crate::engine::runner) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(in crate::engine::runner) jump_count: &'a mut usize,
    pub(in crate::engine::runner) step_idx: &'a mut usize,
    pub(in crate::engine::runner) step_failed: &'a mut bool,
    pub(in crate::engine::runner) aborted_by_extract: &'a mut bool,
}

/// Post-response outcome for a single `--smoke` step, routed through the shared
/// `after_response` hook, secret tainting, extraction, and check pipeline.
pub(in crate::engine::runner::dispatch) struct SmokeResponseOutcome<'a, F, S>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
    S: Fn(&EphemeralTaintGuard<'_>) -> Option<String>,
{
    pub(in crate::engine::runner::dispatch) method: String,
    pub(in crate::engine::runner::dispatch) url: &'a str,
    pub(in crate::engine::runner::dispatch) status: Option<u16>,
    pub(in crate::engine::runner::dispatch) hook_status: u16,
    pub(in crate::engine::runner::dispatch) duration_ms: f64,
    pub(in crate::engine::runner::dispatch) req_hdrs: &'a [(String, String)],
    pub(in crate::engine::runner::dispatch) resp_hdrs: Vec<(String, String)>,
    pub(in crate::engine::runner::dispatch) resp_body_bytes: Option<&'a [u8]>,
    pub(in crate::engine::runner::dispatch) json_body: Option<Value>,
    pub(in crate::engine::runner::dispatch) hook_taint_json_override: Option<Value>,
    pub(in crate::engine::runner::dispatch) hook_body_override: Option<String>,
    pub(in crate::engine::runner::dispatch) include_snippet_on_hook_abort: bool,
    pub(in crate::engine::runner::dispatch) make_body_snip: S,
    pub(in crate::engine::runner::dispatch) check_fn: F,
}
