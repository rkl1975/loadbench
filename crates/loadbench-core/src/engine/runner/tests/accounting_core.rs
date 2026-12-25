use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::super::dispatch::{
    ExtraSeries, PrimaryLatencies, StepAccountingState, StepCheckResult, StepOutcome,
    StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
use super::helpers::{base_runner_spec, build_accounting_test_runner, make_accounting_ctx};
use crate::metrics::{PhaseStamp, StatusClass};

#[tokio::test]
async fn account_step_outcome_interrupted_breaks_without_incrementing_counters() {
    use crate::engine::pacer::{IterationClock, IterationContext};

    let runner = build_accounting_test_runner(base_runner_spec()).await;
    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let now = Instant::now();
    let mut iter_ctx = IterationContext {
        vu_id: 0,
        iter_index: 0,
        scheduled_at: None,
        iter_start: now,
        clock: IterationClock::new(None, now),
    };
    let mut ctx = crate::feeders::template::TemplateContext::new();
    let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
    let mut jump_count = 0usize;
    let mut step_idx = 0usize;
    let mut step_failed = false;
    let mut aborted_by_extract = false;

    let post = account_step_outcome::<fn(Option<&Value>) -> StepCheckResult>(
        make_accounting_ctx(&runner, stamp, now, 1, 2),
        StepAccountingState {
            iter_ctx: &mut iter_ctx,
            ctx: &mut ctx,
            taint_guard: &mut taint_guard,
            jump_count: &mut jump_count,
            step_idx: &mut step_idx,
            step_failed: &mut step_failed,
            aborted_by_extract: &mut aborted_by_extract,
        },
        StepOutcome::Interrupted,
    );

    assert!(matches!(post, StepPostOutcome::BreakLoop));
    assert_eq!(runner.runtime.http_reqs_total.load(Ordering::Relaxed), 0);
    assert_eq!(runner.runtime.retries_total.load(Ordering::Relaxed), 0);
    assert_eq!(
        runner.runtime.scenario_metrics[0]
            .http_reqs_total
            .load(Ordering::Relaxed),
        0
    );
    let agg = runner.runtime.histogram_aggregator.lock().unwrap();
    let counters = agg.recorded_counters();
    assert_eq!(counters.http_reqs_total, 0);
    assert_eq!(counters.retries_total, 0);
    assert_eq!(counters.http_req_failed, 0);
}

#[tokio::test]
async fn account_step_outcome_status_classes_and_counters_across_outcomes() {
    use crate::engine::pacer::{IterationClock, IterationContext};

    let runner = build_accounting_test_runner(base_runner_spec()).await;
    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let now = Instant::now();
    let mut iter_ctx = IterationContext {
        vu_id: 0,
        iter_index: 0,
        scheduled_at: None,
        iter_start: now,
        clock: IterationClock::new(None, now),
    };
    let mut ctx = crate::feeders::template::TemplateContext::new();
    let mut jump_count = 0usize;
    let mut step_idx = 0usize;
    let mut aborted_by_extract = false;

    // 1. Success (2xx)
    {
        let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
        let mut step_failed = false;
        let post = account_step_outcome(
            make_accounting_ctx(&runner, stamp, now, 1, 0),
            StepAccountingState {
                iter_ctx: &mut iter_ctx,
                ctx: &mut ctx,
                taint_guard: &mut taint_guard,
                jump_count: &mut jump_count,
                step_idx: &mut step_idx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            },
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(Duration::from_millis(5)),
                status_class: StatusClass::Success2xx,
                status_for_error: Some(200),
                hook_status: 200,
                extra_series: ExtraSeries::None,
                resp_hdrs: Vec::new(),
                resp_body_bytes: None,
                err_resp_body: None,
                resp_body_truncated: false,
                json_body: None,
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: |_| StepCheckResult::Passed,
            }),
        );
        assert!(matches!(post, StepPostOutcome::Continue));
        assert!(!step_failed);
    }

    // 2. ProtocolStatusFailed (4xx)
    {
        let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
        let mut step_failed = false;
        let post = account_step_outcome(
            make_accounting_ctx(&runner, stamp, now, 1, 1),
            StepAccountingState {
                iter_ctx: &mut iter_ctx,
                ctx: &mut ctx,
                taint_guard: &mut taint_guard,
                jump_count: &mut jump_count,
                step_idx: &mut step_idx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            },
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(Duration::from_millis(7)),
                status_class: StatusClass::ClientError4xx,
                status_for_error: Some(404),
                hook_status: 404,
                extra_series: ExtraSeries::None,
                resp_hdrs: Vec::new(),
                resp_body_bytes: None,
                err_resp_body: None,
                resp_body_truncated: false,
                json_body: None,
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: |_| StepCheckResult::ProtocolStatusFailed("unexpected 404".into()),
            }),
        );
        assert!(matches!(post, StepPostOutcome::Continue));
        assert!(step_failed);
    }

    // 3. CheckFailed (2xx status, check failure increments check_failures_total)
    {
        let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
        let mut step_failed = false;
        let post = account_step_outcome(
            make_accounting_ctx(&runner, stamp, now, 1, 0),
            StepAccountingState {
                iter_ctx: &mut iter_ctx,
                ctx: &mut ctx,
                taint_guard: &mut taint_guard,
                jump_count: &mut jump_count,
                step_idx: &mut step_idx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            },
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(Duration::from_millis(9)),
                status_class: StatusClass::Success2xx,
                status_for_error: Some(200),
                hook_status: 200,
                extra_series: ExtraSeries::None,
                resp_hdrs: Vec::new(),
                resp_body_bytes: None,
                err_resp_body: None,
                resp_body_truncated: false,
                json_body: None,
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: |_| StepCheckResult::CheckFailed("body mismatch".into()),
            }),
        );
        assert!(matches!(post, StepPostOutcome::Continue));
        assert!(step_failed);
    }

    // 4. ProtocolError with HTTP status (e.g. WsUpgradeHttp 403)
    {
        let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
        let mut step_failed = false;
        let post = account_step_outcome::<fn(Option<&Value>) -> StepCheckResult>(
            make_accounting_ctx(&runner, stamp, now, 1, 0),
            StepAccountingState {
                iter_ctx: &mut iter_ctx,
                ctx: &mut ctx,
                taint_guard: &mut taint_guard,
                jump_count: &mut jump_count,
                step_idx: &mut step_idx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            },
            StepOutcome::ProtocolError {
                status: Some(403),
                status_class: StatusClass::ClientError4xx,
                message: "ws upgrade rejected".to_string(),
                resp_hdrs: Vec::new(),
                resp_body: Some(b"forbidden"),
                resp_body_truncated: false,
            },
        );
        assert!(matches!(post, StepPostOutcome::Continue));
        assert!(step_failed);
    }

    // 5. ProtocolError generic TransportError
    {
        let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
        let mut step_failed = false;
        let post = account_step_outcome::<fn(Option<&Value>) -> StepCheckResult>(
            make_accounting_ctx(&runner, stamp, now, 1, 2),
            StepAccountingState {
                iter_ctx: &mut iter_ctx,
                ctx: &mut ctx,
                taint_guard: &mut taint_guard,
                jump_count: &mut jump_count,
                step_idx: &mut step_idx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            },
            StepOutcome::ProtocolError {
                status: None,
                status_class: StatusClass::TransportError,
                message: "connection reset".to_string(),
                resp_hdrs: Vec::new(),
                resp_body: None,
                resp_body_truncated: false,
            },
        );
        assert!(matches!(post, StepPostOutcome::Continue));
        assert!(step_failed);
    }

    assert_eq!(runner.runtime.status_2xx.load(Ordering::Relaxed), 2);
    assert_eq!(runner.runtime.status_4xx.load(Ordering::Relaxed), 2);
    assert_eq!(
        runner
            .runtime
            .status_transport_error
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(runner.runtime.http_reqs_total.load(Ordering::Relaxed), 5);
    assert_eq!(runner.runtime.retries_total.load(Ordering::Relaxed), 3);
    assert_eq!(
        runner.runtime.check_failures_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(runner.runtime.error_ring.len(), 4);

    let agg = runner.runtime.histogram_aggregator.lock().unwrap();
    let counters = agg.recorded_counters();
    assert_eq!(counters.http_reqs_total, 5);
    assert_eq!(counters.retries_total, 3);
    assert_eq!(counters.http_req_failed, 4);
    assert_eq!(agg.run_total().len(), 5);
}

#[tokio::test]
async fn account_step_outcome_taints_secret_extracts_before_error_recording() {
    use crate::config::ExtractConfig;
    use crate::engine::pacer::{IterationClock, IterationContext};

    let mut spec = base_runner_spec();
    spec.scenarios[0].steps[0].extract.insert(
        "session_val".to_string(),
        ExtractConfig::json_path("$.secret_field", true),
    );
    let runner = build_accounting_test_runner(spec).await;
    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let now = Instant::now();
    let mut iter_ctx = IterationContext {
        vu_id: 0,
        iter_index: 0,
        scheduled_at: None,
        iter_start: now,
        clock: IterationClock::new(None, now),
    };
    let mut ctx = crate::feeders::template::TemplateContext::new();
    let mut taint_guard = runner.runtime.redactor.ephemeral_guard();
    let mut jump_count = 0usize;
    let mut step_idx = 0usize;
    let mut step_failed = false;
    let mut aborted_by_extract = false;

    let tainted_val = "synthetic-tainted-value-for-test";
    let body = format!("{{\"secret_field\":\"{tainted_val}\"}}");
    let json_val: Value = serde_json::from_str(&body).unwrap();

    let post = account_step_outcome(
        make_accounting_ctx(&runner, stamp, now, 1, 0),
        StepAccountingState {
            iter_ctx: &mut iter_ctx,
            ctx: &mut ctx,
            taint_guard: &mut taint_guard,
            jump_count: &mut jump_count,
            step_idx: &mut step_idx,
            step_failed: &mut step_failed,
            aborted_by_extract: &mut aborted_by_extract,
        },
        StepOutcome::Success(StepSuccessOutcome {
            latencies: PrimaryLatencies::Single(Duration::from_millis(4)),
            status_class: StatusClass::Success2xx,
            status_for_error: Some(200),
            hook_status: 200,
            extra_series: ExtraSeries::None,
            resp_hdrs: Vec::new(),
            resp_body_bytes: Some(body.as_bytes()),
            err_resp_body: Some(body.as_bytes()),
            resp_body_truncated: false,
            json_body: Some(json_val),
            hook_taint_json_override: None,
            hook_body_override: None,
            check_fn: |_| StepCheckResult::CheckFailed("check failed".into()),
        }),
    );
    assert!(matches!(post, StepPostOutcome::Continue));
    assert!(step_failed);
    let entries = runner.runtime.error_ring.snapshot();
    assert_eq!(entries.len(), 1);
    let snippet = entries[0].response_body_snippet.as_deref().unwrap_or("");
    assert!(
        !snippet.contains(tainted_val),
        "raw secret leaked: {snippet}"
    );
    assert!(
        snippet.contains("[REDACTED]"),
        "expected [REDACTED] in snippet: {snippet}"
    );
}
