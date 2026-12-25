use std::time::{Duration, Instant};

#[cfg(feature = "scripting")]
use serde_json::Value;

use super::super::dispatch::{
    ExtraSeries, PrimaryLatencies, StepAccountingState, StepCheckResult, StepOutcome,
    StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
#[cfg(feature = "protocols")]
use super::super::*;
use super::helpers::{base_runner_spec, build_accounting_test_runner, make_accounting_ctx};
#[cfg(feature = "protocols")]
use crate::config::ExecutorKind;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::metrics::MetricKey;
use crate::metrics::{PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::safety::Redactor;
#[cfg(feature = "protocols")]
use crate::transport::TransportConfig;

#[cfg(feature = "http3")]
#[tokio::test]
async fn account_step_outcome_records_quic_handshake_series() {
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

    let step_label = runner.runtime.scenarios[0].steps[0].compiled.label.clone();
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
            latencies: PrimaryLatencies::Single(Duration::from_millis(12)),
            status_class: StatusClass::Success2xx,
            status_for_error: Some(200),
            hook_status: 200,
            extra_series: ExtraSeries::QuicHandshake(Duration::from_millis(4)),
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

    let agg = runner.runtime.histogram_aggregator.lock().unwrap();
    let primary_key = MetricKey {
        scenario: "s1".to_string(),
        step: step_label.clone(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let hs_key = MetricKey {
        scenario: "s1".to_string(),
        step: format!("{step_label}:quic_handshake"),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    assert_eq!(agg.by_key(&primary_key).map(|h| h.len()), Some(1));
    assert_eq!(agg.by_key(&hs_key).map(|h| h.len()), Some(1));
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn account_step_outcome_records_ws_sse_and_grpc_extra_series() {
    use crate::engine::pacer::{IterationClock, IterationContext};
    use crate::metrics::histogram::LatencyShard;
    use crate::protocols::GraphQlWsOutcome;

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

    let step_label = runner.runtime.scenarios[0].steps[0].compiled.label.clone();

    // 1. WebSocket: PrimaryLatencies::Slice + ping_rtts + GraphQlWsOutcome
    let frame_rtts = [Duration::from_millis(2), Duration::from_millis(3)];
    let ping_rtts = [Duration::from_millis(1)];
    let gql = GraphQlWsOutcome {
        events: Vec::new(),
        events_total: 2,
        ttfe: Some(Duration::from_millis(6)),
        inter_event: vec![Duration::from_millis(2)],
        duration: Duration::from_millis(10),
        errored: false,
        error_payload: None,
    };
    let post_ws = account_step_outcome(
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
            latencies: PrimaryLatencies::Slice(&frame_rtts),
            status_class: StatusClass::Success2xx,
            status_for_error: None,
            hook_status: 101,
            extra_series: ExtraSeries::Ws {
                graphql: Some(&gql),
                ping_rtts: &ping_rtts,
            },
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
    assert!(matches!(post_ws, StepPostOutcome::Continue));

    // 2. SSE: ttfe + inter_event LatencyShard
    let mut shard = LatencyShard::new().unwrap();
    shard.record_us(1500);
    shard.record_us(2500);
    let post_sse = account_step_outcome(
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
            latencies: PrimaryLatencies::Single(Duration::from_millis(8)),
            status_class: StatusClass::Success2xx,
            status_for_error: Some(200),
            hook_status: 200,
            extra_series: ExtraSeries::Sse {
                ttfe: Some(Duration::from_millis(4)),
                inter_event_shard: &shard,
            },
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
    assert!(matches!(post_sse, StepPostOutcome::Continue));

    {
        let agg = runner.runtime.histogram_aggregator.lock().unwrap();
        let mk = |suffix: Option<&str>| MetricKey {
            scenario: "s1".to_string(),
            step: match suffix {
                Some(s) => format!("{step_label}:{s}"),
                None => step_label.clone(),
            },
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        // 2 frame RTTs + 1 SSE duration
        assert_eq!(agg.by_key(&mk(None)).map(|h| h.len()), Some(3));
        assert_eq!(agg.by_key(&mk(Some("ping"))).map(|h| h.len()), Some(1));
        // 1 GraphQL ttfe + 1 SSE ttfe
        assert_eq!(agg.by_key(&mk(Some("ttfe"))).map(|h| h.len()), Some(2));
        // 1 GraphQL inter_event + 2 SSE inter_event
        assert_eq!(
            agg.by_key(&mk(Some("inter_event"))).map(|h| h.len()),
            Some(3)
        );
    }

    // 3. gRPC server-streaming end-to-end through ScenarioRunner (exercises ExtraSeries::GrpcStream)
    {
        use crate::config::{GrpcMode, GrpcSpecConfig, GrpcStepConfig, SpecKind, StepConfig};
        use crate::safety::OperatorPolicy;
        use crate::transport::pool::{TokioExecutor, TokioIo};
        use crate::transport::{DnsMode, DnsResolver};
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        use hyper::server::conn::http2;
        use hyper::service::service_fn;
        use hyper::{HeaderMap, Response};
        use tokio::net::TcpListener;

        const PROTO: &str = "syntax = \"proto3\"; package t; message M {} \
                                 service S { rpc Stream (M) returns (stream M); }";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = TokioIo::new(sock);
                    let svc = service_fn(|_req| async {
                        let frame1: Vec<u8> = vec![0, 0, 0, 0, 0];
                        let frame2: Vec<u8> = vec![0, 0, 0, 0, 0];
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let items = vec![
                            Ok::<_, std::convert::Infallible>(Frame::data(
                                hyper::body::Bytes::from(frame1),
                            )),
                            Ok(Frame::data(hyper::body::Bytes::from(frame2))),
                            Ok(Frame::trailers(trailers)),
                        ];
                        let body = StreamBody::new(futures_util::stream::iter(items));
                        let resp = Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    });
                    let _ = http2::Builder::new(TokioExecutor)
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let mut grpc_spec = base_runner_spec();
        grpc_spec.kind = SpecKind::Grpc;
        grpc_spec.target = format!("http://{addr}");
        grpc_spec.grpc = Some(GrpcSpecConfig::default());
        grpc_spec.phases[0].executor = ExecutorKind::ConstantVus;
        grpc_spec.phases[0].rate = None;
        grpc_spec.phases[0].vus = Some(1);
        grpc_spec.phases[0].duration = "120ms".to_string();
        grpc_spec.scenarios[0].steps = vec![StepConfig {
            name: Some("stream_step".to_string()),
            grpc: Some(GrpcStepConfig {
                method: "t.S/Stream".to_string(),
                json: Some(serde_json::json!({})),
                mode: GrpcMode::ServerStreaming,
                ..Default::default()
            }),
            ..Default::default()
        }];

        let mut op = OperatorPolicy::default();
        op.cidrs.allow_loopback = true;
        let policy = op.intersect(&grpc_spec.safety);
        let options = RunnerOptions {
            grpc_descriptor_pool: Some(
                crate::protocols::load_descriptor_pool_from_proto_source("t.proto", PROTO).unwrap(),
            ),
            ..Default::default()
        };
        let grpc_runner = ScenarioRunner::new_with_options(
            grpc_spec,
            policy,
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            4,
            options,
        )
        .await
        .unwrap();
        let summary = grpc_runner.run(false).await.unwrap();
        assert!(summary.http_reqs_total >= 1);
        let agg = grpc_runner.runtime.histogram_aggregator.lock().unwrap();
        let ttfm_key = MetricKey {
            scenario: "s1".to_string(),
            step: "stream_step:ttfm".to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        let inter_key = MetricKey {
            scenario: "s1".to_string(),
            step: "stream_step:inter_msg".to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        assert!(
            agg.by_key(&ttfm_key).is_some_and(|h| !h.is_empty()),
            "expected stream_step:ttfm samples"
        );
        assert!(
            agg.by_key(&inter_key).is_some_and(|h| !h.is_empty()),
            "expected stream_step:inter_msg samples"
        );
        srv.abort();
    }
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn account_step_outcome_after_response_skip_jump_and_abort() {
    use crate::config::{AbortOnConfig, ExtractConfig, HooksConfig, RhaiScriptSource, StepConfig};
    use crate::engine::pacer::{IterationClock, IterationContext};

    let make_hook_spec = |script: &str| {
        let mut spec = base_runner_spec();
        spec.safety.abort_on = Some(AbortOnConfig {
            error_rate: 0.5,
            window: "10s".to_string(),
            min_samples: Some(2),
        });
        spec.scenarios[0].steps = vec![
            StepConfig {
                name: Some("first".to_string()),
                get: Some("/first".to_string()),
                extract: [(
                    "secret_tok".to_string(),
                    ExtractConfig::json_path("$.secret_field", true),
                )]
                .into_iter()
                .collect(),
                hooks: Some(HooksConfig {
                    before_request: None,
                    after_response: Some(RhaiScriptSource {
                        script: Some(script.to_string()),
                        path: None,
                        wasm_path: None,
                        wasm_inline: None,
                    }),
                    max_operations: None,
                }),
                ..Default::default()
            },
            StepConfig {
                name: Some("target_step".to_string()),
                get: Some("/target".to_string()),
                ..Default::default()
            },
        ];
        spec
    };

    let stamp = PhaseStamp {
        phase_id: 0,
        record_metrics: true,
    };
    let now = Instant::now();

    // 1. SkipStep: advances step_idx, records http_req_failed=0, calls abort_on.record(false)
    {
        let runner = build_accounting_test_runner(make_hook_spec("resp.skip();")).await;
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
                latencies: PrimaryLatencies::Single(Duration::from_millis(3)),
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
        assert!(matches!(post, StepPostOutcome::NextStep));
        assert_eq!(step_idx, 1);
        assert_eq!(
            runner
                .runtime
                .histogram_aggregator
                .lock()
                .unwrap()
                .recorded_counters()
                .http_req_failed,
            0
        );
        // Because abort_on.record(false) recorded 1 success, 1 failure (1/2 = 0.5, not > 0.5) must not trip.
        let tracker = runner.runtime.abort_on.as_ref().unwrap();
        assert!(!tracker.record(true));
    }

    // 2. JumpTo: sets step_idx to target_step (1), records http_req_failed=0
    {
        let runner =
            build_accounting_test_runner(make_hook_spec("resp.jump_to(\"target_step\");")).await;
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
                latencies: PrimaryLatencies::Single(Duration::from_millis(3)),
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
        assert!(matches!(post, StepPostOutcome::NextStep));
        assert_eq!(step_idx, 1);
        assert_eq!(
            runner
                .runtime
                .histogram_aggregator
                .lock()
                .unwrap()
                .recorded_counters()
                .http_req_failed,
            0
        );
    }

    // 3. Hook abort: scrubs tainted secret extract from ErrorRingBuffer and records http_req_failed=1
    {
        let runner =
            build_accounting_test_runner(make_hook_spec("resp.abort_iteration(\"hook_abort\");"))
                .await;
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

        let tainted_val = "synthetic-hook-abort-secret-val";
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
                latencies: PrimaryLatencies::Single(Duration::from_millis(3)),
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
                check_fn: |_| StepCheckResult::Passed,
            }),
        );
        assert!(matches!(post, StepPostOutcome::BreakLoop));
        assert_eq!(
            runner
                .runtime
                .histogram_aggregator
                .lock()
                .unwrap()
                .recorded_counters()
                .http_req_failed,
            1
        );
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
}
