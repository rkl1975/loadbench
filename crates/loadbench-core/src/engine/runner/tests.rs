use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::dispatch::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
use super::init::register_step_sensitive_headers;
use super::metrics_rec::{dispatch_lag_p99_ms, record_dispatch_lag};
use super::schedule_util::build_phase_schedule;
use super::*;
use crate::config::{ConfigError, ExecutorKind, ExtractFailurePolicy, PhaseConfig};
use crate::engine::lifecycle::ShutdownSignal;
use crate::engine::pacer::PhaseSchedule;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::metrics::MetricKey;
use crate::metrics::histogram::new_u64_aggregate;
use crate::metrics::{PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::ProtocolConnector;
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{ShutdownController, TransportConfig};

#[test]
fn think_time_parses_all_distributions_and_samples_non_negative() {
    let mut rng = rand::rng();

    let fixed = ThinkTime::parse("50ms", "/think_time").unwrap();
    assert_eq!(fixed.sample(&mut rng), Duration::from_millis(50));

    let uniform = ThinkTime::parse("uniform(10ms, 30ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let d = uniform.sample(&mut rng);
        assert!(d >= Duration::from_millis(10) && d <= Duration::from_millis(30));
    }

    let normal = ThinkTime::parse("normal(20ms, 5ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let _ = normal.sample(&mut rng);
    }

    let exp = ThinkTime::parse("exponential(15ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let _ = exp.sample(&mut rng);
    }

    assert!(ThinkTime::parse("uniform(50ms, 10ms)", "/think_time").is_err());
}

#[test]
fn evaluate_thresholds_honors_quantiles_scenarios_units_and_fails_closed() {
    let summary = RunSummary {
        http_reqs_total: 100,
        http_req_failed: 2,
        error_rate: 0.02,
        dropped_iterations: 0,
        policy_throttled_total: 1,
        p50_service_ms: 15.0,
        p95_service_ms: 120.0,
        p99_service_ms: 250.0,
        p95_co_ms: 180.0,
        ..Default::default()
    };

    // Summary-only mode honors p50/p95/p99, skips baseline_diff, and handles != and units.
    let (passed, outcomes) = evaluate_run_thresholds_detailed(
        &[
            "http_req_duration{quantile:p50}<20ms".to_string(),
            "http_req_duration{quantile:p99} <= 0.3s".to_string(),
            "http_req_failed <= 2%".to_string(),
            "dropped_iterations != 5".to_string(),
            "policy_throttled_total == 1".to_string(),
            "baseline_diff{metric:http_req_duration,quantile:p95} < +15%".to_string(),
        ],
        &summary,
    );
    assert!(passed, "expected pass, got outcomes: {outcomes:?}");
    assert_eq!(outcomes.len(), 5, "baseline_diff must be skipped");

    // p99 check fails when violated (not hardcoded to p95!).
    assert!(!evaluate_run_thresholds(
        &["http_req_duration{quantile:p99} < 200ms".to_string()],
        &summary
    ));

    // Fail closed on invalid syntax, unparseable RHS, unknown metric/op/quantile/unit.
    for bad in [
        "http_req_duration < not_a_number",
        "http_req_duration < 100zz",
        "http_req_duration ~= 100ms",
        "unknown_metric < 10",
        "http_req_duration{quantile:p42} < 100ms",
        "http_req_duration < 15%",
        "http_req_failed < 10ms",
        "dropped_iterations < 5s",
        "just_one_token",
    ] {
        let (ok, res) = evaluate_run_thresholds_detailed(&[bad.to_string()], &summary);
        assert!(!ok, "invalid expression '{bad}' must fail closed");
        assert!(!res[0].passed);
        assert!(res[0].message.is_some());
    }

    // Full histogram stats + per-scenario evaluation.
    let service_stats = LatencyStatsMs {
        samples: 100,
        min_ms: 2.5,
        mean_ms: 35.0,
        p50_ms: 15.0,
        p90_ms: 90.0,
        p95_ms: 120.0,
        p99_ms: 250.0,
        p999_ms: 400.0,
        max_ms: 500.0,
    };
    let mut scenarios = BTreeMap::new();
    scenarios.insert(
        "checkout".to_string(),
        ScenarioRunStats {
            http_reqs_total: 40,
            http_req_failed: 1,
            error_rate: 0.025,
            service_latency: LatencyStatsMs {
                samples: 40,
                min_ms: 5.0,
                mean_ms: 42.0,
                p50_ms: 30.0,
                p90_ms: 85.0,
                p95_ms: 110.0,
                p99_ms: 190.0,
                p999_ms: 210.0,
                max_ms: 220.0,
            },
            co_latency: LatencyStatsMs::default(),
        },
    );

    let (ok, sc_outcomes) = evaluate_thresholds_with_stats(
        &[
            "http_req_duration{quantile:min} >= 2000us".to_string(),
            "http_req_duration{quantile:mean} < 40ms".to_string(),
            "http_req_duration{quantile:p90} <= 90ms".to_string(),
            "http_req_duration{quantile:max} <= 500ms".to_string(),
            "http_req_duration{scenario:checkout,quantile:p99} < 200ms".to_string(),
            "http_req_failed{scenario:checkout} <= 3%".to_string(),
        ],
        &summary,
        &service_stats,
        None,
        Some(&scenarios),
    );
    assert!(ok, "unexpected failure: {sc_outcomes:?}");

    // Unknown scenario must fail closed.
    let (unknown_ok, _) = evaluate_thresholds_with_stats(
        &["http_req_duration{scenario:missing,quantile:p95} < 200ms".to_string()],
        &summary,
        &service_stats,
        None,
        Some(&scenarios),
    );
    assert!(!unknown_ok);
}

#[test]
fn ramping_vus_preserves_zero_start_and_end_vus() {
    let phase_zero_start = PhaseConfig {
        name: "ramp_up".to_string(),
        executor: ExecutorKind::RampingVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: None,
        start_vus: Some(0),
        end_vus: Some(10),
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let sched = build_phase_schedule(&phase_zero_start, 0, Some(4)).expect("schedule");
    assert_eq!(
        sched,
        PhaseSchedule::RampingVus {
            start_vus: 0,
            end_vus: 4,
            duration: Duration::from_secs(5),
        }
    );

    let phase_zero_end = PhaseConfig {
        name: "ramp_down".to_string(),
        executor: ExecutorKind::RampingVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: None,
        start_vus: Some(6),
        end_vus: Some(0),
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let sched_down = build_phase_schedule(&phase_zero_end, 1, None).expect("schedule");
    assert_eq!(
        sched_down,
        PhaseSchedule::RampingVus {
            start_vus: 6,
            end_vus: 0,
            duration: Duration::from_secs(5),
        }
    );

    // ConstantVus still enforces minimum of 1 VU.
    let constant_zero = PhaseConfig {
        name: "const".to_string(),
        executor: ExecutorKind::ConstantVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: Some(0),
        start_vus: None,
        end_vus: None,
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let const_sched = build_phase_schedule(&constant_zero, 2, None).expect("schedule");
    assert_eq!(
        const_sched,
        PhaseSchedule::ConstantVus {
            vus: 1,
            duration: Duration::from_secs(5),
        }
    );
}

#[test]
fn dispatch_lag_p99_aggregates_open_loop_iterations_only() {
    use crate::engine::pacer::{IterationClock, IterationContext};

    let ctx = |scheduled_lag_ms: Option<u64>| {
        let iter_start = std::time::Instant::now();
        let scheduled_at = scheduled_lag_ms.map(|ms| iter_start - Duration::from_millis(ms));
        IterationContext {
            vu_id: 0,
            iter_index: 0,
            scheduled_at,
            iter_start,
            clock: IterationClock::new(scheduled_at, iter_start),
        }
    };

    let hist = Mutex::new(new_u64_aggregate().expect("hist"));
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // Closed-loop iterations (no schedule) never contribute: p99 stays 0.0.
    for _ in 0..50 {
        record_dispatch_lag(&hist, &ctx(None), true);
    }
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // Non-recording (warm-up) phases are skipped as well.
    record_dispatch_lag(&hist, &ctx(Some(500)), false);
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // 98 iterations at 1 ms lag + 2 at 80 ms: p99 lands on the slow tail.
    for _ in 0..98 {
        record_dispatch_lag(&hist, &ctx(Some(1)), true);
    }
    for _ in 0..2 {
        record_dispatch_lag(&hist, &ctx(Some(80)), true);
    }
    let p99 = dispatch_lag_p99_ms(&hist);
    assert!((79.0..=81.0).contains(&p99), "p99={p99}");
}

#[tokio::test]
async fn run_reports_dispatch_lag_for_open_loop_and_zero_for_closed_loop() {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if sock
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    for (executor, expect_lag) in [
        (ExecutorKind::ConstantArrivalRate, true),
        (ExecutorKind::ConstantVus, false),
    ] {
        let mut spec = base_runner_spec();
        spec.target = format!("http://{addr}");
        spec.phases[0].executor = executor;
        spec.phases[0].rate = Some(20);
        spec.phases[0].vus = Some(1);
        spec.phases[0].duration = "300ms".to_string();
        let mut op = OperatorPolicy::default();
        op.cidrs.allow_loopback = true;
        let effective = op.intersect(&spec.safety);
        let runner = ScenarioRunner::new(
            spec,
            effective,
            Some(SsrfPolicy {
                allow_loopback: Some(vec![]),
                ..SsrfPolicy::default()
            }),
            Redactor::new(),
            TransportConfig::default(),
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            16,
        )
        .await
        .expect("runner");
        let summary = runner.run(false).await.expect("run");
        assert!(summary.completed_iterations > 0, "{executor:?}");
        if expect_lag {
            assert!(summary.dispatch_lag_p99_ms > 0.0, "{executor:?}");
        } else {
            assert_eq!(summary.dispatch_lag_p99_ms, 0.0, "{executor:?}");
        }
    }
}

#[test]
fn latency_stats_from_hist_handles_empty_and_populated_histograms() {
    let empty = new_u64_aggregate().expect("hist");
    let empty_stats = latency_stats_from_hist(&empty);
    assert_eq!(empty_stats, LatencyStatsMs::default());

    let mut h = new_u64_aggregate().expect("hist");
    for ms in [10u64, 20, 30, 40, 50, 60, 70, 80, 90, 100] {
        h.record(ms * 1_000).expect("record");
    }
    let stats = latency_stats_from_hist(&h);
    assert_eq!(stats.samples, 10);
    assert!((stats.min_ms - 10.0).abs() <= 0.1);
    assert!((stats.mean_ms - 55.0).abs() <= 0.5);
    assert!((stats.p90_ms - 90.0).abs() <= 1.0);
    assert!((stats.max_ms - 100.0).abs() <= 1.0);
}

#[test]
fn shutdown_signal_separates_sigint_from_internal_graceful_stop() {
    let sig = ShutdownSignal::new(ShutdownController::new(), ShutdownController::new());
    assert_eq!(sig.stage(), 0);
    assert!(!sig.sigint_triggered());

    sig.trigger_graceful_stop();
    assert_eq!(sig.stage(), 1);
    assert!(
        !sig.sigint_triggered(),
        "internal graceful stop must not mark sigint_triggered"
    );

    sig.trigger_hard_stop();
    assert_eq!(sig.stage(), 2);
    assert!(
        !sig.sigint_triggered(),
        "internal hard stop must not mark sigint_triggered"
    );

    let sig2 = ShutdownSignal::new(ShutdownController::new(), ShutdownController::new());
    assert_eq!(sig2.handle_sigint(), 1);
    assert!(sig2.sigint_triggered());
}

fn base_runner_spec() -> Spec {
    use crate::config::{ScenarioConfig, SpecKind, StepConfig};

    Spec {
        version: "1".to_string(),
        kind: SpecKind::Http,
        target: "https://staging.example.com".to_string(),
        timeouts: Default::default(),
        safety: Default::default(),
        setup: Vec::new(),
        teardown: Vec::new(),
        auth: None,
        grpc: None,
        telemetry: None,
        hooks: None,
        feeders: BTreeMap::new(),
        phases: vec![PhaseConfig {
            name: "p1".to_string(),
            executor: ExecutorKind::ConstantArrivalRate,
            rate: Some(5),
            start_rate: None,
            end_rate: None,
            vus: None,
            start_vus: None,
            end_vus: None,
            duration: "1s".to_string(),
            max_in_flight: None,
            record_metrics: true,
        }],
        thresholds: Vec::new(),
        scenarios: vec![ScenarioConfig {
            name: "s1".to_string(),
            weight: None,
            on_extract_failure: ExtractFailurePolicy::AbortIteration,
            retry_on: None,
            steps: vec![StepConfig {
                get: Some("/healthz".to_string()),
                ..Default::default()
            }],
        }],
        pricing: BTreeMap::new(),
    }
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn mixed_runner_initializes_only_referenced_protocol_runtimes() {
    use crate::config::{GrpcSpecConfig, GrpcStepConfig, SpecKind, StepConfig, WsStepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    const PROTO: &str = "syntax = \"proto3\"; package a; message M {} \
                             service S { rpc Call (M) returns (M); }";
    let http = StepConfig {
        get: Some("/".to_string()),
        ..Default::default()
    };
    let grpc = StepConfig {
        grpc: Some(GrpcStepConfig {
            method: "a.S/Call".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let ws = StepConfig {
        ws: Some(WsStepConfig::default()),
        ..Default::default()
    };
    for (steps, want_grpc, want_ws) in [
        (vec![http.clone(), grpc.clone()], true, false),
        (vec![http.clone(), ws], false, true),
        (vec![http], false, false),
    ] {
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Mixed;
        spec.scenarios[0].steps = steps;
        spec.grpc = want_grpc.then(|| GrpcSpecConfig {
            reflection: true,
            ..Default::default()
        });
        let mut options = RunnerOptions::default().with_max_ws_connections(4);
        options.grpc_descriptor_pool = Some(
            crate::protocols::load_descriptor_pool_from_proto_source("a.proto", PROTO).unwrap(),
        );
        let runner = ScenarioRunner::new_with_options(
            spec,
            OperatorPolicy::default().intersect(&Default::default()),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            4,
            options,
        )
        .await
        .unwrap();
        let rt = &runner.runtime;
        assert_eq!(rt.grpc.is_some(), want_grpc);
        assert_eq!(rt.ws.is_some(), want_ws);
        assert_eq!(
            rt.target_connectors.len(),
            usize::from(want_grpc) + usize::from(want_ws)
        );
        #[cfg(feature = "http3")]
        assert!(rt.h3.is_none());
    }
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn mixed_targets_get_isolated_tls_and_share_the_connection_budget() {
    use crate::config::{GrpcSpecConfig, GrpcStepConfig, SpecKind, StepConfig, WsStepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    const PROTO: &str = "syntax = \"proto3\"; package a; message M {} \
                             service S { rpc Call (M) returns (M); }";
    let grpc = |target: &str| StepConfig {
        target: Some(target.to_string()),
        grpc: Some(GrpcStepConfig {
            method: "a.S/Call".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    // Same host, different ports: rustls would otherwise share sessions by server name.
    spec.scenarios[0].steps = vec![
        grpc("https://svc.example.com:8443"),
        grpc("https://svc.example.com:9443"),
        StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        },
    ];
    spec.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    let mut options = RunnerOptions::default()
        .with_max_grpc_connections(7)
        .with_max_ws_connections(7);
    options.grpc_descriptor_pool =
        Some(crate::protocols::load_descriptor_pool_from_proto_source("a.proto", PROTO).unwrap());
    let runner = ScenarioRunner::new_with_options(
        spec,
        OperatorPolicy::default().intersect(&Default::default()),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        options,
    )
    .await
    .unwrap();
    let rt = &runner.runtime;
    let connectors: Vec<&Arc<ProtocolConnector>> = rt.target_connectors.values().collect();
    assert_eq!(connectors.len(), 3);
    for (i, a) in connectors.iter().enumerate() {
        assert!(!Arc::ptr_eq(
            a.tls_config(),
            rt.protocol_connector.tls_config()
        ));
        for b in &connectors[i + 1..] {
            assert!(!Arc::ptr_eq(a.tls_config(), b.tls_config()));
        }
    }
    // 7 connections over 3 pooled targets: 2 slots each.
    assert_eq!(rt.grpc.as_ref().unwrap().max_connections, Some(2));
    assert_eq!(rt.ws.as_ref().unwrap().max_connections, Some(2));
    assert_eq!(rt.grpc.as_ref().unwrap().slot_id(5), 1);
}

#[tokio::test]
async fn scenario_runner_fails_fast_on_disabled_features_before_feeder_io() {
    use crate::config::SpecKind;
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::default().intersect(&Default::default());

    #[cfg(not(feature = "protocols"))]
    {
        use crate::config::{
            FeederConfig, GrpcStepConfig, SseStepConfig, StepConfig, WsStepConfig,
        };
        for (kind, step, expected_cap) in [
            (
                SpecKind::Grpc,
                StepConfig {
                    grpc: Some(GrpcStepConfig {
                        method: "orders.v1.OrderService/Create".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                "grpc",
            ),
            (
                SpecKind::Ws,
                StepConfig {
                    ws: Some(WsStepConfig::default()),
                    ..Default::default()
                },
                "ws",
            ),
            (
                SpecKind::Sse,
                StepConfig {
                    sse: Some(SseStepConfig {
                        path: "/events".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                "sse",
            ),
        ] {
            let mut spec = base_runner_spec();
            spec.kind = kind;
            spec.scenarios[0].steps[0] = step;
            // Non-existent feeder path proves ScenarioRunner::new checks features BEFORE feeder I/O.
            spec.feeders.insert(
                "missing".to_string(),
                FeederConfig {
                    path: "/nonexistent/loadbench_must_not_open.csv".to_string(),
                    mode: Default::default(),
                    on_exhausted: Default::default(),
                    sensitive_columns: Vec::new(),
                    object_store: None,
                },
            );

            let err_new = match ScenarioRunner::new(
                spec.clone(),
                policy.clone(),
                None,
                Redactor::new(),
                TransportConfig::default(),
                Arc::clone(&dns),
                16,
            )
            .await
            {
                Ok(_) => panic!("disabled protocols must fail in ScenarioRunner::new"),
                Err(e) => e,
            };
            assert!(matches!(
                err_new,
                RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "protocols",
                    capability,
                    ref path,
                }) if capability == expected_cap && path == "/kind"
            ));

            let err_feeders = match ScenarioRunner::new_with_feeders(
                spec,
                policy.clone(),
                None,
                Redactor::new(),
                TransportConfig::default(),
                Arc::clone(&dns),
                16,
                Vec::new(),
            )
            .await
            {
                Ok(_) => {
                    panic!("disabled protocols must fail in ScenarioRunner::new_with_feeders")
                }
                Err(e) => e,
            };
            assert!(matches!(
                err_feeders,
                RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "protocols",
                    capability,
                    ref path,
                }) if capability == expected_cap && path == "/kind"
            ));
        }
    }

    #[cfg(not(feature = "http3"))]
    {
        use crate::config::FeederConfig;
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Http3;
        spec.feeders.insert(
            "missing".to_string(),
            FeederConfig {
                path: "/nonexistent/loadbench_must_not_open.csv".to_string(),
                mode: Default::default(),
                on_exhausted: Default::default(),
                sensitive_columns: Vec::new(),
                object_store: None,
            },
        );
        let err = match ScenarioRunner::new(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
        )
        .await
        {
            Ok(_) => panic!("disabled http3 must fail before feeder I/O"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "http3",
                capability: "http3",
                ref path,
            }) if path == "/kind"
        ));
    }

    #[cfg(not(feature = "telemetry"))]
    {
        use crate::config::TelemetryConfig;
        let mut spec = base_runner_spec();
        spec.telemetry = Some(TelemetryConfig::default());
        let err = match ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        {
            Ok(_) => panic!("disabled telemetry must fail"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "telemetry",
                ref path,
            }) if path == "/telemetry"
        ));
    }

    #[cfg(not(feature = "scripting"))]
    {
        use crate::config::HooksConfig;
        let mut spec = base_runner_spec();
        spec.hooks = Some(HooksConfig {
            max_operations: Some(100),
            ..Default::default()
        });
        let err = match ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        {
            Ok(_) => panic!("disabled scripting must fail"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/hooks"
        ));
    }

    #[cfg(feature = "http3")]
    {
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Http3;
        let runner = ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        .expect("http3 runner construction should succeed when http3 feature is enabled");
        let dry = runner
            .dry_run()
            .await
            .expect("http3 dry_run should succeed");
        assert_eq!(dry.scenarios, 1);
        assert_eq!(dry.rendered_preview_urls.len(), 1);
    }

    let _ = (dns, policy);
}

#[tokio::test]
async fn dry_run_and_smoke_error_fallback_scrub_target_url_secrets() {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.target =
        "https://svc:literal_pw@api.example.com/v1?api_key=secret_key_val_999&ok=1".to_string();
    spec.scenarios[0].steps[0].get = Some("/items/{{missing_template_var}}".to_string());

    let redactor = Redactor::new();
    redactor.add_env_secret("TEST_USER_PW", "literal_pw");
    redactor.add_env_secret("TEST_API_KEY", "secret_key_val_999");

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).expect("dns"));
    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let runner = ScenarioRunner::new_with_feeders(
        spec,
        policy,
        None,
        redactor,
        TransportConfig::default(),
        dns,
        16,
        Vec::new(),
    )
    .await
    .expect("runner");

    let dry = runner.dry_run().await.expect("dry_run");
    assert!(
        !dry.target.contains("secret_key_val_999") && !dry.target.contains("literal_pw"),
        "dry_run target leaked secret: {}",
        dry.target
    );
    assert_eq!(
        dry.target,
        "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
    );

    let smoke = runner.run_smoke().await.expect("run_smoke");
    assert!(!smoke.passed);
    assert_eq!(smoke.steps.len(), 1);
    assert!(
        !smoke.steps[0].url.contains("secret_key_val_999")
            && !smoke.steps[0].url.contains("literal_pw"),
        "smoke step url leaked secret: {}",
        smoke.steps[0].url
    );
    assert_eq!(
        smoke.steps[0].url,
        "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
    );
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn mixed_http3_targets_get_isolated_h3_clients_and_tls_configs() {
    use crate::config::{SpecKind, StepConfig, StepProtocol};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    spec.scenarios[0].steps = vec![
        StepConfig {
            target: Some("https://h3.example.com:443".to_string()),
            protocol: Some(StepProtocol::Http3),
            get: Some("/a".to_string()),
            ..Default::default()
        },
        StepConfig {
            target: Some("https://h3.example.com:8443".to_string()),
            protocol: Some(StepProtocol::Http3),
            get: Some("/b".to_string()),
            ..Default::default()
        },
    ];
    let runner = ScenarioRunner::new_with_options(
        spec,
        OperatorPolicy::default().intersect(&Default::default()),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let rt = &runner.runtime;
    assert!(rt.h3.is_none());
    assert_eq!(rt.h3_targets.len(), 2);
    let c1 = rt.h3_targets.get("https://h3.example.com:443").unwrap();
    let c2 = rt.h3_targets.get("https://h3.example.com:8443").unwrap();
    assert!(!Arc::ptr_eq(c1, c2));
    assert!(!Arc::ptr_eq(
        c1.connector().tls_config(),
        c2.connector().tls_config()
    ));
}

#[test]
fn register_step_sensitive_headers_taints_literal_siblings_when_connection_init_has_templates() {
    use crate::config::{StepConfig, WsStepConfig};
    use serde_json::json;

    let step = StepConfig {
        ws: Some(WsStepConfig {
            connection_init: Some(json!({
                "authorization": "Bearer literal-init-secret-999",
                "nested": { "api_key": "{{rows.dynamic_key}}" },
                "prompt_tokens": 1200
            })),
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    assert_eq!(redactor.scrub_str("literal-init-secret-999"), "[REDACTED]");
    assert_eq!(
        redactor.scrub_str("{{rows.dynamic_key}}"),
        "{{rows.dynamic_key}}"
    );
    assert_eq!(redactor.scrub_str("1200"), "1200");
}

#[test]
fn register_step_sensitive_headers_taints_llm_provider_credentials_on_sse_steps() {
    use crate::config::{SseStepConfig, StepConfig};

    let mut headers = std::collections::BTreeMap::new();
    headers.insert("x-api-key".to_string(), "test-key-not-real-a".to_string());
    headers.insert(
        "anthropic-api-key".to_string(),
        "test-key-not-real-b".to_string(),
    );
    headers.insert(
        "x-goog-api-key".to_string(),
        "test-key-not-real-g".to_string(),
    );
    headers.insert(
        "OpenAI-Organization".to_string(),
        "org-test-not-real".to_string(),
    );
    headers.insert("content-type".to_string(), "application/json".to_string());
    let step = StepConfig {
        sse: Some(SseStepConfig {
            path: "/v1/chat/completions".to_string(),
            headers,
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    for secret in [
        "test-key-not-real-a",
        "test-key-not-real-b",
        "test-key-not-real-g",
        "org-test-not-real",
    ] {
        assert_eq!(
            redactor.scrub_str(&format!("provider echoed {secret}")),
            "provider echoed [REDACTED]",
            "{secret}"
        );
    }
    assert_eq!(redactor.scrub_str("application/json"), "application/json");
}

/// Review round 2, finding 3: `agentic_loop` tool-handler credentials (HTTP headers, gRPC
/// metadata, MCP headers) are tainted like step headers.
#[test]
fn register_step_sensitive_headers_taints_agentic_tool_handler_credentials() {
    use crate::config::{
        AgenticLoopConfig, GrpcToolHandlerConfig, HttpToolHandlerConfig, McpToolHandlerConfig,
        SseStepConfig, StepConfig, ToolHandlerConfig,
    };

    let hdrs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let mut handlers = std::collections::BTreeMap::new();
    handlers.insert(
        "http_tool".to_string(),
        ToolHandlerConfig {
            http: Some(HttpToolHandlerConfig {
                headers: hdrs(&[
                    ("Authorization", "Bearer test-tool-secret-http"),
                    ("X-Dynamic-Key", "{{rows.k}}"),
                    ("Accept", "application/json"),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    handlers.insert(
        "grpc_tool".to_string(),
        ToolHandlerConfig {
            grpc: Some(GrpcToolHandlerConfig {
                metadata: hdrs(&[("x-api-key", "test-tool-secret-grpc")]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    handlers.insert(
        "mcp_tool".to_string(),
        ToolHandlerConfig {
            mcp: Some(McpToolHandlerConfig {
                headers: hdrs(&[("authorization", "Bearer test-tool-secret-mcp")]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let step = StepConfig {
        sse: Some(SseStepConfig {
            path: "/v1/chat/completions".to_string(),
            agentic_loop: Some(AgenticLoopConfig {
                max_turns: 2,
                max_context_tokens: 1000,
                max_tool_calls_per_turn: None,
                max_tool_argument_bytes: None,
                max_tool_result_bytes: None,
                tool_handlers: handlers,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    for secret in [
        "test-tool-secret-http",
        "test-tool-secret-grpc",
        "test-tool-secret-mcp",
    ] {
        let scrubbed = redactor.scrub_str(&format!("401: bad credential Bearer {secret}"));
        assert!(!scrubbed.contains(secret), "{scrubbed}");
        assert!(scrubbed.contains("[REDACTED]"), "{scrubbed}");
    }
    assert_eq!(redactor.scrub_str("{{rows.k}}"), "{{rows.k}}");
    assert_eq!(redactor.scrub_str("application/json"), "application/json");
}

#[tokio::test]
async fn scenario_runner_enforces_effective_allow_hosts_even_when_ssrf_policy_is_none() {
    use crate::config::{SpecKind, StepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    spec.safety.allow_hosts = vec!["allowed.example.com".to_string()];
    spec.scenarios[0].steps = vec![StepConfig {
        target: Some("https://evil.example.com".to_string()),
        get: Some("/".to_string()),
        ..Default::default()
    }];
    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let err = match ScenarioRunner::new(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
    )
    .await
    {
        Ok(_) => panic!("disallowed step target must be rejected even with ssrf_policy: None"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        RunnerError::Config(ConfigError::SemanticValidation { .. })
    ));
}

#[cfg(feature = "protocols")]
#[test]
fn top_level_grpc_error_mentions_mixed() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://example.com"
grpc:
  reflection: true
phases:
  - { name: p, executor: constant-vus, vus: 1, duration: 1s }
scenarios:
  - name: s
    steps:
      - { get: / }
"#;
    let err = crate::config::validate_str_with_env(
        yaml,
        &crate::config::ProcessEnv,
        crate::config::EnvOptions::default(),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("mixed"), "{msg}");
}

#[tokio::test]
async fn h1_runner_exposes_client_cert_reloader_with_preloaded_pem_and_redacted_debug() {
    use crate::config::{AuthConfig, MtlsClientRotationConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let key_a = rcgen::KeyPair::generate().unwrap();
    let cert_a = rcgen::CertificateParams::new(vec!["a.test".to_owned()])
        .unwrap()
        .self_signed(&key_a)
        .unwrap();
    let key_b = rcgen::KeyPair::generate().unwrap();
    let cert_b = rcgen::CertificateParams::new(vec!["b.test".to_owned()])
        .unwrap()
        .self_signed(&key_b)
        .unwrap();

    let mut spec = base_runner_spec();
    spec.auth = Some(AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: "<preloaded:mtls_client_cert>".to_owned(),
            client_key: "<preloaded:mtls_client_key>".to_owned(),
            refresh_interval: Some("10ms".to_owned()),
        }),
        ..Default::default()
    });

    let opts = RunnerOptions::default().with_preloaded_client_cert_pem(
        cert_a.pem().into_bytes(),
        zeroize::Zeroizing::new(key_a.serialize_pem().into_bytes()),
    );
    let dbg = format!("{opts:?}");
    assert!(dbg.contains("has_preloaded_client_cert_pem: true"), "{dbg}");
    assert!(!dbg.contains("PRIVATE KEY"), "{dbg}");

    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let runner = ScenarioRunner::new_with_options(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        opts,
    )
    .await
    .unwrap();

    let reloader = runner.client_cert_reloader().expect("reloader exposed");
    assert_eq!(reloader.generation(), 0);
    reloader
        .reload_from_pem(cert_b.pem().as_bytes(), key_b.serialize_pem().as_bytes())
        .unwrap();
    assert_eq!(reloader.generation(), 1);
}

#[tokio::test]
async fn m8_runner_uses_filtered_aws_env_instead_of_ambient_process_env() {
    use crate::config::{AuthConfig, AwsCredentialSource, AwsSigV4Config};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.auth = Some(AuthConfig {
        aws_sigv4: Some(AwsSigV4Config {
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
            credentials: Some(AwsCredentialSource::Env),
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            role_arn: None,
            web_identity_token_file: None,
        }),
        ..Default::default()
    });
    let policy = OperatorPolicy::default().intersect(&spec.safety);

    // 1. Empty filtered env fails credential resolution even if ambient env vars exist.
    let empty_env: crate::transport::aws_credentials::EnvLookup = Arc::new(|_| None);
    let err = match ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_aws_env(empty_env),
    )
    .await
    {
        Ok(_) => panic!("empty filtered aws_env must reject env credentials"),
        Err(e) => e,
    };
    assert!(
        matches!(err, RunnerError::TransportAuth(_)),
        "expected TransportAuth error, got {err:?}"
    );

    // 2. Allowlisted filtered env resolves credentials and signs requests with those values.
    let filtered_env: crate::transport::aws_credentials::EnvLookup = Arc::new(|name| match name {
        "AWS_ACCESS_KEY_ID" => Some("AKIDFILTERED00000001".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("filtered-secret-not-real".to_owned()),
        _ => None,
    });
    let runner = ScenarioRunner::new_with_options(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_aws_env(filtered_env),
    )
    .await
    .unwrap();
    let signer = runner
        .runtime
        .transport_auth
        .signer
        .as_ref()
        .expect("signer constructed");
    let creds = signer.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "AKIDFILTERED00000001");
}

#[tokio::test]
async fn zero_work_phase_sleep_opt_in_preserves_default_fast_skip_and_cancels_on_shutdown() {
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.phases = vec![PhaseConfig {
        name: "zero".to_owned(),
        executor: ExecutorKind::ConstantVus,
        vus: Some(1),
        start_vus: None,
        end_vus: None,
        rate: None,
        start_rate: None,
        end_rate: None,
        max_in_flight: Some(0),
        duration: "200ms".to_owned(),
        record_metrics: true,
    }];
    let policy = crate::safety::OperatorPolicy::default().intersect(&spec.safety);

    // 1. Default RunnerOptions (`sleep_zero_work_phases: false`) fast-skips `max_in_flight: 0`.
    let default_runner = ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    let summary = default_runner.run(false).await.unwrap();
    assert_eq!(summary.http_reqs_total, 0);
    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "default RunnerOptions must fast-skip zero-work phase, took {:?}",
        t0.elapsed()
    );

    // 2. Opt-in `with_sleep_zero_work_phases(true)` sleeps `schedule.duration()`.
    let sleep_runner = ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_sleep_zero_work_phases(true),
    )
    .await
    .unwrap();
    let t1 = Instant::now();
    let summary = sleep_runner.run(false).await.unwrap();
    assert_eq!(summary.http_reqs_total, 0);
    assert!(
        t1.elapsed() >= Duration::from_millis(150),
        "sleep_zero_work_phases(true) must sleep phase duration, took {:?}",
        t1.elapsed()
    );

    // 3. Opt-in sleep cancels promptly on shutdown signal.
    let mut long_spec = spec;
    long_spec.phases[0].duration = "5s".to_owned();
    let cancel_runner = ScenarioRunner::new_with_options(
        long_spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_sleep_zero_work_phases(true),
    )
    .await
    .unwrap();
    let t2 = Instant::now();
    let ((), run_res) = tokio::join!(
        async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_runner.shutdown_signal().trigger_graceful_stop();
        },
        cancel_runner.run(false),
    );
    let _ = run_res.unwrap();
    assert!(
        t2.elapsed() < Duration::from_millis(500),
        "zero-work phase sleep must cancel promptly on shutdown, took {:?}",
        t2.elapsed()
    );
}

async fn build_accounting_test_runner(spec: Spec) -> ScenarioRunner {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut op = OperatorPolicy::default();
    op.cidrs.allow_loopback = true;
    let policy = op.intersect(&spec.safety);
    ScenarioRunner::new(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
    )
    .await
    .unwrap()
}

fn make_accounting_ctx<'a>(
    runner: &'a ScenarioRunner,
    stamp: PhaseStamp,
    attempt_start: Instant,
    http_reqs_total: u64,
    retries_total: u64,
) -> StepAccountingCtx<'a> {
    let scenario = &runner.runtime.scenarios[0];
    StepAccountingCtx {
        rt: &runner.runtime,
        scenario_idx: 0,
        scenario,
        sc_metrics: &runner.runtime.scenario_metrics[0],
        step: &scenario.steps[0],
        stamp,
        record_metrics: true,
        url: "http://127.0.0.1:8080/healthz",
        req_method: "GET",
        req_hdrs: &[],
        req_body_bytes: None,
        attempt_start,
        http_reqs_total,
        retries_total,
    }
}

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

    let secret_val = "synthetic-tainted-value-for-test";
    let body = format!("{{\"secret_field\":\"{secret_val}\"}}");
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
        !snippet.contains(secret_val),
        "raw secret leaked: {snippet}"
    );
    assert!(
        snippet.contains("[REDACTED]"),
        "expected [REDACTED] in snippet: {snippet}"
    );
}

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

        let secret_val = "synthetic-hook-abort-secret-val";
        let body = format!("{{\"secret_field\":\"{secret_val}\"}}");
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
            !snippet.contains(secret_val),
            "raw secret leaked: {snippet}"
        );
        assert!(
            snippet.contains("[REDACTED]"),
            "expected [REDACTED] in snippet: {snippet}"
        );
    }
}

#[test]
fn smoke_snippet_scrubs_secret_spanning_truncation_boundary() {
    let redactor = Redactor::new();
    let mut guard = redactor.ephemeral_guard();
    let token = "boundary_token_0000000000_tail";
    guard.add_ephemeral_secret(token);

    // Place the token so it straddles the 512-byte and 1024-byte caps.
    for cap in [512usize, 1024usize] {
        let prefix = "x".repeat(cap - 10);
        let body = format!("{prefix}{token}_after");
        let snip = super::taint_rec::scrub_and_truncate_smoke_bytes(&guard, body.as_bytes(), cap)
            .expect("non-empty body must produce snippet");
        assert!(snip.len() <= cap, "snippet exceeded cap {cap}");
        assert!(
            !snip.contains(&token[..10]),
            "unredacted secret prefix leaked across {cap}-byte boundary: {snip}"
        );
        assert!(
            snip.contains("[REDACTED]"),
            "expected [REDACTED] in {cap}-byte snippet: {snip}"
        );
    }

    assert!(
        super::taint_rec::scrub_and_truncate_smoke_bytes(&guard, b"", 512).is_none(),
        "empty body must return None"
    );
}
