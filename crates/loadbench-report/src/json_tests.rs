use super::*;

#[test]
fn agentic_metrics_are_named_and_scalar_rate_is_repeated() {
    let agentic = loadbench_core::metrics::AgenticSummary {
        tasks_started: 5,
        tasks_finished: 4,
        tasks_succeeded: 3,
        turns_per_task: loadbench_core::metrics::AgentTurnStats::from_histogram(&[0, 1, 2, 0, 1]),
        ..Default::default()
    };
    let metrics: BTreeMap<String, MetricSummary> =
        agentic_report_metrics(&agentic).into_iter().collect();
    let turns = &metrics["agent_turns"];
    assert_eq!(turns.unit, "turns");
    assert_eq!(turns.stats.samples, 4);
    assert_eq!(turns.stats.min, 1.0);
    assert_eq!(turns.stats.p50, 2.0);
    assert_eq!(turns.stats.max, 4.0);
    let rate = &metrics["agent_task_success_rate"];
    assert_eq!(rate.unit, "ratio");
    assert_eq!(rate.stats.samples, 4);
    for v in [
        rate.stats.min,
        rate.stats.mean,
        rate.stats.p50,
        rate.stats.p95,
        rate.stats.max,
    ] {
        assert!((v - 0.75).abs() < 1e-12);
    }
    // Survives a JSON round trip as ordinary summary.metrics entries.
    let mut report = sample_report();
    report.summary.metrics.extend(metrics);
    let back: RunReport = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
    assert_eq!(
        back.summary.metrics["agent_task_success_rate"].unit,
        "ratio"
    );
    assert_eq!(back.summary.metrics["agent_turns"].stats.p50, 2.0);
}

fn sample_report() -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: "run-1".to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com/v1?token=secret_tok_999".to_string(),
        duration_secs: 60.0,
        environment: EnvironmentFingerprint::capture(),
        generator_health: GeneratorHealth {
            worker_cpu_pct: 42.0,
            dropped_iterations: 0,
            policy_throttled_total: 0,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: 0.0,
        },
        summary: RunSummary {
            http_reqs_total: 1000,
            http_req_failed: 2,
            error_rate: 0.002,
            rps: 16.6,
            iterations_total: 1000,
            retries_total: 1,
            http_req_duration_ms: LatencyStats {
                samples: 1000,
                min: 4.0,
                mean: 20.0,
                p50: 18.0,
                p90: 35.0,
                p95: 45.0,
                p99: 80.0,
                max: 120.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![ThresholdOutcome {
            expression: "http_req_duration{p95} < 100ms".to_string(),
            passed: true,
            actual: Some("45.0ms".to_string()),
            message: None,
        }],
        errors: vec![ErrorSample {
            scenario: "checkout".to_string(),
            step: "pay".to_string(),
            status: Some(500),
            count: 2,
            message: format!("upstream failed with {} super_secret_token_xyz", "Bearer"),
        }],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    }
}

#[test]
fn json_roundtrip_scrubs_secrets_and_validates_schema_version() {
    let redactor = Redactor::new();
    redactor.add_global_secret("super_secret_token_xyz");

    let report = sample_report();
    let json = report.to_json_string(&redactor).unwrap();
    assert!(!json.contains("secret_tok_999"));
    assert!(!json.contains("super_secret_token_xyz"));
    assert!(json.contains("[REDACTED]"));
    assert!(json.contains("\"schema_version\": \"1.0\""));

    let parsed = RunReport::from_json_str(&json).unwrap();
    assert_eq!(parsed.schema_version, "1.0");
    assert_eq!(parsed.summary.http_req_duration_ms.p95, 45.0);

    let bad_version = json.replace("\"1.0\"", "\"2.0\"");
    let err = RunReport::from_json_str(&bad_version).unwrap_err();
    assert!(matches!(err, ReportError::UnsupportedSchemaVersion(v) if v == "2.0"));
}

#[test]
fn json_report_scrubs_llm_provider_credential_headers() {
    let redactor = Redactor::new();
    let mut report = sample_report();
    report.errors[0].message = "provider rejected request\nx-api-key: test-key-not-real-a\nanthropic-api-key: test-key-not-real-b\nx-goog-api-key: test-key-not-real-g\nOpenAI-Organization: org-test-not-real\nContent-Type: application/json".to_string();
    report.thresholds[0].message = Some("openai-organization: org-test-not-real".to_string());

    let json = report.to_json_string(&redactor).unwrap();
    for secret in [
        "test-key-not-real-a",
        "test-key-not-real-b",
        "test-key-not-real-g",
        "org-test-not-real",
    ] {
        assert!(!json.contains(secret), "{secret} leaked: {json}");
    }
    assert!(json.contains("Content-Type: application/json"), "{json}");
}

#[test]
fn json_roundtrip_scrubs_capacity_probe_failure_reasons() {
    let redactor = Redactor::new();
    redactor.add_global_secret("super_secret_cap_token");

    let mut report = sample_report();
    report.capacity = Some(CapacityReport {
        max_sustainable_rps: 100.0,
        knee_rps: Some(90.0),
        knee_p99_ms: Some(40.0),
        stop_reason: CapacityStopReason::Converged,
        bottleneck: CapacityBottleneck::TargetSlo,
        policy_max_rps: None,
        probes: vec![CapacityProbe {
            index: 0,
            target_rps: 120.0,
            achieved_rps: 115.0,
            p99_ms: 250.0,
            error_rate: 0.1,
            dropped_iterations: 0,
            dispatch_lag_p99_ms: 1.0,
            duration_secs: 5.0,
            passed: false,
            failure_reasons: vec![
                "probe failed against https://api.example.com?token=cap_query_secret".to_string(),
                format!("{} super_secret_cap_token rejected", "Bearer"),
            ],
        }],
    });

    let json = report.to_json_string(&redactor).unwrap();
    assert!(!json.contains("cap_query_secret"), "{json}");
    assert!(!json.contains("super_secret_cap_token"), "{json}");
    assert!(json.contains("[REDACTED]"), "{json}");
}

#[test]
fn format_unix_secs_iso8601_handles_epoch_leap_day_and_modern_dates() {
    assert_eq!(format_unix_secs_iso8601(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_unix_secs_iso8601(1_709_251_199),
        "2024-02-29T23:59:59Z"
    );
    assert_eq!(
        format_unix_secs_iso8601(1_795_843_811),
        "2026-11-28T05:30:11Z"
    );

    let ts = format_utc_timestamp(UNIX_EPOCH + std::time::Duration::from_secs(1_709_251_199));
    assert_eq!(ts, "2024-02-29T23:59:59Z");

    let now = current_utc_timestamp();
    assert_eq!(now.len(), 20);
    assert!(now.ends_with('Z'));
}

#[test]
fn generate_run_id_is_unique_and_passes_store_validation() {
    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..200 {
        let id = generate_run_id();
        assert!(!id.contains(':'));
        assert!(crate::store::validate_run_id(&id).is_ok());
        assert!(ids.insert(id), "duplicate run_id generated");
    }
}
