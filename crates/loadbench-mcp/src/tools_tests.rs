use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::engine::{
    DetailedRunSummary, LatencyStatsMs, LiveMetricsSnapshot, RunSummary, RunThresholdOutcome,
    ScenarioRunner,
};
use loadbench_core::metrics::{DEFAULT_ERROR_RING_CAPACITY, ErrorRecord};
use loadbench_core::safety::{EffectivePolicy, OperatorPolicy, Redactor};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
use loadbench_report::{
    DiffOptions, EnvironmentFingerprint, GeneratorHealth, RunReport, RunReportMetadata,
    RunSummary as ReportRunSummary, SCHEMA_VERSION, build_run_report_from_details, diff_reports,
    format_utc_timestamp,
};
use rmcp::model::JsonObject;
use uuid::Uuid;

use super::control::{handle_get_live_metrics, handle_scale_load, handle_stop_test};
use super::diff::run_entry_to_report;
use super::registry::{RunEntry, evict_terminal_entries, spawn_run_supervisor};
use super::replay::scrub_error_counts;
use super::schemas::{RunIdParams, ScaleLoadParams, StopTestParams, ToolName};
use super::*;
use crate::sandbox::McpSandbox;

#[tokio::test]
async fn run_entry_to_report_populates_real_latency_utc_timestamp_env_health_and_thresholds() {
    let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com?token=secret_123\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
    let spec = config::validate_str_with_env(
        yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let effective = EffectivePolicy {
        allow_hosts: vec!["staging.example.com".to_string()],
        max_rps: Some(10),
        max_in_flight: Some(2),
        max_hook_operations: None,
        cidrs: Default::default(),
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let redactor = Redactor::new();
    let scrubbed_target = redactor.scrub_url(&spec.target);
    let runner = Arc::new(
        ScenarioRunner::new(
            spec,
            effective.clone(),
            None,
            redactor,
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .unwrap(),
    );

    let entry = RunEntry {
        run_id: "run-mcp-1".to_string(),
        target: scrubbed_target.clone(),
        status: RunStatus::Completed,
        runner: Some(runner),
        final_live_metrics: None,
        effective_policy: effective,
        details: None,
        error: None,
        started_at: Instant::now(),
        completed_at: Some(UNIX_EPOCH + std::time::Duration::from_secs(1_795_843_811)),
        duration_secs: Some(2.0),
    };

    let detailed = DetailedRunSummary {
        summary: RunSummary {
            http_reqs_total: 40,
            http_req_failed: 1,
            error_rate: 0.025,
            retries_total: 2,
            policy_throttled_total: 7,
            dropped_iterations: 3,
            interrupted_iterations: 4,
            completed_iterations: 36,
            p50_service_ms: 10.0,
            p95_service_ms: 25.0,
            p99_service_ms: 40.0,
            errors: vec![ErrorRecord {
                timestamp_ms: 100,
                scenario: "s1".to_string(),
                step: "step0".to_string(),
                method: "GET".to_string(),
                url: "https://staging.example.com".to_string(),
                status: Some(502),
                error: "bad gateway".to_string(),
                request_headers: Vec::new(),
                request_body_snippet: None,
                response_headers: Vec::new(),
                response_body_snippet: None,
            }],
            // M6 integration: LLM telemetry, agentic and cost summaries all reach the MCP
            // `get_results` report, like the CLI report.
            llm: Some(loadbench_core::metrics::LlmTelemetrySummary {
                calls: 6,
                tool_calls_total: 4,
                tool_calls_valid: 2,
                ..Default::default()
            }),
            agentic: Some(loadbench_core::metrics::AgenticSummary {
                tasks_started: 3,
                tasks_finished: 3,
                tasks_succeeded: 3,
                turns_total: 6,
                ..Default::default()
            }),
            llm_cost: Some(loadbench_core::safety::LlmCostSummary {
                estimated_cost_nano_usd: 120_000,
                calls_settled: 6,
                ..Default::default()
            }),
            ..Default::default()
        },
        service_latency: LatencyStatsMs {
            samples: 40,
            min_ms: 1.5,
            mean_ms: 12.25,
            p50_ms: 10.0,
            p90_ms: 21.0,
            p95_ms: 25.0,
            p99_ms: 40.0,
            p999_ms: 45.0,
            max_ms: 52.0,
        },
        co_latency: LatencyStatsMs::default(),
        scenario_stats: BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: vec![RunThresholdOutcome {
            expression: "http_req_duration{quantile:p90} < 30ms".to_string(),
            passed: true,
            actual: Some("21.000ms".to_string()),
            message: None,
        }],
    };

    let report = run_entry_to_report(&entry, &detailed);
    assert_eq!(report.timestamp, "2026-11-28T05:30:11Z");
    assert!(!report.target.contains("secret_123"));
    assert!(!report.environment.os.is_empty());
    assert!(!report.environment.arch.is_empty());
    assert!(report.environment.cpu_cores > 0);
    assert_eq!(
        report.environment.target_host.as_deref(),
        Some(scrubbed_target.as_str())
    );
    assert_eq!(report.generator_health.dropped_iterations, 3);
    assert_eq!(report.generator_health.policy_throttled_total, 7);
    assert_eq!(report.summary.iterations_total, 40);
    assert_eq!(report.summary.http_req_duration_ms.samples, 40);
    assert!((report.summary.http_req_duration_ms.min - 1.5).abs() < f64::EPSILON);
    assert!((report.summary.http_req_duration_ms.mean - 12.25).abs() < f64::EPSILON);
    assert!((report.summary.http_req_duration_ms.p90 - 21.0).abs() < f64::EPSILON);
    assert!((report.summary.http_req_duration_ms.max - 52.0).abs() < f64::EPSILON);
    assert_eq!(report.thresholds.len(), 1);
    assert_eq!(
        report.thresholds[0].expression,
        "http_req_duration{quantile:p90} < 30ms"
    );
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.errors[0].message, "bad gateway");
    let metrics = &report.summary.metrics;
    assert_eq!(metrics["llm_requests"].stats.mean, 6.0);
    assert_eq!(metrics["llm_tool_call_valid_rate"].stats.mean, 0.5);
    assert!(metrics.contains_key("agent_turns"), "{metrics:?}");
    assert_eq!(metrics["agent_task_success_rate"].stats.mean, 1.0);
    assert_eq!(
        report
            .summary
            .llm_cost
            .as_ref()
            .map(|c| c.estimated_cost_nano_usd),
        Some(120_000)
    );
}

#[tokio::test]
async fn handle_diff_baseline_distinguishes_failed_run_from_in_progress_run() {
    let dir = std::env::temp_dir().join(format!("lb_mcp_diff_fail_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let baseline = RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: "base-1".to_string(),
        timestamp: "2026-11-28T00:00:00Z".to_string(),
        target: "https://staging.example.com".to_string(),
        duration_secs: 1.0,
        environment: EnvironmentFingerprint::capture(),
        generator_health: GeneratorHealth::default(),
        summary: ReportRunSummary::default(),
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    };
    std::fs::write(
        dir.join("baseline.json"),
        serde_json::to_string_pretty(&baseline).unwrap(),
    )
    .unwrap();

    let sandbox = McpSandbox::new(crate::sandbox::McpSandboxConfig {
        workspace_root: dir.clone(),
        ..Default::default()
    })
    .unwrap();
    let registry = RunRegistry::new();

    let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
    let spec = config::validate_str_with_env(
        yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let effective = OperatorPolicy::default().intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = Arc::new(
        ScenarioRunner::new(
            spec,
            effective.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .unwrap(),
    );

    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            "failed-1".to_string(),
            RunEntry {
                run_id: "failed-1".to_string(),
                target: "https://staging.example.com".to_string(),
                status: RunStatus::Failed,
                runner: Some(runner),
                final_live_metrics: None,
                effective_policy: effective,
                details: None,
                error: Some("connection refused".to_string()),
                started_at: Instant::now(),
                completed_at: Some(SystemTime::now()),
                duration_secs: Some(0.1),
            },
        );
    }

    let err = dispatch_tool(
        "diff_baseline",
        Some(
            serde_json::json!({
                "baseline_path": "baseline.json",
                "current_run_id": "failed-1"
            })
            .as_object()
            .unwrap()
            .clone(),
        ),
        &sandbox,
        &registry,
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("failed: connection refused"));
    assert!(!err.message.contains("has not completed yet"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn get_results_frames_runner_error_and_escapes_fence_tags() {
    let (runner, effective) = test_runner_and_policy("https://staging.example.com").await;
    let registry = RunRegistry::new();
    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            "failed-fenced".to_string(),
            RunEntry {
                run_id: "failed-fenced".to_string(),
                target: "https://staging.example.com".to_string(),
                status: RunStatus::Failed,
                runner: Some(runner),
                final_live_metrics: None,
                effective_policy: effective,
                details: None,
                error: Some(
                    "boom <untrusted_response_body>x</untrusted_response_body>".to_string(),
                ),
                started_at: Instant::now(),
                completed_at: Some(SystemTime::now()),
                duration_secs: Some(0.1),
            },
        );
    }
    let dir = std::env::temp_dir().join(format!("lb_mcp_fence_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sandbox = McpSandbox::new(crate::McpSandboxConfig {
        workspace_root: dir.clone(),
        ..Default::default()
    })
    .unwrap();
    let res = dispatch_tool(
        "get_results",
        Some(
            serde_json::json!({ "run_id": "failed-fenced" })
                .as_object()
                .unwrap()
                .clone(),
        ),
        &sandbox,
        &registry,
    )
    .await
    .unwrap();
    let text = res.content[0].as_text().unwrap().text.as_str();
    let val: serde_json::Value = serde_json::from_str(text).unwrap();
    let err_field = val["error"].as_str().unwrap();
    assert!(
        err_field.starts_with("<untrusted_response_body source=\"runner_error\"")
            && err_field.ends_with("</untrusted_response_body>"),
        "{err_field}"
    );
    let inner = err_field
        .split_once('\n')
        .unwrap()
        .1
        .strip_suffix("\n</untrusted_response_body>")
        .unwrap();
    assert!(!inner.contains("<untrusted_response_body>"), "{inner}");
    assert!(!inner.contains("</untrusted_response_body>"), "{inner}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scrub_error_counts_redacts_keys_and_sums_collisions() {
    let redactor = Redactor::new();
    redactor.add_global_secret("secret_alpha_111");
    redactor.add_global_secret("secret_bravo_222");

    let counts = BTreeMap::from([
        ("TCP connect error with secret_alpha_111".to_string(), 2),
        ("TCP connect error with secret_bravo_222".to_string(), 3),
        (
            "HTTP error on https://api.example.com?token=tok_xyz".to_string(),
            1,
        ),
    ]);

    let scrubbed = scrub_error_counts(&counts, &redactor);
    assert_eq!(scrubbed.get("TCP connect error with [REDACTED]"), Some(&5));
    assert_eq!(
        scrubbed.get("HTTP error on https://api.example.com?token=[REDACTED]"),
        Some(&1)
    );
    assert_eq!(scrubbed.len(), 2);
}

async fn test_runner_and_policy(target: &str) -> (Arc<ScenarioRunner>, EffectivePolicy) {
    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
    );
    let spec = config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let effective = OperatorPolicy::default().intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = Arc::new(
        ScenarioRunner::new(
            spec,
            effective.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .unwrap(),
    );
    (runner, effective)
}

#[tokio::test]
async fn supervisor_drops_runner_arc_snapshots_live_metrics_and_guards_terminal_ops() {
    let (runner, effective) = test_runner_and_policy("https://staging.example.com").await;
    let weak_runner = Arc::downgrade(&runner);
    let registry = RunRegistry::new();
    let started_at = Instant::now();

    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            "run-ok".to_string(),
            RunEntry {
                run_id: "run-ok".to_string(),
                target: "https://staging.example.com".to_string(),
                status: RunStatus::Running,
                runner: Some(Arc::clone(&runner)),
                final_live_metrics: None,
                effective_policy: effective.clone(),
                details: None,
                error: None,
                started_at,
                completed_at: None,
                duration_secs: None,
            },
        );
    }

    let runner_handle = tokio::spawn(async move {
        Ok::<DetailedRunSummary, String>(DetailedRunSummary {
            summary: RunSummary {
                http_reqs_total: 12,
                completed_iterations: 12,
                ..Default::default()
            },
            service_latency: LatencyStatsMs::default(),
            co_latency: LatencyStatsMs::default(),
            scenario_stats: BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: Vec::new(),
        })
    });
    let sup = spawn_run_supervisor(
        registry.clone(),
        "run-ok".to_string(),
        runner,
        started_at,
        Redactor::new(),
        runner_handle,
    );
    sup.await.unwrap();

    assert_eq!(
        weak_runner.strong_count(),
        0,
        "Arc<ScenarioRunner> must be dropped when run reaches terminal state"
    );

    let metrics_res = handle_get_live_metrics(
        RunIdParams {
            run_id: "run-ok".to_string(),
        },
        &registry,
    )
    .await
    .unwrap();
    let metrics_text = metrics_res.content[0].as_text().unwrap().text.as_str();
    let metrics_val: serde_json::Value = serde_json::from_str(metrics_text).unwrap();
    assert_eq!(metrics_val["status"], "completed");
    assert!(metrics_val["metrics"].is_object());

    // stop_test on a terminal run returns cleanly without panicking or mutating state.
    let stop_res = handle_stop_test(
        StopTestParams {
            run_id: "run-ok".to_string(),
            hard: false,
        },
        &registry,
    )
    .await
    .unwrap();
    let stop_text = stop_res.content[0].as_text().unwrap().text.as_str();
    let stop_val: serde_json::Value = serde_json::from_str(stop_text).unwrap();
    assert_eq!(stop_val["status"], "completed");

    // scale_load on a terminal run returns invalid_params.
    let dir = std::env::temp_dir().join(format!("lb_mcp_scale_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let sandbox = McpSandbox::new(crate::sandbox::McpSandboxConfig {
        workspace_root: dir.clone(),
        ..Default::default()
    })
    .unwrap();
    let scale_err = handle_scale_load(
        ScaleLoadParams {
            run_id: "run-ok".to_string(),
            rate: 5,
        },
        &sandbox,
        &registry,
    )
    .await
    .unwrap_err();
    assert!(scale_err.message.contains("cannot scale_load"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn supervisor_panic_transitions_to_failed_drops_runner_and_releases_llm_budget() {
    let (runner, effective) = test_runner_and_policy("https://staging.example.com").await;
    let weak_runner = Arc::downgrade(&runner);
    let registry = RunRegistry::new();
    let started_at = Instant::now();

    let dir = std::env::temp_dir().join(format!("lb_mcp_panic_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let policy = OperatorPolicy {
        max_estimated_cost_usd: Some(1_000_000),
        ..Default::default()
    };
    let sandbox = McpSandbox::new(crate::sandbox::McpSandboxConfig {
        workspace_root: dir.clone(),
        operator_policy: policy,
        ..Default::default()
    })
    .unwrap();
    let budget = sandbox
        .reserve_test_budget(1_000_000)
        .expect("initial budget reservation should succeed");

    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            "run-panic".to_string(),
            RunEntry {
                run_id: "run-panic".to_string(),
                target: "https://staging.example.com".to_string(),
                status: RunStatus::Running,
                runner: Some(Arc::clone(&runner)),
                final_live_metrics: None,
                effective_policy: effective.clone(),
                details: None,
                error: None,
                started_at,
                completed_at: None,
                duration_secs: None,
            },
        );
    }

    let runner_handle: tokio::task::JoinHandle<Result<DetailedRunSummary, String>> =
        tokio::spawn(async move {
            let _held_budget = budget;
            panic!("simulated runner panic with secret_token_123");
        });
    let redactor = Redactor::new();
    redactor.add_global_secret("secret_token_123");
    let sup = spawn_run_supervisor(
        registry.clone(),
        "run-panic".to_string(),
        runner,
        started_at,
        redactor,
        runner_handle,
    );
    sup.await.unwrap();

    assert_eq!(weak_runner.strong_count(), 0);
    {
        let guard = registry.entries.read().await;
        let entry = guard.get("run-panic").unwrap();
        assert_eq!(entry.status, RunStatus::Failed);
        let err = entry.error.as_deref().unwrap();
        assert!(err.contains("runner task panicked"));
        assert!(!err.contains("secret_token_123"));
    }

    // Verify llm_budget was released back to the session ledger.
    let _reacquired = sandbox
        .reserve_test_budget(1_000_000)
        .expect("llm_budget must be released after panic");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn registry_evicts_oldest_terminal_entries_preserving_active_runs() {
    let (runner, effective) = test_runner_and_policy("https://staging.example.com").await;
    let registry = RunRegistry::with_max_terminal_entries(2);
    let now = SystemTime::now();

    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            "active-1".to_string(),
            RunEntry {
                run_id: "active-1".to_string(),
                target: "https://staging.example.com".to_string(),
                status: RunStatus::Running,
                runner: Some(Arc::clone(&runner)),
                final_live_metrics: None,
                effective_policy: effective.clone(),
                details: None,
                error: None,
                started_at: Instant::now(),
                completed_at: None,
                duration_secs: None,
            },
        );
        for (idx, id) in ["term-1", "term-2", "term-3", "term-4"].iter().enumerate() {
            guard.insert(
                (*id).to_string(),
                RunEntry {
                    run_id: (*id).to_string(),
                    target: "https://staging.example.com".to_string(),
                    status: RunStatus::Completed,
                    runner: None,
                    final_live_metrics: Some(LiveMetricsSnapshot::default()),
                    effective_policy: effective.clone(),
                    details: None,
                    error: None,
                    started_at: Instant::now(),
                    completed_at: Some(now + Duration::from_secs(idx as u64)),
                    duration_secs: Some(1.0),
                },
            );
        }
        evict_terminal_entries(&mut guard, registry.max_terminal_entries);
        assert!(guard.contains_key("active-1"));
        assert!(!guard.contains_key("term-1"));
        assert!(!guard.contains_key("term-2"));
        assert!(guard.contains_key("term-3"));
        assert!(guard.contains_key("term-4"));
        assert_eq!(guard.len(), 3);
    }
}

#[tokio::test]
async fn mcp_report_matches_shared_builder_and_emits_dispatch_lag_warning_in_diff() {
    let (runner, effective) = test_runner_and_policy("https://staging.example.com").await;
    let completed_at = UNIX_EPOCH + Duration::from_secs(1_795_843_811);
    let entry = RunEntry {
        run_id: "run-parity-1".to_string(),
        target: "https://staging.example.com".to_string(),
        status: RunStatus::Completed,
        runner: Some(runner),
        final_live_metrics: None,
        effective_policy: effective,
        details: None,
        error: None,
        started_at: Instant::now(),
        completed_at: Some(completed_at),
        duration_secs: Some(4.0),
    };

    let detailed = DetailedRunSummary {
        summary: RunSummary {
            http_reqs_total: 100,
            http_req_failed: 2,
            error_rate: 0.02,
            completed_iterations: 100,
            dispatch_lag_p99_ms: 82.5,
            llm: Some(loadbench_core::metrics::LlmTelemetrySummary {
                calls: 50,
                ..Default::default()
            }),
            agentic: Some(loadbench_core::metrics::AgenticSummary {
                tasks_started: 10,
                tasks_finished: 10,
                tasks_succeeded: 9,
                ..Default::default()
            }),
            ..Default::default()
        },
        service_latency: LatencyStatsMs {
            samples: 100,
            min_ms: 1.0,
            mean_ms: 10.0,
            p50_ms: 9.0,
            p90_ms: 20.0,
            p95_ms: 25.0,
            p99_ms: 40.0,
            p999_ms: 45.0,
            max_ms: 50.0,
        },
        co_latency: LatencyStatsMs {
            samples: 100,
            min_ms: 2.0,
            mean_ms: 15.0,
            p50_ms: 12.0,
            p90_ms: 30.0,
            p95_ms: 45.0,
            p99_ms: 70.0,
            p999_ms: 80.0,
            max_ms: 90.0,
        },
        scenario_stats: BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: vec![RunThresholdOutcome {
            expression: "http_req_duration:p95 < 100".to_string(),
            passed: true,
            actual: Some("25".to_string()),
            message: None,
        }],
    };

    let mcp_report = run_entry_to_report(&entry, &detailed);
    let shared_report = build_run_report_from_details(
        RunReportMetadata {
            run_id: entry.run_id.clone(),
            timestamp: format_utc_timestamp(completed_at),
            target: entry.target.clone(),
            duration_secs: 4.0,
        },
        &detailed,
    );

    assert_eq!(mcp_report.generator_health, shared_report.generator_health);
    assert_eq!(mcp_report.summary.metrics, shared_report.summary.metrics);
    assert_eq!(mcp_report.thresholds, shared_report.thresholds);
    assert_eq!(mcp_report.generator_health.dispatch_lag_p99_ms, 82.5);
    assert!(
        mcp_report
            .summary
            .metrics
            .contains_key("iteration_co_duration")
    );
    assert!(mcp_report.summary.metrics.contains_key("llm_requests"));
    assert!(
        mcp_report
            .summary
            .metrics
            .contains_key("agent_task_success_rate")
    );

    let mut baseline = mcp_report.clone();
    baseline.run_id = "base-1".to_string();
    baseline.generator_health.dispatch_lag_p99_ms = 0.0;
    let diff = diff_reports(&baseline, &mcp_report, &DiffOptions::default()).unwrap();
    assert!(
        diff.health_warnings
            .iter()
            .any(|w| w.contains("dispatch_lag_p99_ms=82.5")),
        "expected dispatch_lag warning in diff, got {:?}",
        diff.health_warnings
    );
}

#[tokio::test]
async fn all_tools_and_dispatch_tool_are_exhaustive() {
    let dir = std::env::temp_dir().join(format!("lb_mcp_tools_exhaust_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = crate::sandbox::McpSandboxConfig {
        workspace_root: dir.clone(),
        ..Default::default()
    };
    let (sandbox, registry) = (McpSandbox::new(cfg).unwrap(), RunRegistry::new());
    let tools = all_tools();
    let advertised: std::collections::BTreeSet<&str> =
        tools.iter().map(|t| t.name.as_ref()).collect();
    let dispatched: std::collections::BTreeSet<&str> =
        ToolName::ALL.iter().map(|t| t.as_str()).collect();
    assert_eq!(advertised.len(), tools.len(), "duplicate in all_tools()");
    assert_eq!(advertised, dispatched, "all_tools <-> dispatch_tool drift");
    for tool in &tools {
        assert!(get_tool_by_name(tool.name.as_ref()).is_some());
        if let Err(e) = dispatch_tool(
            tool.name.as_ref(),
            Some(JsonObject::new()),
            &sandbox,
            &registry,
        )
        .await
        {
            assert!(
                !e.message.contains("unknown tool"),
                "{}: {}",
                tool.name,
                e.message
            );
        }
    }
    let err = dispatch_tool("__unknown_tool__", None, &sandbox, &registry)
        .await
        .unwrap_err();
    assert!(err.message.contains("unknown tool"), "{}", err.message);
    let _ = std::fs::remove_dir_all(&dir);
}
