//! Report assembly and console summary printing for `loadbench replay`.

use std::collections::BTreeMap;

use loadbench_core::safety::Redactor;
use loadbench_importers::replay_runner::{ReplayOptions, ReplaySummary};
use loadbench_report::{ErrorSample, GeneratorHealth, LatencyStats, MetricSummary, RunReport};

use super::args::{Resolved, format_name};

fn count_metric(value: u64) -> MetricSummary {
    MetricSummary {
        unit: "count".to_string(),
        stats: LatencyStats {
            samples: value,
            ..LatencyStats::default()
        },
    }
}

/// Assemble the persisted [`RunReport`]. Replay counters are published as `unit: "count"` entries
/// in `summary.metrics` (the value is `samples`), and failure causes as `errors`.
pub(super) fn build_replay_report(
    resolved: &Resolved,
    options: &ReplayOptions,
    summary: &ReplaySummary,
) -> RunReport {
    let elapsed_secs = summary.elapsed.as_secs_f64().max(0.001);
    let lat = &summary.latency;
    let stats = if lat.samples == 0 {
        LatencyStats::default()
    } else {
        LatencyStats {
            samples: lat.samples,
            min: lat.min_ms,
            mean: lat.mean_ms,
            p50: lat.p50_ms,
            p90: lat.p90_ms,
            p95: lat.p95_ms,
            p99: lat.p99_ms,
            max: lat.max_ms,
        }
    };

    let mut metrics: BTreeMap<String, MetricSummary> = BTreeMap::new();
    for (name, value) in [
        ("replay_events_read", summary.events_read),
        ("replay_requests_sent", summary.requests_sent),
        ("replay_skipped_mutations", summary.skipped_mutations),
        ("replay_skipped_invalid", summary.skipped_invalid),
        ("replay_ssrf_blocked", summary.ssrf_blocked),
        ("replay_policy_throttled", summary.policy_throttled),
        ("replay_stripped_headers", summary.stripped_headers),
        (
            "replay_stripped_query_params",
            summary.stripped_query_params,
        ),
        ("replay_reader_out_of_order", summary.reader.out_of_order),
        (
            "replay_reader_invalid_records",
            summary.reader.skipped_invalid,
        ),
        ("replay_reader_filtered_records", summary.reader.filtered),
    ] {
        metrics.insert(name.to_string(), count_metric(value));
    }
    let trace_secs = summary.trace_duration.as_secs_f64();
    metrics.insert(
        "replay_trace_duration".to_string(),
        MetricSummary {
            unit: "s".to_string(),
            stats: LatencyStats {
                samples: 1,
                min: trace_secs,
                mean: trace_secs,
                p50: trace_secs,
                p90: trace_secs,
                p95: trace_secs,
                p99: trace_secs,
                max: trace_secs,
            },
        },
    );

    let mut errors: Vec<ErrorSample> = Vec::new();
    for (message, count) in &summary.error_counts {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "transport".to_string(),
            status: None,
            count: *count,
            message: message.clone(),
        });
    }
    for (status, count) in summary.status_counts.iter().filter(|(s, _)| **s >= 400) {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "http".to_string(),
            status: Some(*status),
            count: *count,
            message: format!("HTTP {status}"),
        });
    }
    if summary.ssrf_blocked > 0 {
        let hosts: Vec<&str> = summary
            .ssrf_blocked_hosts
            .iter()
            .map(String::as_str)
            .collect();
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "ssrf_blocked".to_string(),
            status: None,
            count: summary.ssrf_blocked,
            message: format!("blocked by SSRF policy (not sent): {}", hosts.join(", ")),
        });
    }
    if let Some(err) = &summary.read_error {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "reader".to_string(),
            status: None,
            count: 1,
            message: err.clone(),
        });
    }

    let target = resolved
        .target
        .clone()
        .filter(|_| !resolved.replay_recorded_hosts)
        .unwrap_or_else(|| "recorded-hosts".to_string());
    let mut env = loadbench_report::EnvironmentFingerprint::capture();
    env.target_host = Some(target.clone());
    env.extra.insert(
        "replay_format".to_string(),
        format_name(resolved.format).to_string(),
    );
    env.extra
        .insert("replay_speed".to_string(), format!("{}", options.speed));
    env.extra.insert(
        "replay_allow_mutations".to_string(),
        options.allow_mutations.to_string(),
    );
    env.extra.insert(
        "replay_preserve_auth".to_string(),
        options.preserve_auth.to_string(),
    );
    env.extra.insert(
        "replay_recorded_hosts".to_string(),
        options.replay_recorded_hosts.to_string(),
    );

    let failed = summary.failed;
    let total = summary.requests_sent;
    RunReport {
        schema_version: loadbench_report::SCHEMA_VERSION.to_string(),
        run_id: loadbench_report::generate_run_id(),
        timestamp: loadbench_report::current_utc_timestamp(),
        target,
        duration_secs: elapsed_secs,
        environment: env,
        generator_health: GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: 0,
            policy_throttled_total: summary.policy_throttled,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: summary.dispatch_lag_p99_ms,
        },
        summary: loadbench_report::RunSummary {
            llm_cost: None,
            http_reqs_total: total,
            http_req_failed: failed,
            error_rate: if total == 0 {
                0.0
            } else {
                failed as f64 / total as f64
            },
            rps: total as f64 / elapsed_secs,
            iterations_total: summary.events_read,
            retries_total: 0,
            http_req_duration_ms: stats,
            metrics,
        },
        thresholds: Vec::new(),
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

pub(super) fn format_read_error(err: &str, redactor: &Redactor) -> String {
    format!(
        "error: replay input failed mid-stream: {}",
        redactor.scrub_str(err)
    )
}

pub(super) fn print_summaries(resolved: &Resolved, summary: &ReplaySummary, redactor: &Redactor) {
    let total = summary.requests_sent;
    println!(
        "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        total,
        summary.failed,
        if total == 0 {
            0.0
        } else {
            summary.failed as f64 / total as f64 * 100.0
        },
        summary.latency.p50_ms,
        summary.latency.p95_ms,
        summary.latency.p99_ms,
    );
    eprintln!(
        "replay: events={} sent={} skipped_mutations={} skipped_invalid={} ssrf_blocked={} policy_throttled={} stripped_headers={} stripped_query_params={} trace={:.2}s speed={} elapsed={:.2}s dispatch_lag_p99={:.1}ms",
        summary.events_read,
        summary.requests_sent,
        summary.skipped_mutations,
        summary.skipped_invalid,
        summary.ssrf_blocked,
        summary.policy_throttled,
        summary.stripped_headers,
        summary.stripped_query_params,
        summary.trace_duration.as_secs_f64(),
        resolved.speed,
        summary.elapsed.as_secs_f64(),
        summary.dispatch_lag_p99_ms,
    );
    if summary.skipped_mutations > 0 {
        eprintln!(
            "note: skipped {} mutating request(s); pass --allow-mutations to send them",
            summary.skipped_mutations
        );
    }
    if summary.reader.truncated {
        eprintln!("warning: trace truncated at the record limit");
    }
    if summary.reader.out_of_order > 0 {
        eprintln!(
            "warning: {} out-of-order timestamp(s) were clamped to preserve file order",
            summary.reader.out_of_order
        );
    }
    if let Some(err) = &summary.read_error {
        eprintln!("{}", format_read_error(err, redactor));
    }
}
