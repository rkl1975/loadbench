//! v1.0.0 GA contract freeze for report outputs (#158, ADR-0016, `docs/compatibility-v1.md`).
//!
//! `RunReport` stays at `schema_version: "1.0"` for every 1.x release: fields may be added
//! (optional, additive) but the keys asserted here may never be removed or renamed. The same
//! holds for NDJSON time-series lines, the JUnit XML envelope and the Markdown summary header.

use std::collections::BTreeMap;

use loadbench_core::safety::Redactor;
use loadbench_report::json::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunReport, RunSummary, ThresholdOutcome,
    TimeSeriesBucket,
};
use loadbench_report::{ReportError, SCHEMA_VERSION};

fn sample_report() -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: "run-v1-contract".to_string(),
        timestamp: "2026-12-01T00:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 100,
            http_req_failed: 1,
            error_rate: 0.01,
            rps: 10.0,
            iterations_total: 100,
            retries_total: 0,
            http_req_duration_ms: LatencyStats::default(),
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![ThresholdOutcome {
            expression: "http_req_failed < 0.05".to_string(),
            passed: true,
            actual: Some("0.01".to_string()),
            message: None,
        }],
        errors: Vec::new(),
        series: vec![TimeSeriesBucket::default()],
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

fn assert_has_keys(value: &serde_json::Value, keys: &[&str], what: &str) {
    let obj = value
        .as_object()
        .unwrap_or_else(|| panic!("{what} is not an object"));
    for key in keys {
        assert!(obj.contains_key(*key), "{what} lost frozen v1 key '{key}'");
    }
}

#[test]
fn run_report_schema_version_is_frozen_at_1_0() {
    assert_eq!(SCHEMA_VERSION, "1.0");
    let json = sample_report()
        .to_json_string(&Redactor::new())
        .expect("serialize");
    let value: serde_json::Value = serde_json::from_str(&json).expect("report JSON");
    assert_eq!(value["schema_version"], serde_json::json!("1.0"));
    assert_has_keys(
        &value,
        &[
            "schema_version",
            "run_id",
            "timestamp",
            "target",
            "duration_secs",
            "environment",
            "generator_health",
            "summary",
            "thresholds",
            "errors",
            "series",
            "repeat_runs",
        ],
        "RunReport",
    );
    assert_has_keys(
        &value["summary"],
        &[
            "http_reqs_total",
            "http_req_failed",
            "error_rate",
            "rps",
            "iterations_total",
            "retries_total",
            "http_req_duration_ms",
            "metrics",
        ],
        "RunReport.summary",
    );
    assert_has_keys(
        &value["summary"]["http_req_duration_ms"],
        &["samples", "min", "mean", "p50", "p90", "p95", "p99", "max"],
        "RunReport.summary.http_req_duration_ms",
    );
    assert_has_keys(
        &value["thresholds"][0],
        &["expression", "passed", "actual", "message"],
        "RunReport.thresholds[]",
    );
    // Optional additive fields stay omitted when absent so 1.0 consumers round-trip unchanged.
    assert!(value.get("capacity").is_none());

    // Round-trip, and a different major/minor schema_version is rejected.
    assert_eq!(
        RunReport::from_json_str(&json).expect("round-trip"),
        sample_report()
    );
    let other = json.replacen("\"1.0\"", "\"2.0\"", 1);
    assert!(matches!(
        RunReport::from_json_str(&other),
        Err(ReportError::UnsupportedSchemaVersion(v)) if v == "2.0"
    ));
}

#[test]
fn ndjson_bucket_lines_keep_frozen_v1_keys() {
    let mut buf = Vec::new();
    loadbench_report::ndjson::write_ndjson_buckets(
        &mut buf,
        &[TimeSeriesBucket::default(), TimeSeriesBucket::default()],
        &Redactor::new(),
    )
    .expect("write NDJSON");
    let text = String::from_utf8(buf).expect("utf-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "one JSON object per line");
    for line in lines {
        let value: serde_json::Value = serde_json::from_str(line).expect("NDJSON line");
        assert_has_keys(
            &value,
            &[
                "timestamp_ms",
                "timestamp",
                "http_reqs",
                "http_req_failed",
                "rps",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "active_vus",
                "dropped_iterations",
                "worker_cpu_pct",
                "error_snippet",
            ],
            "NDJSON bucket",
        );
    }
}

#[test]
fn junit_and_markdown_envelopes_are_frozen() {
    let report = sample_report();
    let redactor = Redactor::new();

    let xml = loadbench_report::junit::report_to_junit_xml(&report, &redactor);
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    assert!(xml.contains("<testsuites name=\"loadbench\" tests=\"1\" failures=\"0\">"));
    assert!(xml.contains("<testsuite name=\"run-v1-contract\""));
    assert!(xml.trim_end().ends_with("</testsuites>"));

    let md = loadbench_report::markdown::render_run_summary(&report, &redactor);
    assert!(md.starts_with("## Loadbench Run Summary (`run-v1-contract`)\n"));
    assert!(md.contains("### Latency (`http_req_duration`)"));

    // `diff --format junit|markdown` and `run --baseline --diff-format` envelopes.
    let mut current = sample_report();
    current.run_id = "run-v1-current".to_string();
    let diff = loadbench_report::diff_reports(
        &report,
        &current,
        &loadbench_report::DiffOptions::default(),
    )
    .expect("diff");
    let diff_xml = loadbench_report::junit::diff_to_junit_xml(&diff, &redactor);
    assert!(diff_xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    assert!(diff_xml.contains("<testsuites name=\"loadbench-diff\""));
    assert!(diff_xml.contains("<testsuite name=\"baseline_diff\""));
    let diff_md = loadbench_report::markdown::render_diff_summary(&diff, &redactor);
    assert!(
        diff_md.starts_with(
            "## Loadbench Baseline Diff: PASS (`run-v1-current` vs `run-v1-contract`)"
        ),
        "{diff_md}"
    );
}
