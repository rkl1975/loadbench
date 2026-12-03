//! Markdown PR summary reporter for single runs and baseline diffs.

use std::fmt::Write as _;

use loadbench_core::safety::Redactor;

use crate::compare::{CompareReport, CompareVerdict, HypothesisStatus};
use crate::diff::DiffReport;
use crate::json::RunReport;

/// Render a [`RunReport`] as a GitHub-flavored Markdown PR summary, scrubbing all
/// strings via `redactor`.
#[must_use]
pub fn render_run_summary(report: &RunReport, redactor: &Redactor) -> String {
    let r = report.scrubbed(redactor);
    let mut md = String::new();

    let _ = writeln!(md, "## Loadbench Run Summary (`{}`)\n", r.run_id);
    let _ = writeln!(
        md,
        "- **Target:** `{}`\n- **Duration:** {:.2}s\n- **Requests:** {} (failed: {}, error rate: {:.2}%)\n- **Throughput:** {:.2} req/s\n",
        r.target,
        r.duration_secs,
        r.summary.http_reqs_total,
        r.summary.http_req_failed,
        r.summary.error_rate * 100.0,
        r.summary.rps
    );

    let warnings = r.generator_health.warnings("run");
    if !warnings.is_empty() {
        md.push_str("> [!WARNING]\n");
        for w in &warnings {
            let _ = writeln!(md, "> - {}", redactor.scrub_str(w));
        }
        md.push('\n');
    }

    let d = &r.summary.http_req_duration_ms;
    md.push_str("### Latency (`http_req_duration`)\n\n");
    md.push_str("| Samples | Min | Mean | p50 | p90 | p95 | p99 | Max |\n");
    md.push_str("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    let _ = writeln!(
        md,
        "| {} | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms |\n",
        d.samples, d.min, d.mean, d.p50, d.p90, d.p95, d.p99, d.max
    );

    if !r.thresholds.is_empty() {
        md.push_str("### Thresholds\n\n");
        md.push_str("| Expression | Status | Actual |\n");
        md.push_str("| --- | --- | --- |\n");
        for t in &r.thresholds {
            let status = if t.passed { "PASS" } else { "FAIL" };
            let actual = t.actual.as_deref().unwrap_or("-");
            let _ = writeln!(md, "| `{}` | {} | {} |", t.expression, status, actual);
        }
        md.push('\n');
    }

    if !r.errors.is_empty() {
        md.push_str("### Errors\n\n");
        md.push_str("| Scenario | Step | Status | Count | Message |\n");
        md.push_str("| --- | --- | --- | ---: | --- |\n");
        for e in &r.errors {
            let status = e
                .status
                .map_or_else(|| "transport".to_string(), |s| s.to_string());
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | `{}` |",
                e.scenario, e.step, status, e.count, e.message
            );
        }
        md.push('\n');
    }

    md
}

/// Render a [`DiffReport`] as a GitHub-flavored Markdown PR summary, scrubbing all
/// strings via `redactor`.
#[must_use]
pub fn render_diff_summary(diff: &DiffReport, redactor: &Redactor) -> String {
    let mut md = String::new();
    let status_badge = if diff.passed { "PASS" } else { "FAIL" };

    let _ = writeln!(
        md,
        "## Loadbench Baseline Diff: {status_badge} (`{}` vs `{}`)\n",
        redactor.scrub_str(&diff.current_run_id),
        redactor.scrub_str(&diff.baseline_run_id)
    );

    if !diff.health_warnings.is_empty() {
        md.push_str("> [!WARNING]\n");
        for w in &diff.health_warnings {
            let _ = writeln!(md, "> - {}", redactor.scrub_str(w));
        }
        md.push('\n');
    }

    if !diff.env_mismatches.is_empty() {
        md.push_str("### Environment Fingerprint Mismatches\n\n");
        md.push_str("| Field | Baseline | Current |\n");
        md.push_str("| --- | --- | --- |\n");
        for m in &diff.env_mismatches {
            let _ = writeln!(
                md,
                "| `{}` | `{}` | `{}` |",
                redactor.scrub_str(&m.field),
                redactor.scrub_str(&m.baseline_value),
                redactor.scrub_str(&m.current_value)
            );
        }
        md.push('\n');
    }

    md.push_str("### Metric Comparison\n\n");
    md.push_str(
        "| Metric | Quantile | Baseline | Current | Delta | 95% CI | Samples (Base / Curr) |\n",
    );
    md.push_str("| --- | --- | ---: | ---: | ---: | --- | ---: |\n");
    for c in &diff.comparisons {
        let ci_str = match &c.bootstrap_ci {
            Some(ci) => format!("[{:+.1}%, {:+.1}%]", ci.lower_pct, ci.upper_pct),
            None => "-".to_string(),
        };
        let sample_note = if c.sufficient_samples {
            format!("{} / {}", c.baseline_samples, c.current_samples)
        } else {
            format!(
                "{} / {} (< min_samples={})",
                c.baseline_samples, c.current_samples, diff.min_samples
            )
        };
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {:.2} ms | {:.2} ms | **{:+.1}%** | {} | {} |",
            redactor.scrub_str(&c.metric),
            redactor.scrub_str(&c.quantile),
            c.baseline_value,
            c.current_value,
            c.delta_pct,
            ci_str,
            sample_note
        );
    }
    md.push('\n');

    if !diff.threshold_results.is_empty() {
        md.push_str("### Thresholds\n\n");
        md.push_str("| Expression | Status | Details |\n");
        md.push_str("| --- | --- | --- |\n");
        for tr in &diff.threshold_results {
            let status = if tr.skipped {
                "SKIPPED"
            } else if tr.passed {
                "PASS"
            } else {
                "FAIL"
            };
            let _ = writeln!(
                md,
                "| `{}` | **{}** | {} |",
                redactor.scrub_str(&tr.expression),
                status,
                redactor.scrub_str(&tr.message)
            );
        }
        md.push('\n');
    }

    md
}

/// Render a [`CompareReport`] as a GitHub-flavored Markdown PR summary, scrubbing all strings
/// via `redactor`.
#[must_use]
pub fn render_compare_summary(report: &CompareReport, redactor: &Redactor) -> String {
    let c = report.scrubbed(redactor);
    let mut md = String::new();
    let verdict = match c.verdict {
        CompareVerdict::Regression => "REGRESSION",
        CompareVerdict::Inconclusive => "INCONCLUSIVE",
        CompareVerdict::Pass => "PASS",
    };
    let _ = writeln!(md, "## Loadbench Compare: **{verdict}**\n");
    let _ = writeln!(
        md,
        "- **Baseline runs:** {} (`{}`)\n- **Current runs:** {} (`{}`)\n- **Test:** {} (alpha={}, Holm-Bonferroni; min effect {:.1}%; min samples {}; MAD threshold {})\n",
        c.baseline_run_ids.len(),
        c.baseline_run_ids.join("`, `"),
        c.current_run_ids.len(),
        c.current_run_ids.join("`, `"),
        c.test.as_str(),
        c.alpha,
        c.min_effect_pct,
        c.min_samples,
        c.mad_threshold
    );

    let warnings = c.inconclusive_warnings();
    if !warnings.is_empty() {
        md.push_str("> [!WARNING]\n");
        for w in &warnings {
            let _ = writeln!(md, "> - {w}");
        }
        md.push('\n');
    }

    md.push_str(
        "| Metric | Quantile | Baseline (n) | Current (n) | Effect | p (Holm) | Status |\n",
    );
    md.push_str("| --- | --- | ---: | ---: | ---: | ---: | --- |\n");
    for r in &c.results {
        let med = |v: Option<f64>| v.map_or_else(|| "-".to_string(), |x| format!("{x:.2}"));
        let effect = r
            .effect_pct
            .map_or_else(|| "-".to_string(), |e| format!("{e:+.1}%"));
        let p = r
            .adjusted_p
            .map_or_else(|| "-".to_string(), |p| format!("{p:.4}"));
        let status = match r.status {
            HypothesisStatus::Regression => "**FAIL**",
            HypothesisStatus::Improvement => "improved",
            HypothesisStatus::Pass => "PASS",
            HypothesisStatus::Inconclusive => "inconclusive",
        };
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {} ({}) | {} ({}) | {} | {} | {} |",
            r.metric,
            r.quantile,
            med(r.baseline_median),
            r.baseline_samples,
            med(r.current_median),
            r.current_samples,
            effect,
            p,
            status
        );
    }
    md.push('\n');
    md
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::SCHEMA_VERSION;
    use crate::diff::{DiffOptions, diff_reports};
    use crate::json::{EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary};

    #[test]
    fn markdown_diff_summary_highlights_22pct_regression_and_health_warning() {
        let redactor = Redactor::new();
        let make = |id: &str, p95: f64, cpu: f64| RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: id.to_string(),
            timestamp: "2026-11-27T23:00:00Z".to_string(),
            target: "https://api.example.com".to_string(),
            duration_secs: 60.0,
            environment: EnvironmentFingerprint::default(),
            generator_health: GeneratorHealth {
                worker_cpu_pct: cpu,
                dropped_iterations: 0,
                ..Default::default()
            },
            summary: RunSummary {
                http_reqs_total: 200,
                http_req_failed: 0,
                error_rate: 0.0,
                rps: 100.0,
                iterations_total: 200,
                retries_total: 0,
                http_req_duration_ms: LatencyStats {
                    samples: 200,
                    p95,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                ..Default::default()
            },
            thresholds: vec![],
            errors: vec![],
            series: vec![],
            repeat_runs: vec![],
            capacity: None,
        };

        let baseline = make("base", 100.0, 40.0);
        let current = make("curr", 122.0, 90.0);
        let opts = DiffOptions {
            thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
            ..Default::default()
        };

        let diff = diff_reports(&baseline, &current, &opts).unwrap();
        let md = render_diff_summary(&diff, &redactor);
        assert!(md.contains("FAIL"));
        assert!(md.contains("+22.0%"));
        assert!(md.contains("worker_cpu_pct=90.0%"));
    }

    fn regression_report() -> crate::compare::CompareReport {
        use crate::compare::*;
        CompareReport {
            verdict: CompareVerdict::Regression,
            test: CompareTest::MannWhitney,
            alpha: 0.05,
            min_effect_pct: 5.0,
            min_samples: 3,
            mad_threshold: 3.5,
            baseline_run_ids: vec!["b1".into()],
            current_run_ids: vec!["c1".into()],
            results: vec![
                HypothesisResult {
                    metric: "http_req_duration".into(),
                    quantile: "p95".into(),
                    status: HypothesisStatus::Regression,
                    baseline_samples: 5,
                    current_samples: 5,
                    baseline_outliers_removed: 0,
                    current_outliers_removed: 0,
                    baseline_median: Some(100.0),
                    current_median: Some(130.0),
                    effect_pct: Some(30.0),
                    raw_p: Some(0.008),
                    adjusted_p: Some(0.008),
                    reason: None,
                },
                HypothesisResult {
                    metric: "http_req_duration".into(),
                    quantile: "p99".into(),
                    status: HypothesisStatus::Inconclusive,
                    baseline_samples: 1,
                    current_samples: 5,
                    baseline_outliers_removed: 0,
                    current_outliers_removed: 0,
                    baseline_median: Some(1.0),
                    current_median: Some(2.0),
                    effect_pct: Some(100.0),
                    raw_p: None,
                    adjusted_p: None,
                    reason: Some("not enough samples".into()),
                },
            ],
        }
    }

    #[test]
    fn markdown_compare_summary_flags_regression_and_inconclusive() {
        let md = render_compare_summary(&regression_report(), &Redactor::new());
        assert!(md.contains("REGRESSION"));
        assert!(md.contains("**FAIL**"));
        assert!(md.contains("+30.0%"));
        assert!(md.contains("inconclusive: http_req_duration p99"));
    }
}
