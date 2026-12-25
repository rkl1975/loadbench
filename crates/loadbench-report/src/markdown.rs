//! Markdown PR summary reporter for single runs and baseline diffs.

use std::fmt::Write as _;

use loadbench_core::safety::Redactor;

use crate::compare::{CompareReport, CompareVerdict, HypothesisStatus};
use crate::diff::DiffReport;
use crate::json::RunReport;

/// Render a [`RunReport`] as a GitHub-flavored Markdown PR summary, scrubbing all
/// strings via `redactor`.
#[must_use]
// allow-public-api: re-exported at loadbench_report::render_run_summary and tested in v1_contract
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

    if let Some(cost) = &r.summary.llm_cost {
        md.push_str("### LLM Cost\n\n");
        if cost.budget_exhausted {
            md.push_str(
                "> [!WARNING]\n> LLM cost cap was exhausted (`budget_exhausted = true`).\n\n",
            );
        }
        let cap_str = match (
            cost.max_estimated_cost_usd,
            cost.max_estimated_cost_nano_usd,
        ) {
            (Some(usd), Some(nano)) => format!("${usd:.6} ({nano} nano-USD)"),
            (None, Some(nano)) => format!("{nano} nano-USD"),
            (Some(usd), None) => format!("${usd:.6}"),
            (None, None) => "none".to_string(),
        };
        md.push_str("| Metric | Value |\n");
        md.push_str("| --- | --- |\n");
        let _ = writeln!(
            md,
            "| Estimated Spend | ${:.6} ({} nano-USD) |",
            cost.estimated_cost_usd, cost.estimated_cost_nano_usd
        );
        let _ = writeln!(md, "| Cost Cap | {cap_str} |");
        let _ = writeln!(md, "| Calls Settled | {} |", cost.calls_settled);
        let _ = writeln!(md, "| Reservations Denied | {} |", cost.reservations_denied);
        let _ = writeln!(
            md,
            "| Outstanding Reserved | {} nano-USD |",
            cost.reserved_nano_usd
        );
        let _ = writeln!(md, "| Budget Exhausted | {} |\n", cost.budget_exhausted);
    }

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
#[path = "markdown_tests.rs"]
mod tests;
