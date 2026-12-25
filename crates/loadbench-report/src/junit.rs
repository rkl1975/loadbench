//! JUnit XML reporter for run thresholds and baseline diff results.

use std::fmt::Write as _;

use loadbench_core::safety::Redactor;

use crate::compare::{CompareReport, HypothesisStatus};
use crate::diff::DiffReport;
use crate::json::RunReport;

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn scrub_xml(input: &str, redactor: &Redactor) -> String {
    escape_xml(&redactor.scrub_str(input))
}

/// Render a [`RunReport`] as JUnit XML, scrubbing all strings via `redactor`.
#[must_use]
// allow-public-api: re-exported at loadbench_report::report_to_junit_xml and tested in v1_contract
pub fn report_to_junit_xml(report: &RunReport, redactor: &Redactor) -> String {
    let scrubbed = report.scrubbed(redactor);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

    let tests = scrubbed.thresholds.len().max(1);
    let failures = if scrubbed.thresholds.is_empty() {
        usize::from(scrubbed.summary.http_req_failed > 0 && scrubbed.summary.error_rate >= 1.0)
    } else {
        scrubbed.thresholds.iter().filter(|t| !t.passed).count()
    };

    let _ = writeln!(
        xml,
        "<testsuites name=\"loadbench\" tests=\"{tests}\" failures=\"{failures}\">"
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"{}\" tests=\"{tests}\" failures=\"{failures}\" time=\"{:.3}\">",
        escape_xml(&scrubbed.run_id),
        scrubbed.duration_secs
    );

    if scrubbed.thresholds.is_empty() {
        let _ = writeln!(
            xml,
            "    <testcase classname=\"loadbench.run\" name=\"summary\" time=\"{:.3}\">",
            scrubbed.duration_secs
        );
        if failures > 0 {
            let _ = writeln!(
                xml,
                "      <failure message=\"all requests failed\" type=\"RunFailure\">http_req_failed={}/{}</failure>",
                scrubbed.summary.http_req_failed, scrubbed.summary.http_reqs_total
            );
        }
        xml.push_str("    </testcase>\n");
    } else {
        for t in &scrubbed.thresholds {
            let name = escape_xml(&t.expression);
            if t.passed {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.threshold\" name=\"{name}\" />"
                );
            } else {
                let msg = t
                    .message
                    .as_deref()
                    .or(t.actual.as_deref())
                    .unwrap_or("threshold failed");
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.threshold\" name=\"{name}\">"
                );
                let _ = writeln!(
                    xml,
                    "      <failure message=\"{}\" type=\"ThresholdViolation\">{}</failure>",
                    escape_xml(msg),
                    escape_xml(t.actual.as_deref().unwrap_or(msg))
                );
                xml.push_str("    </testcase>\n");
            }
        }
    }

    let warnings = scrubbed.generator_health.warnings("run");
    if !warnings.is_empty() {
        xml.push_str("    <system-out>");
        for w in &warnings {
            xml.push_str(&scrub_xml(w, redactor));
            xml.push('\n');
        }
        xml.push_str("</system-out>\n");
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

/// Render a [`DiffReport`] as JUnit XML, scrubbing all strings via `redactor`.
#[must_use]
pub fn diff_to_junit_xml(diff: &DiffReport, redactor: &Redactor) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

    let tests = diff.threshold_results.len().max(1);
    let failures = if diff.threshold_results.is_empty() {
        usize::from(!diff.passed)
    } else {
        diff.threshold_results
            .iter()
            .filter(|t| !t.skipped && !t.passed)
            .count()
    };

    let _ = writeln!(
        xml,
        "<testsuites name=\"loadbench-diff\" tests=\"{tests}\" failures=\"{failures}\">"
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"baseline_diff\" tests=\"{tests}\" failures=\"{failures}\">"
    );

    if diff.threshold_results.is_empty() {
        let _ = writeln!(
            xml,
            "    <testcase classname=\"loadbench.diff\" name=\"baseline_comparison\" />"
        );
    } else {
        for tr in &diff.threshold_results {
            let name = scrub_xml(&tr.expression, redactor);
            if tr.skipped {
                let reason = scrub_xml(
                    tr.skip_reason.as_deref().unwrap_or("insufficient samples"),
                    redactor,
                );
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.diff\" name=\"{name}\">"
                );
                let _ = writeln!(xml, "      <skipped message=\"{reason}\" />");
                xml.push_str("    </testcase>\n");
            } else if tr.passed {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.diff\" name=\"{name}\" />"
                );
            } else {
                let detail = scrub_xml(&tr.message, redactor);
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.diff\" name=\"{name}\">"
                );
                let _ = writeln!(
                    xml,
                    "      <failure message=\"{detail}\" type=\"RegressionThreshold\">{detail}</failure>"
                );
                xml.push_str("    </testcase>\n");
            }
        }
    }

    if !diff.health_warnings.is_empty() || !diff.env_mismatches.is_empty() {
        xml.push_str("    <system-out>");
        for w in &diff.health_warnings {
            xml.push_str(&scrub_xml(w, redactor));
            xml.push('\n');
        }
        for m in &diff.env_mismatches {
            let line = format!(
                "Environment mismatch on {}: baseline='{}', current='{}'",
                m.field, m.baseline_value, m.current_value
            );
            xml.push_str(&scrub_xml(&line, redactor));
            xml.push('\n');
        }
        xml.push_str("</system-out>\n");
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

/// Render a [`CompareReport`] as JUnit XML (one testcase per hypothesis; regressions are
/// failures, inconclusive hypotheses are skipped), scrubbing all strings via `redactor`.
#[must_use]
pub fn compare_to_junit_xml(report: &CompareReport, redactor: &Redactor) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let tests = report.results.len().max(1);
    let failures = report
        .results
        .iter()
        .filter(|r| r.status == HypothesisStatus::Regression)
        .count();
    let skipped = report
        .results
        .iter()
        .filter(|r| r.status == HypothesisStatus::Inconclusive)
        .count();
    let _ = writeln!(
        xml,
        "<testsuites name=\"loadbench-compare\" tests=\"{tests}\" failures=\"{failures}\">"
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"statistical_compare\" tests=\"{tests}\" failures=\"{failures}\" skipped=\"{skipped}\">"
    );
    for r in &report.results {
        let name = scrub_xml(&format!("{} {}", r.metric, r.quantile), redactor);
        let effect = r
            .effect_pct
            .map_or_else(|| "n/a".to_string(), |e| format!("{e:+.1}%"));
        match r.status {
            HypothesisStatus::Regression => {
                let detail = scrub_xml(
                    &format!(
                        "regression: median {:.2} -> {:.2} ({effect}), Holm-adjusted p={:.4}",
                        r.baseline_median.unwrap_or(f64::NAN),
                        r.current_median.unwrap_or(f64::NAN),
                        r.adjusted_p.unwrap_or(f64::NAN)
                    ),
                    redactor,
                );
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.compare\" name=\"{name}\">"
                );
                let _ = writeln!(
                    xml,
                    "      <failure message=\"{detail}\" type=\"StatisticalRegression\">{detail}</failure>"
                );
                xml.push_str("    </testcase>\n");
            }
            HypothesisStatus::Inconclusive => {
                let reason = scrub_xml(
                    &format!(
                        "inconclusive: {}",
                        r.reason.as_deref().unwrap_or("insufficient data")
                    ),
                    redactor,
                );
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.compare\" name=\"{name}\">"
                );
                let _ = writeln!(xml, "      <skipped message=\"{reason}\" />");
                xml.push_str("    </testcase>\n");
            }
            HypothesisStatus::Pass | HypothesisStatus::Improvement => {
                let _ = writeln!(
                    xml,
                    "    <testcase classname=\"loadbench.compare\" name=\"{name}\" />"
                );
            }
        }
    }
    if report.results.is_empty() {
        xml.push_str("    <testcase classname=\"loadbench.compare\" name=\"no_hypotheses\" />\n");
    }
    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

#[cfg(test)]
#[path = "junit_tests.rs"]
mod tests;
