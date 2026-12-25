use std::fmt::Write as _;

use crate::diff::DiffReport;
use crate::json::{LatencyStats, RunReport};

use super::scrub::escape_html;

pub(super) fn render_header(out: &mut String, report: &RunReport) {
    let status_ok = report.thresholds.iter().all(|t| t.passed);
    let badge_class = if status_ok {
        "badge-pass"
    } else {
        "badge-fail"
    };
    let badge_text = if status_ok {
        "PASS"
    } else {
        "THRESHOLD FAILED"
    };
    let _ = writeln!(out, "<header class=\"header\">");
    let _ = writeln!(out, "<div>");
    let _ = writeln!(out, "<h1>loadbench Run Report</h1>");
    let _ = writeln!(
        out,
        "<p class=\"subtitle\">Run <code>{}</code> &middot; Target <code>{}</code> &middot; {} &middot; {:.2}s</p>",
        escape_html(&report.run_id),
        escape_html(&report.target),
        escape_html(&report.timestamp),
        report.duration_secs
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(
        out,
        "<span class=\"badge {badge_class}\">{badge_text}</span>"
    );
    let _ = writeln!(out, "</header>");
}

pub(super) fn render_summary_cards(out: &mut String, report: &RunReport) {
    let s = &report.summary;
    let d = &s.http_req_duration_ms;
    let _ = writeln!(out, "<section class=\"cards\">");
    write_card(out, "Total Requests", &format!("{}", s.http_reqs_total), "");
    write_card(out, "Throughput", &format!("{:.1} RPS", s.rps), "");
    write_card(
        out,
        "Error Rate",
        &format!("{:.2}%", s.error_rate * 100.0),
        &format!("{} failed", s.http_req_failed),
    );
    write_card(
        out,
        "Latency p50 / p95",
        &format!("{:.2} / {:.2} ms", d.p50, d.p95),
        &format!("p99: {:.2} ms · max: {:.2} ms", d.p99, d.max),
    );
    let _ = writeln!(out, "</section>");
}

fn write_card(out: &mut String, label: &str, value: &str, sub: &str) {
    let _ = writeln!(out, "<div class=\"card\">");
    let _ = writeln!(
        out,
        "<div class=\"card-label\">{}</div>",
        escape_html(label)
    );
    let _ = writeln!(
        out,
        "<div class=\"card-value\">{}</div>",
        escape_html(value)
    );
    if !sub.is_empty() {
        let _ = writeln!(out, "<div class=\"card-sub\">{}</div>", escape_html(sub));
    }
    let _ = writeln!(out, "</div>");
}

pub(super) fn render_health_section(out: &mut String, report: &RunReport) {
    let h = &report.generator_health;
    let warnings = h.warnings("current");
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>Generator Self-Health Telemetry</h2>");
    let _ = writeln!(out, "<div class=\"health-grid\">");
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Worker CPU:</span> <strong>{:.1}%</strong></div>",
        h.worker_cpu_pct
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Dropped Iterations:</span> <strong>{}</strong></div>",
        h.dropped_iterations
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Policy Throttled:</span> <strong>{}</strong></div>",
        h.policy_throttled_total
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Histogram Overflows:</span> <strong>{}</strong></div>",
        h.histogram_overflow_count
    );
    let _ = writeln!(out, "</div>");
    for w in warnings {
        let _ = writeln!(out, "<div class=\"alert-warn\">{}</div>", escape_html(&w));
    }
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_llm_cost_section(out: &mut String, report: &RunReport) {
    let Some(cost) = &report.summary.llm_cost else {
        return;
    };
    let spend = format!(
        "${:.6} ({} nano-USD)",
        cost.estimated_cost_usd, cost.estimated_cost_nano_usd
    );
    let cap = match (
        cost.max_estimated_cost_usd,
        cost.max_estimated_cost_nano_usd,
    ) {
        (Some(usd), Some(nano)) => format!("${usd:.6} ({nano} nano-USD)"),
        (None, Some(nano)) => format!("{nano} nano-USD"),
        (Some(usd), None) => format!("${usd:.6}"),
        (None, None) => "none".to_string(),
    };
    let reserved = format!("{} nano-USD", cost.reserved_nano_usd);
    let exhausted_cls = if cost.budget_exhausted {
        " class=\"status-fail\""
    } else {
        ""
    };

    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>LLM Cost Summary</h2>");
    let _ = writeln!(out, "<div class=\"health-grid\">");
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Estimated Spend:</span> <strong>{}</strong></div>",
        escape_html(&spend)
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Cost Cap:</span> <strong>{}</strong></div>",
        escape_html(&cap)
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Calls Settled:</span> <strong>{}</strong></div>",
        cost.calls_settled
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Reservations Denied:</span> <strong>{}</strong></div>",
        cost.reservations_denied
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Outstanding Reserved:</span> <strong>{}</strong></div>",
        escape_html(&reserved)
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">Budget Exhausted:</span> <strong{}>{}</strong></div>",
        exhausted_cls, cost.budget_exhausted
    );
    let _ = writeln!(out, "</div>");
    if cost.budget_exhausted {
        let _ = writeln!(
            out,
            "<div class=\"alert-warn\">{}</div>",
            escape_html("LLM cost cap was exhausted; run stopped gracefully.")
        );
    }
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_timeseries_section(out: &mut String, report: &RunReport, has_baseline: bool) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<div class=\"panel-head\">");
    let _ = writeln!(out, "<h2>Time-Series Telemetry</h2>");
    let _ = writeln!(out, "<div class=\"chart-controls\" id=\"chart-controls\">");
    let _ = writeln!(
        out,
        "<button class=\"btn active\" data-metric=\"latency\">Latency (p50/p95/p99)</button>"
    );
    let _ = writeln!(
        out,
        "<button class=\"btn\" data-metric=\"rps\">Throughput (RPS)</button>"
    );
    let _ = writeln!(
        out,
        "<button class=\"btn\" data-metric=\"errors\">Failed Requests &amp; VUs</button>"
    );
    if has_baseline {
        let _ = writeln!(
            out,
            "<label class=\"toggle\"><input type=\"checkbox\" id=\"toggle-baseline\" checked> Baseline overlay</label>"
        );
    }
    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</div>");

    if report.series.is_empty() {
        let _ = writeln!(
            out,
            "<p class=\"muted\">No time-series buckets recorded in this report.</p>"
        );
    } else {
        let _ = writeln!(
            out,
            "<div class=\"chart-wrap\"><svg id=\"ts-chart\" viewBox=\"0 0 900 280\" role=\"img\" aria-label=\"Time series chart\"></svg><div id=\"chart-tooltip\" class=\"tooltip\" hidden></div></div>"
        );
    }
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_metrics_table(out: &mut String, report: &RunReport) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>Per-Step &amp; Metric Latency Breakdown</h2>");
    let _ = writeln!(out, "<table><thead><tr>");
    let _ = writeln!(
        out,
        "<th>Metric / Step</th><th>Unit</th><th>Samples</th><th>Min</th><th>Mean</th><th>p50</th><th>p90</th><th>p95</th><th>p99</th><th>Max</th>"
    );
    let _ = writeln!(out, "</tr></thead><tbody>");

    write_latency_row(
        out,
        "http_req_duration",
        "ms",
        &report.summary.http_req_duration_ms,
    );
    for (name, m) in &report.summary.metrics {
        write_latency_row(out, name, &m.unit, &m.stats);
    }
    let _ = writeln!(out, "</tbody></table>");
    let _ = writeln!(out, "</section>");
}

fn write_latency_row(out: &mut String, name: &str, unit: &str, s: &LatencyStats) {
    let _ = writeln!(
        out,
        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td></tr>",
        escape_html(name),
        escape_html(unit),
        s.samples,
        s.min,
        s.mean,
        s.p50,
        s.p90,
        s.p95,
        s.p99,
        s.max
    );
}

pub(super) fn render_thresholds_section(out: &mut String, report: &RunReport) {
    if report.thresholds.is_empty() {
        return;
    }
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>Thresholds</h2>");
    let _ = writeln!(
        out,
        "<table><thead><tr><th>Expression</th><th>Status</th><th>Actual</th><th>Message</th></tr></thead><tbody>"
    );
    for t in &report.thresholds {
        let status = if t.passed { "PASS" } else { "FAIL" };
        let cls = if t.passed {
            "status-pass"
        } else {
            "status-fail"
        };
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td class=\"{cls}\">{status}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&t.expression),
            escape_html(t.actual.as_deref().unwrap_or("-")),
            escape_html(t.message.as_deref().unwrap_or("-"))
        );
    }
    let _ = writeln!(out, "</tbody></table>");
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_diff_section(out: &mut String, diff: &DiffReport) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(
        out,
        "<h2>Baseline Diff Overlay (<code>{}</code> &rarr; <code>{}</code>)</h2>",
        escape_html(&diff.baseline_run_id),
        escape_html(&diff.current_run_id)
    );
    if !diff.comparisons.is_empty() {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Metric</th><th>Quantile</th><th>Baseline</th><th>Current</th><th>Delta</th><th>95% Bootstrap CI</th></tr></thead><tbody>"
        );
        for c in &diff.comparisons {
            let delta_cls = if c.delta_pct > 5.0 {
                "status-fail"
            } else if c.delta_pct < -5.0 {
                "status-pass"
            } else {
                ""
            };
            let ci = match &c.bootstrap_ci {
                Some(ci) => format!("[{:+.2}%, {:+.2}%]", ci.lower_pct, ci.upper_pct),
                None => "-".to_string(),
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{:.2}</td><td>{:.2}</td><td class=\"{delta_cls}\">{:+.2}%</td><td>{}</td></tr>",
                escape_html(&c.metric),
                escape_html(&c.quantile),
                c.baseline_value,
                c.current_value,
                c.delta_pct,
                escape_html(&ci)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }
    if !diff.env_mismatches.is_empty() {
        let _ = writeln!(out, "<h3>Environment Mismatches</h3><ul>");
        for m in &diff.env_mismatches {
            let _ = writeln!(
                out,
                "<li><code>{}</code>: {} &rarr; {}</li>",
                escape_html(&m.field),
                escape_html(&m.baseline_value),
                escape_html(&m.current_value)
            );
        }
        let _ = writeln!(out, "</ul>");
    }
    for w in &diff.health_warnings {
        let _ = writeln!(out, "<div class=\"alert-warn\">{}</div>", escape_html(w));
    }
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_errors_section(out: &mut String, report: &RunReport) {
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>Redacted Error Samples</h2>");
    if report.errors.is_empty() {
        let _ = writeln!(out, "<p class=\"muted\">No error samples recorded.</p>");
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Scenario</th><th>Step</th><th>Status</th><th>Count</th><th>Sample</th></tr></thead><tbody>"
        );
        for e in &report.errors {
            let status = e
                .status
                .map_or_else(|| "-".to_string(), |code| code.to_string());
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><pre class=\"err-msg\">{}</pre></td></tr>",
                escape_html(&e.scenario),
                escape_html(&e.step),
                escape_html(&status),
                e.count,
                escape_html(&e.message)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }
    let _ = writeln!(out, "</section>");
}

pub(super) fn render_environment_section(out: &mut String, report: &RunReport) {
    let env = &report.environment;
    let _ = writeln!(out, "<section class=\"panel\">");
    let _ = writeln!(out, "<h2>Environment Fingerprint</h2>");
    let _ = writeln!(out, "<div class=\"health-grid\">");
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">OS / Arch:</span> <strong>{}/{}</strong></div>",
        escape_html(&env.os),
        escape_html(&env.arch)
    );
    let _ = writeln!(
        out,
        "<div><span class=\"muted\">CPU Cores:</span> <strong>{}</strong></div>",
        env.cpu_cores
    );
    if let Some(host) = &env.hostname {
        let _ = writeln!(
            out,
            "<div><span class=\"muted\">Hostname:</span> <strong>{}</strong></div>",
            escape_html(host)
        );
    }
    if let Some(sha) = &env.git_sha {
        let _ = writeln!(
            out,
            "<div><span class=\"muted\">Git SHA:</span> <code>{}</code></div>",
            escape_html(sha)
        );
    }
    let _ = writeln!(out, "</div></section>");
}
