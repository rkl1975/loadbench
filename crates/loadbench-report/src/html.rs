//! Self-contained single-file offline HTML report renderer with inline CSS/SVG/JS,
//! interactive time-series charts, per-step/metric tables, baseline diff overlays,
//! self-health telemetry, and mandatory [`Redactor`] scrubbing.

use std::fmt::Write as _;
use std::io::Write;

use loadbench_core::safety::{REDACTED, Redactor, is_sensitive_header_name};
use serde::Serialize;

use crate::ReportError;
use crate::diff::DiffReport;
use crate::json::{LatencyStats, RunReport};

/// Render a self-contained single-file offline HTML report for `report` and optional `diff`.
///
/// Zero external CDN dependencies are emitted; all CSS, SVG, and JS are inlined.
/// All strings, URLs, headers, and error samples are scrubbed via `redactor`.
pub fn render_html_report(
    report: &RunReport,
    diff: Option<&DiffReport>,
    redactor: &Redactor,
) -> Result<String, ReportError> {
    render_html_report_with_baseline(report, None, diff, redactor)
}

/// Render a self-contained single-file offline HTML report with an optional baseline
/// [`RunReport`] for time-series overlay comparison.
pub fn render_html_report_with_baseline(
    report: &RunReport,
    baseline: Option<&RunReport>,
    diff: Option<&DiffReport>,
    redactor: &Redactor,
) -> Result<String, ReportError> {
    let mut scrubbed_report = report.scrubbed(redactor);
    scrub_report_extra(&mut scrubbed_report, redactor);

    let scrubbed_baseline = baseline.map(|b| {
        let mut sb = b.scrubbed(redactor);
        scrub_report_extra(&mut sb, redactor);
        sb
    });

    let scrubbed_diff = diff.map(|d| d.scrubbed(redactor));

    #[derive(Serialize)]
    struct EmbeddedPayload<'a> {
        report: &'a RunReport,
        baseline: Option<&'a RunReport>,
        diff: Option<&'a DiffReport>,
    }

    let payload_json = serde_json::to_string(&EmbeddedPayload {
        report: &scrubbed_report,
        baseline: scrubbed_baseline.as_ref(),
        diff: scrubbed_diff.as_ref(),
    })?;
    // Prevent premature </script> breakout inside inline JSON script tag.
    let safe_json = payload_json.replace("</", "<\\/");

    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<title>loadbench Report — {}</title>",
        escape_html(&scrubbed_report.run_id)
    );
    let _ = writeln!(out, "<style>{INLINE_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    render_header(&mut out, &scrubbed_report);
    render_summary_cards(&mut out, &scrubbed_report);
    render_health_section(&mut out, &scrubbed_report);
    render_llm_cost_section(&mut out, &scrubbed_report);
    render_timeseries_section(&mut out, &scrubbed_report, scrubbed_baseline.is_some());
    render_metrics_table(&mut out, &scrubbed_report);
    render_thresholds_section(&mut out, &scrubbed_report);
    if let Some(d) = &scrubbed_diff {
        render_diff_section(&mut out, d);
    }
    render_errors_section(&mut out, &scrubbed_report);
    render_environment_section(&mut out, &scrubbed_report);

    let _ = writeln!(
        out,
        "<footer class=\"footer\">Generated offline by loadbench v{} &middot; schema v{}</footer>",
        escape_html(&scrubbed_report.environment.loadbench_version),
        escape_html(&scrubbed_report.schema_version)
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(
        out,
        "<script id=\"report-data\" type=\"application/json\">{safe_json}</script>"
    );
    let _ = writeln!(out, "<script>{INLINE_JS}</script>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");

    Ok(out)
}

/// Scrub `report` through `redactor` and write the rendered offline HTML report to `writer`.
pub fn write_html_report<W: Write>(
    mut writer: W,
    report: &RunReport,
    diff: Option<&DiffReport>,
    redactor: &Redactor,
) -> Result<(), ReportError> {
    let html = render_html_report(report, diff, redactor)?;
    writer.write_all(html.as_bytes())?;
    Ok(())
}

fn scrub_report_extra(report: &mut RunReport, redactor: &Redactor) {
    for err in &mut report.errors {
        err.message = scrub_inline_headers(&redactor.scrub_str(&err.message));
    }
    for bucket in &mut report.series {
        bucket.error_snippet = bucket
            .error_snippet
            .as_deref()
            .map(|s| scrub_inline_headers(&redactor.scrub_str(s)));
    }
}

/// Defense-in-depth scrubbing for inline `Header: value` secrets in saved error snippets
/// when `results.json` is rendered in a fresh CLI process without runtime taint state.
fn scrub_inline_headers(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        if let Some((name, _value)) = line.split_once(':')
            && is_sensitive_header_name(name)
        {
            lines.push(format!("{}: {REDACTED}", name.trim()));
            continue;
        }
        lines.push(scrub_inline_query_params(&scrub_bearer_tokens(line)));
    }
    lines.join("\n")
}

fn scrub_inline_query_params(line: &str) -> String {
    let mut out = line.to_string();
    for param in [
        "api_key=",
        "token=",
        "access_token=",
        "auth_token=",
        "key=",
        "sig=",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].to_ascii_lowercase().find(param) {
            let eq_end = search_from + rel + param.len();
            let val_end = out[eq_end..]
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';'))
                .map_or(out.len(), |off| eq_end + off);
            if val_end > eq_end {
                out.replace_range(eq_end..val_end, REDACTED);
                search_from = eq_end + REDACTED.len();
            } else {
                search_from = eq_end;
            }
        }
    }
    out
}

fn scrub_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for prefix in ["bearer ", "basic "] {
        if let Some(idx) = lower.find(prefix) {
            let after_prefix = idx + prefix.len();
            let token_end = line[after_prefix..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
                .map_or(line.len(), |off| after_prefix + off);
            if token_end > after_prefix {
                let mut out = String::with_capacity(line.len());
                out.push_str(&line[..after_prefix]);
                out.push_str(REDACTED);
                out.push_str(&scrub_bearer_tokens(&line[token_end..]));
                return out;
            }
        }
    }
    line.to_string()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_header(out: &mut String, report: &RunReport) {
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

fn render_summary_cards(out: &mut String, report: &RunReport) {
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

fn render_health_section(out: &mut String, report: &RunReport) {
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

fn render_llm_cost_section(out: &mut String, report: &RunReport) {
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

fn render_timeseries_section(out: &mut String, report: &RunReport, has_baseline: bool) {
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

fn render_metrics_table(out: &mut String, report: &RunReport) {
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

fn render_thresholds_section(out: &mut String, report: &RunReport) {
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

fn render_diff_section(out: &mut String, diff: &DiffReport) {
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

fn render_errors_section(out: &mut String, report: &RunReport) {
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

fn render_environment_section(out: &mut String, report: &RunReport) {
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

const INLINE_CSS: &str = r#"
:root { color-scheme: light dark; --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --pass: #22c55e; --fail: #ef4444; --warn: #f59e0b; }
@media (prefers-color-scheme: light) {
  :root { --bg: #f8fafc; --panel: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b; --accent: #0284c7; --pass: #16a34a; --fail: #dc2626; --warn: #d97706; }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
.container { max-width: 1120px; margin: 0 auto; padding: 24px 16px 48px; }
.header { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
h1 { margin: 0; font-size: 1.5rem; }
h2 { margin: 0 0 12px; font-size: 1.1rem; }
.subtitle { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
.badge { padding: 6px 12px; border-radius: 999px; font-weight: 700; font-size: 0.8rem; }
.badge-pass { background: rgba(34, 197, 94, 0.16); color: var(--pass); }
.badge-fail { background: rgba(239, 68, 68, 0.16); color: var(--fail); }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 16px; }
.card, .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
.card { margin-bottom: 0; }
.card-label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.card-value { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
.card-sub { font-size: 0.82rem; color: var(--muted); margin-top: 2px; }
.health-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.alert-warn { margin-top: 12px; padding: 10px 12px; border-left: 3px solid var(--warn); background: rgba(245, 158, 11, 0.12); border-radius: 4px; font-size: 0.9rem; }
.panel-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
.chart-controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.btn { border: 1px solid var(--border); background: transparent; color: var(--text); padding: 6px 10px; border-radius: 6px; cursor: pointer; font-size: 0.82rem; }
.btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
.toggle { font-size: 0.82rem; color: var(--muted); display: inline-flex; align-items: center; gap: 6px; }
.chart-wrap { position: relative; }
#ts-chart { width: 100%; height: auto; display: block; }
.tooltip { position: absolute; pointer-events: none; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 0.8rem; box-shadow: 0 4px 12px rgba(0,0,0,0.25); }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }
.status-pass { color: var(--pass); font-weight: 600; }
.status-fail { color: var(--fail); font-weight: 600; }
.err-msg { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.82rem; }
.muted { color: var(--muted); }
.footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 24px; }
"#;

const INLINE_JS: &str = r#"
(function() {
  const dataEl = document.getElementById('report-data');
  const svg = document.getElementById('ts-chart');
  if (!dataEl || !svg) return;
  const payload = JSON.parse(dataEl.textContent);
  const series = (payload.report && payload.report.series) || [];
  const baseSeries = (payload.baseline && payload.baseline.series) || [];
  if (!series.length) return;

  const tooltip = document.getElementById('chart-tooltip');
  const baselineToggle = document.getElementById('toggle-baseline');
  let mode = 'latency';

  const pad = { l: 56, r: 20, t: 18, b: 32 };
  const W = 900, H = 280;
  const cw = W - pad.l - pad.r, ch = H - pad.t - pad.b;

  function render() {
    const showBase = baselineToggle ? baselineToggle.checked : false;
    const lines = mode === 'latency'
      ? [
          { key: 'p50_ms', label: 'p50 (ms)', color: '#38bdf8' },
          { key: 'p95_ms', label: 'p95 (ms)', color: '#f59e0b' },
          { key: 'p99_ms', label: 'p99 (ms)', color: '#ef4444' }
        ]
      : mode === 'rps'
      ? [{ key: 'rps', label: 'RPS', color: '#22c55e' }]
      : [
          { key: 'http_req_failed', label: 'Failed Reqs', color: '#ef4444' },
          { key: 'active_vus', label: 'Active VUs', color: '#38bdf8' }
        ];

    let maxVal = 1;
    for (const b of series) {
      for (const l of lines) maxVal = Math.max(maxVal, Number(b[l.key] || 0));
    }
    if (showBase) {
      for (const b of baseSeries) {
        for (const l of lines) maxVal = Math.max(maxVal, Number(b[l.key] || 0));
      }
    }

    const xAt = (i, len) => pad.l + (len <= 1 ? cw / 2 : (i / (len - 1)) * cw);
    const yAt = (v) => pad.t + ch - (v / maxVal) * ch;

    let html = '';
    for (let g = 0; g <= 4; g++) {
      const y = pad.t + (g / 4) * ch;
      const val = ((1 - g / 4) * maxVal).toFixed(1);
      html += `<line x1="${pad.l}" y1="${y}" x2="${W - pad.r}" y2="${y}" stroke="currentColor" stroke-opacity="0.12"/>`;
      html += `<text x="${pad.l - 8}" y="${y + 4}" text-anchor="end" font-size="11" fill="currentColor" opacity="0.65">${val}</text>`;
    }

    const drawPath = (arr, key, color, dashed) => {
      if (!arr.length) return '';
      const pts = arr.map((b, i) => `${xAt(i, arr.length).toFixed(1)},${yAt(Number(b[key] || 0)).toFixed(1)}`).join(' ');
      return `<polyline fill="none" stroke="${color}" stroke-width="2" ${dashed ? 'stroke-dasharray="5,4" opacity="0.55"' : ''} points="${pts}"/>`;
    };

    if (showBase && baseSeries.length) {
      for (const l of lines) html += drawPath(baseSeries, l.key, l.color, true);
    }
    for (const l of lines) html += drawPath(series, l.key, l.color, false);

    series.forEach((b, i) => {
      const x = xAt(i, series.length);
      html += `<rect class="hover-col" data-idx="${i}" x="${x - 8}" y="${pad.t}" width="16" height="${ch}" fill="transparent"/>`;
    });

    svg.innerHTML = html;
    svg.querySelectorAll('.hover-col').forEach(el => {
      el.addEventListener('mouseenter', (ev) => {
        const b = series[Number(el.dataset.idx)];
        tooltip.hidden = false;
        const tsEl = document.createElement('strong');
        tsEl.textContent = String(b.timestamp || (b.timestamp_ms + 'ms'));
        const nodes = [tsEl];
        for (const l of lines) {
          nodes.push(document.createElement('br'));
          nodes.push(document.createTextNode(`${l.label}: ${Number(b[l.key] || 0).toFixed(2)}`));
        }
        tooltip.replaceChildren(...nodes);
        tooltip.style.left = Math.min(ev.offsetX + 12, 680) + 'px';
        tooltip.style.top = Math.max(ev.offsetY - 20, 8) + 'px';
      });
      el.addEventListener('mouseleave', () => { tooltip.hidden = true; });
    });
  }

  document.querySelectorAll('#chart-controls .btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#chart-controls .btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      mode = btn.dataset.metric;
      render();
    });
  });
  if (baselineToggle) baselineToggle.addEventListener('change', render);
  render();
})();
"#;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use loadbench_core::safety::Redactor;

    use super::*;
    use crate::diff::{DiffOptions, diff_reports};
    use crate::json::{
        EnvironmentFingerprint, ErrorSample, GeneratorHealth, MetricSummary, RunSummary,
        ThresholdOutcome, TimeSeriesBucket,
    };

    fn sample_report() -> RunReport {
        RunReport {
            schema_version: crate::SCHEMA_VERSION.to_string(),
            run_id: "run-html-1".to_string(),
            timestamp: "2026-11-27T23:00:00Z".to_string(),
            target: "https://api.example.com/v1?token=secret_tok_999".to_string(),
            duration_secs: 30.0,
            environment: EnvironmentFingerprint::capture(),
            generator_health: GeneratorHealth {
                worker_cpu_pct: 91.5,
                dropped_iterations: 3,
                policy_throttled_total: 1,
                histogram_overflow_count: 0,
                dispatch_lag_p99_ms: 0.0,
            },
            summary: RunSummary {
                http_reqs_total: 500,
                http_req_failed: 5,
                error_rate: 0.01,
                rps: 16.67,
                iterations_total: 500,
                retries_total: 2,
                http_req_duration_ms: LatencyStats {
                    samples: 500,
                    min: 5.0,
                    mean: 22.0,
                    p50: 19.0,
                    p90: 38.0,
                    p95: 48.0,
                    p99: 85.0,
                    max: 130.0,
                },
                metrics: BTreeMap::from([(
                    "step_checkout".to_string(),
                    MetricSummary {
                        unit: "ms".to_string(),
                        stats: LatencyStats {
                            samples: 250,
                            min: 8.0,
                            mean: 28.0,
                            p50: 25.0,
                            p90: 44.0,
                            p95: 55.0,
                            p99: 90.0,
                            max: 130.0,
                        },
                    },
                )]),
                ..Default::default()
            },
            thresholds: vec![ThresholdOutcome {
                expression: "http_req_duration{p95} < 100ms".to_string(),
                passed: true,
                actual: Some("48.0ms".to_string()),
                message: None,
            }],
            errors: vec![ErrorSample {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status: Some(500),
                count: 5,
                message:
                    "Authorization: Bearer super_secret_token_xyz\nCookie: sid=secret_cookie_123"
                        .to_string(),
            }],
            series: vec![
                TimeSeriesBucket {
                    timestamp_ms: 1000,
                    timestamp: "2026-11-27T23:00:01Z".to_string(),
                    http_reqs: 100,
                    http_req_failed: 1,
                    rps: 16.0,
                    p50_ms: 18.0,
                    p95_ms: 45.0,
                    p99_ms: 80.0,
                    active_vus: 10,
                    dropped_iterations: 0,
                    worker_cpu_pct: Some(80.0),
                    error_snippet: Some("failed with token=secret_tok_999".to_string()),
                },
                TimeSeriesBucket {
                    timestamp_ms: 2000,
                    timestamp: "2026-11-27T23:00:02Z".to_string(),
                    http_reqs: 120,
                    http_req_failed: 2,
                    rps: 17.5,
                    p50_ms: 20.0,
                    p95_ms: 50.0,
                    p99_ms: 88.0,
                    active_vus: 10,
                    dropped_iterations: 3,
                    worker_cpu_pct: Some(91.5),
                    error_snippet: None,
                },
            ],
            repeat_runs: vec![],
            capacity: None,
        }
    }

    #[test]
    fn html_report_is_offline_self_contained_and_scrubs_secrets() {
        let redactor = Redactor::new();
        redactor.add_global_secret("super_secret_token_xyz");
        redactor.add_global_secret("secret_cookie_123");

        let current = sample_report();
        let mut baseline = sample_report();
        baseline.run_id = "run-baseline-0".to_string();
        baseline.summary.http_req_duration_ms.p95 = 40.0;

        let diff = diff_reports(&baseline, &current, &DiffOptions::default()).unwrap();
        let html =
            render_html_report_with_baseline(&current, Some(&baseline), Some(&diff), &redactor)
                .unwrap();

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<style>"));
        assert!(html.contains("<svg id=\"ts-chart\""));
        assert!(html.contains("step_checkout"));
        assert!(html.contains("Generator Self-Health Telemetry"));
        assert!(html.contains("Baseline Diff Overlay"));

        // Zero external CDN links.
        assert!(!html.contains("https://cdn"));
        assert!(!html.contains("unpkg.com"));
        assert!(!html.contains("jsdelivr.net"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link rel=\"stylesheet\" href="));

        // Secrets must be [REDACTED].
        assert!(!html.contains("super_secret_token_xyz"));
        assert!(!html.contains("secret_cookie_123"));
        assert!(!html.contains("secret_tok_999"));
        assert!(html.contains("[REDACTED]"));

        // Tooltip rendering must not interpolate untrusted timestamp via innerHTML.
        assert!(!html.contains("tooltip.innerHTML"));
        assert!(html.contains("tooltip.replaceChildren"));
        assert!(!html.contains("LLM Cost Summary"));
    }

    #[test]
    fn html_report_renders_llm_cost_panel_when_present_and_omits_when_none() {
        use loadbench_core::safety::LlmCostSummary;

        let redactor = Redactor::new();

        let none_report = sample_report();
        let html_none = render_html_report(&none_report, None, &redactor).unwrap();
        assert!(!html_none.contains("LLM Cost Summary"));

        let mut capped = sample_report();
        capped.summary.llm_cost = Some(LlmCostSummary {
            estimated_cost_nano_usd: 150_000,
            estimated_cost_usd: 0.000_150,
            max_estimated_cost_nano_usd: Some(200_000),
            max_estimated_cost_usd: Some(0.000_200),
            reserved_nano_usd: 1_250,
            calls_settled: 6,
            reservations_denied: 2,
            budget_exhausted: true,
        });
        let html_capped = render_html_report(&capped, None, &redactor).unwrap();
        assert!(html_capped.contains("LLM Cost Summary"));
        assert!(html_capped.contains("$0.000150 (150000 nano-USD)"));
        assert!(html_capped.contains("$0.000200 (200000 nano-USD)"));
        assert!(html_capped.contains("Calls Settled:</span> <strong>6</strong>"));
        assert!(html_capped.contains("Reservations Denied:</span> <strong>2</strong>"));
        assert!(html_capped.contains("1250 nano-USD"));
        assert!(html_capped.contains("class=\"status-fail\">true</strong>"));
        assert!(html_capped.contains("LLM cost cap was exhausted"));

        let mut uncapped = sample_report();
        uncapped.summary.llm_cost = Some(LlmCostSummary {
            estimated_cost_nano_usd: 42_000,
            estimated_cost_usd: 0.000_042,
            max_estimated_cost_nano_usd: None,
            max_estimated_cost_usd: None,
            reserved_nano_usd: 0,
            calls_settled: 3,
            reservations_denied: 0,
            budget_exhausted: false,
        });
        let html_uncapped = render_html_report(&uncapped, None, &redactor).unwrap();
        assert!(html_uncapped.contains("LLM Cost Summary"));
        assert!(html_uncapped.contains("$0.000042 (42000 nano-USD)"));
        assert!(html_uncapped.contains("Cost Cap:</span> <strong>none</strong>"));
        assert!(html_uncapped.contains("Budget Exhausted:</span> <strong>false</strong>"));
        assert!(!html_uncapped.contains("LLM cost cap was exhausted"));
    }
}
