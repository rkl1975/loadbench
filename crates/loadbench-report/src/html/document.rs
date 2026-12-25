use std::fmt::Write as _;
use std::io::Write;

use loadbench_core::safety::Redactor;
use serde::Serialize;

use crate::ReportError;
use crate::diff::DiffReport;
use crate::json::RunReport;

use super::scrub::{escape_html, scrub_report_extra};
use super::sections::{
    render_diff_section, render_environment_section, render_errors_section, render_header,
    render_health_section, render_llm_cost_section, render_metrics_table, render_summary_cards,
    render_thresholds_section, render_timeseries_section,
};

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
        "<title>loadbench Report &mdash; {}</title>",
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
// allow-public-api: re-exported at loadbench_report::write_html_report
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
