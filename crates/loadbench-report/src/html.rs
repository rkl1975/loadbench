//! Self-contained single-file offline HTML report renderer with inline CSS/SVG/JS,
//! interactive time-series charts, per-step/metric tables, baseline diff overlays,
//! self-health telemetry, and mandatory [`Redactor`](loadbench_core::safety::Redactor) scrubbing.

mod document;
mod scrub;
mod sections;

pub use document::{render_html_report, render_html_report_with_baseline, write_html_report};

#[cfg(test)]
use crate::json::{LatencyStats, RunReport};

#[cfg(test)]
#[path = "html_tests.rs"]
mod tests;
