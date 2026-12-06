//! Report formatters (versioned JSON, NDJSON time-series, JUnit XML, Markdown PR summary)
//! and baseline diffing with `min_samples`, environment fingerprint comparison, bootstrap
//! confidence intervals, and generator-health warnings.

use thiserror::Error;

pub const CRATE_NAME: &str = "loadbench-report";

/// Current supported `RunReport` JSON schema version.
pub const SCHEMA_VERSION: &str = "1.0";

pub mod capacity;
pub mod compare;
pub mod diff;
pub mod html;
pub mod json;
pub mod junit;
pub mod markdown;
pub mod ndjson;
pub mod stats;
pub mod store;

pub use diff::{
    BootstrapCi, DEFAULT_BOOTSTRAP_CONFIDENCE, DEFAULT_BOOTSTRAP_ITERATIONS, DEFAULT_MIN_SAMPLES,
    DiffOptions, DiffReport, DiffThreshold, DiffThresholdResult, EnvMismatch, MetricComparison,
    ThresholdOp, diff_reports, parse_diff_threshold,
};
pub use html::{render_html_report, render_html_report_with_baseline, write_html_report};
pub use json::{
    CapacityBottleneck, CapacityProbe, CapacityReport, CapacityStopReason, EnvironmentFingerprint,
    ErrorSample, GeneratorHealth, LatencyStats, MetricSummary, RepeatRunSample, RunReport,
    RunReportMetadata, RunSummary, ThresholdOutcome, TimeSeriesBucket, agentic_report_metrics,
    assemble_run_report, build_run_report_from_details, current_utc_timestamp,
    format_unix_secs_iso8601, format_utc_timestamp, generate_run_id, llm_report_metrics,
};
pub use junit::{diff_to_junit_xml, report_to_junit_xml};
pub use markdown::{render_diff_summary, render_run_summary};
pub use ndjson::{NdjsonWriter, write_ndjson_buckets};
pub use store::{
    HISTORY_INDEX_FILE, HistoryIndex, RunHistoryStore, RunIndexEntry, TrendPoint, TrendQuery,
};

/// Errors produced while serializing, parsing, or diffing loadbench reports.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported report schema_version '{0}' (expected '{SCHEMA_VERSION}')")]
    UnsupportedSchemaVersion(String),
    #[error("invalid diff threshold expression '{0}'")]
    InvalidThreshold(String),
    #[error("metric '{0}' not found in report")]
    MissingMetric(String),
    #[error("run '{0}' not found in history store")]
    RunNotFound(String),
    #[error("invalid run_id '{0}'")]
    InvalidRunId(String),
}
