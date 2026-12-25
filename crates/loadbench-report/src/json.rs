//! Versioned `RunReport` JSON schema (`schema_version: "1.0"`) with mandatory
//! [`Redactor`](loadbench_core::safety::Redactor) scrubbing before serialization.

mod assemble;
mod llm_metrics;
mod schema;
mod timestamp;

pub use assemble::{RunReportMetadata, assemble_run_report, build_run_report_from_details};
pub use llm_metrics::{agentic_report_metrics, llm_report_metrics};
pub use schema::{
    CapacityBottleneck, CapacityProbe, CapacityReport, CapacityStopReason, EnvironmentFingerprint,
    ErrorSample, GeneratorHealth, LatencyStats, MetricSummary, RepeatRunSample, RunReport,
    RunSummary, ThresholdOutcome, TimeSeriesBucket,
};
pub use timestamp::{
    current_utc_timestamp, format_unix_secs_iso8601, format_utc_timestamp, generate_run_id,
};

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::time::UNIX_EPOCH;

#[cfg(test)]
use loadbench_core::safety::Redactor;

#[cfg(test)]
use crate::{ReportError, SCHEMA_VERSION};

#[cfg(test)]
#[path = "json_tests.rs"]
mod tests;
