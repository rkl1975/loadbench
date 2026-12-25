use serde::{Deserialize, Serialize};

use crate::{RunReport, SCHEMA_VERSION};

/// Filename of the atomic JSON index stored inside the runs directory.
pub const HISTORY_INDEX_FILE: &str = "history-index.json";

fn default_schema_version() -> String {
    SCHEMA_VERSION.to_string()
}

/// Summary metadata for a single persisted `RunReport` in [`HistoryIndex`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunIndexEntry {
    pub run_id: String,
    pub file: String,
    pub timestamp: String,
    pub target: String,
    pub duration_secs: f64,
    pub total_requests: u64,
    pub failed_requests: u64,
    pub error_rate: f64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub thresholds_passed: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl RunIndexEntry {
    pub(super) fn from_report(report: &RunReport, file: String, tags: Vec<String>) -> Self {
        let thresholds_passed = report.thresholds.iter().all(|t| t.passed);
        Self {
            run_id: report.run_id.clone(),
            file,
            timestamp: report.timestamp.clone(),
            target: report.target.clone(),
            duration_secs: report.duration_secs,
            total_requests: report.summary.http_reqs_total,
            failed_requests: report.summary.http_req_failed,
            error_rate: report.summary.error_rate,
            rps: report.summary.rps,
            p50_ms: report.summary.http_req_duration_ms.p50,
            p95_ms: report.summary.http_req_duration_ms.p95,
            p99_ms: report.summary.http_req_duration_ms.p99,
            thresholds_passed,
            tags,
        }
    }
}

/// On-disk JSON index for persisted runs, tags, and pinned baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryIndex {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub pinned_baseline: Option<String>,
    #[serde(default)]
    pub runs: Vec<RunIndexEntry>,
}

impl Default for HistoryIndex {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            pinned_baseline: None,
            runs: Vec::new(),
        }
    }
}

/// Filter criteria for [`RunHistoryStore::query_trends`](crate::RunHistoryStore::query_trends).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendQuery {
    pub target: Option<String>,
    pub tag: Option<String>,
}

/// Time-ordered trend point returned by [`RunHistoryStore::query_trends`](crate::RunHistoryStore::query_trends).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrendPoint {
    pub run_id: String,
    pub timestamp: String,
    pub target: String,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub error_rate: f64,
    pub thresholds_passed: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub is_baseline: bool,
}
