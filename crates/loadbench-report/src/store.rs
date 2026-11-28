//! Pure-Rust persistent run-history store backed by an atomic JSON index
//! (`history-index.json`) and individual `RunReport` JSON files.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};

use crate::{ReportError, RunReport, SCHEMA_VERSION};

/// Filename of the atomic JSON index stored inside the runs directory.
pub const HISTORY_INDEX_FILE: &str = "history-index.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    fn from_report(report: &RunReport, file: String, tags: Vec<String>) -> Self {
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

/// Filter criteria for [`RunHistoryStore::query_trends`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendQuery {
    pub target: Option<String>,
    pub tag: Option<String>,
}

/// Time-ordered trend point returned by [`RunHistoryStore::query_trends`].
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

/// Persistent run-history store backed by `history-index.json` + `RunReport` JSON files.
#[derive(Debug, Clone)]
pub struct RunHistoryStore {
    runs_dir: PathBuf,
    index: HistoryIndex,
}

impl RunHistoryStore {
    /// Open (or lazily initialize) a [`RunHistoryStore`] rooted at `runs_dir`.
    ///
    /// If `runs_dir` already exists, loads `history-index.json` (if present) and
    /// discovers any unindexed `*.json` `RunReport` files in the directory.
    /// If `runs_dir` does not exist yet, returns an empty in-memory store without
    /// creating directories until a mutating operation is performed.
    pub fn open(runs_dir: impl Into<PathBuf>, redactor: &Redactor) -> Result<Self, ReportError> {
        let runs_dir = runs_dir.into();
        let index_path = runs_dir.join(HISTORY_INDEX_FILE);
        let index = if index_path.is_file() {
            let contents = std::fs::read_to_string(&index_path)?;
            let parsed: HistoryIndex = serde_json::from_str(&contents)?;
            if parsed.schema_version != SCHEMA_VERSION {
                return Err(ReportError::UnsupportedSchemaVersion(parsed.schema_version));
            }
            parsed
        } else {
            HistoryIndex::default()
        };

        let mut store = Self { runs_dir, index };
        store.sort_runs();
        if store.runs_dir.is_dir() {
            store.sync_dir(redactor)?;
        }
        Ok(store)
    }

    /// Return the directory path backing this store.
    #[must_use]
    pub fn runs_dir(&self) -> &Path {
        &self.runs_dir
    }

    /// Return the `run_id` of the currently pinned baseline, if any.
    #[must_use]
    pub fn pinned_baseline_id(&self) -> Option<&str> {
        self.index.pinned_baseline.as_deref()
    }

    /// Return all indexed run entries in chronological `(timestamp, run_id)` order.
    #[must_use]
    pub fn list_runs(&self) -> &[RunIndexEntry] {
        &self.index.runs
    }

    /// Return distinct targets present in the store, sorted lexicographically.
    #[must_use]
    pub fn distinct_targets(&self) -> Vec<String> {
        let set: BTreeSet<String> = self.index.runs.iter().map(|r| r.target.clone()).collect();
        set.into_iter().collect()
    }

    /// Return distinct tags present across all runs, sorted lexicographically.
    #[must_use]
    pub fn distinct_tags(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .index
            .runs
            .iter()
            .flat_map(|r| r.tags.iter().cloned())
            .collect();
        set.into_iter().collect()
    }

    /// Scan `runs_dir` for any `*.json` `RunReport` files not yet in the index and
    /// prune index entries whose underlying files no longer exist on disk.
    pub fn sync_dir(&mut self, redactor: &Redactor) -> Result<bool, ReportError> {
        if !self.runs_dir.is_dir() {
            return Ok(false);
        }

        let mut changed = false;
        let before_len = self.index.runs.len();
        self.index
            .runs
            .retain(|entry| self.runs_dir.join(&entry.file).is_file());
        if self.index.runs.len() != before_len {
            changed = true;
        }
        if let Some(pinned) = &self.index.pinned_baseline
            && !self.index.runs.iter().any(|r| &r.run_id == pinned)
        {
            self.index.pinned_baseline = None;
            changed = true;
        }

        let entries = std::fs::read_dir(&self.runs_dir)?;
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("json")
                    && p.file_name().and_then(|s| s.to_str()) != Some(HISTORY_INDEX_FILE)
            })
            .collect();
        files.sort();

        for path in files {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if self.index.runs.iter().any(|r| r.file == file_name) {
                continue;
            }
            let Ok(report) = RunReport::from_json_file(&path) else {
                continue;
            };
            let scrubbed = report.scrubbed(redactor);
            let existing_tags = self
                .index
                .runs
                .iter()
                .find(|r| r.run_id == scrubbed.run_id)
                .map(|r| r.tags.clone())
                .unwrap_or_default();
            let entry = RunIndexEntry::from_report(&scrubbed, file_name.to_string(), existing_tags);
            if let Some(pos) = self
                .index
                .runs
                .iter()
                .position(|r| r.run_id == entry.run_id)
            {
                self.index.runs[pos] = entry;
            } else {
                self.index.runs.push(entry);
            }
            changed = true;
        }

        if changed {
            self.sort_runs();
            self.persist_index()?;
        }
        Ok(changed)
    }

    /// Scrub, persist, and index a [`RunReport`], preserving any existing tags for `report.run_id`.
    pub fn upsert_run(
        &mut self,
        report: &RunReport,
        redactor: &Redactor,
    ) -> Result<RunIndexEntry, ReportError> {
        let scrubbed = report.scrubbed(redactor);
        validate_run_id(&scrubbed.run_id)?;

        std::fs::create_dir_all(&self.runs_dir)?;

        let existing = self
            .index
            .runs
            .iter()
            .position(|r| r.run_id == scrubbed.run_id);
        let (file_name, tags) = match existing {
            Some(idx) => (
                self.index.runs[idx].file.clone(),
                self.index.runs[idx].tags.clone(),
            ),
            None => (format!("{}.json", scrubbed.run_id), Vec::new()),
        };

        let report_path = self.runs_dir.join(&file_name);
        let mut json = scrubbed.to_json_string(redactor)?;
        json.push('\n');
        atomic_write(&report_path, json.as_bytes())?;

        let entry = RunIndexEntry::from_report(&scrubbed, file_name, tags);
        match existing {
            Some(idx) => self.index.runs[idx] = entry.clone(),
            None => self.index.runs.push(entry.clone()),
        }
        self.sort_runs();
        self.persist_index()?;
        Ok(entry)
    }

    /// Replace the tag list on an existing run, normalizing and deduplicating tags.
    pub fn tag_run(
        &mut self,
        run_id: &str,
        tags: Vec<String>,
    ) -> Result<RunIndexEntry, ReportError> {
        let normalized = normalize_tags(tags);
        let idx = self
            .index
            .runs
            .iter()
            .position(|r| r.run_id == run_id)
            .ok_or_else(|| ReportError::RunNotFound(run_id.to_string()))?;
        self.index.runs[idx].tags = normalized;
        let updated = self.index.runs[idx].clone();
        self.persist_index()?;
        Ok(updated)
    }

    /// Pin an existing run as the baseline for comparisons and trend charts.
    pub fn pin_baseline(&mut self, run_id: &str) -> Result<RunIndexEntry, ReportError> {
        let entry = self
            .index
            .runs
            .iter()
            .find(|r| r.run_id == run_id)
            .cloned()
            .ok_or_else(|| ReportError::RunNotFound(run_id.to_string()))?;
        self.index.pinned_baseline = Some(run_id.to_string());
        self.persist_index()?;
        Ok(entry)
    }

    /// Return the [`RunIndexEntry`] for the currently pinned baseline, if any.
    #[must_use]
    pub fn get_pinned_baseline(&self) -> Option<&RunIndexEntry> {
        let pinned_id = self.index.pinned_baseline.as_deref()?;
        self.index.runs.iter().find(|r| r.run_id == pinned_id)
    }

    /// Query chronological [`TrendPoint`]s filtered by optional `target` and `tag`.
    #[must_use]
    pub fn query_trends(&self, query: &TrendQuery) -> Vec<TrendPoint> {
        let target_filter = query
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tag_filter = query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let pinned_id = self.index.pinned_baseline.as_deref();

        self.index
            .runs
            .iter()
            .filter(|r| target_filter.is_none_or(|t| r.target == t))
            .filter(|r| tag_filter.is_none_or(|tag| r.tags.iter().any(|rt| rt == tag)))
            .map(|r| TrendPoint {
                run_id: r.run_id.clone(),
                timestamp: r.timestamp.clone(),
                target: r.target.clone(),
                rps: r.rps,
                p50_ms: r.p50_ms,
                p95_ms: r.p95_ms,
                p99_ms: r.p99_ms,
                error_rate: r.error_rate,
                thresholds_passed: r.thresholds_passed,
                tags: r.tags.clone(),
                is_baseline: pinned_id == Some(r.run_id.as_str()),
            })
            .collect()
    }

    /// Load the full [`RunReport`] for `run_id` from disk, scrubbed through `redactor`.
    pub fn load_report(&self, run_id: &str, redactor: &Redactor) -> Result<RunReport, ReportError> {
        let entry = self
            .index
            .runs
            .iter()
            .find(|r| r.run_id == run_id)
            .ok_or_else(|| ReportError::RunNotFound(run_id.to_string()))?;
        let path = self.runs_dir.join(&entry.file);
        let report = RunReport::from_json_file(&path)?;
        Ok(report.scrubbed(redactor))
    }

    fn sort_runs(&mut self) {
        self.index.runs.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.run_id.cmp(&b.run_id))
        });
    }

    fn persist_index(&self) -> Result<(), ReportError> {
        std::fs::create_dir_all(&self.runs_dir)?;
        let index_path = self.runs_dir.join(HISTORY_INDEX_FILE);
        let mut json = serde_json::to_string_pretty(&self.index)?;
        json.push('\n');
        atomic_write(&index_path, json.as_bytes())
    }
}

fn validate_run_id(run_id: &str) -> Result<(), ReportError> {
    if run_id.trim().is_empty()
        || run_id.contains('/')
        || run_id.contains('\\')
        || run_id.contains("..")
    {
        return Err(ReportError::InvalidRunId(run_id.to_string()));
    }
    Ok(())
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for tag in tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("store.json");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    std::fs::write(&tmp_path, bytes)?;
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ReportError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary};
    use std::collections::BTreeMap;

    fn temp_store_dir(label: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lb_store_test_{label}_{}_{seq}",
            std::process::id()
        ))
    }

    fn sample_report(run_id: &str, ts: &str, target: &str, rps: f64, p95: f64) -> RunReport {
        RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: run_id.to_string(),
            timestamp: ts.to_string(),
            target: target.to_string(),
            duration_secs: 10.0,
            environment: EnvironmentFingerprint::default(),
            generator_health: GeneratorHealth::default(),
            summary: RunSummary {
                http_reqs_total: 1000,
                http_req_failed: 2,
                error_rate: 0.002,
                rps,
                iterations_total: 1000,
                retries_total: 0,
                http_req_duration_ms: LatencyStats {
                    samples: 1000,
                    min: 1.5,
                    mean: 14.0,
                    p50: 10.0,
                    p90: 32.0,
                    p95,
                    p99: p95 * 1.4,
                    max: 90.0,
                },
                metrics: BTreeMap::new(),
            },
            thresholds: Vec::new(),
            errors: Vec::new(),
            series: Vec::new(),
            repeat_runs: Vec::new(),
        }
    }

    #[test]
    fn upsert_tag_pin_and_reload_persistence() {
        let dir = temp_store_dir("persist");
        let redactor = Redactor::new();

        {
            let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
            assert!(store.list_runs().is_empty());

            let r1 = sample_report(
                "run-1",
                "2026-11-27T10:00:00Z",
                "https://api.example.com/v1",
                300.0,
                25.0,
            );
            let r2 = sample_report(
                "run-2",
                "2026-11-27T11:00:00Z",
                "https://api.example.com/v2",
                450.0,
                19.0,
            );
            store.upsert_run(&r1, &redactor).unwrap();
            store.upsert_run(&r2, &redactor).unwrap();

            let tagged = store
                .tag_run(
                    "run-1",
                    vec![
                        " baseline ".to_string(),
                        "smoke".to_string(),
                        "baseline".to_string(),
                        "".to_string(),
                    ],
                )
                .unwrap();
            assert_eq!(tagged.tags, vec!["baseline", "smoke"]);

            let pinned = store.pin_baseline("run-1").unwrap();
            assert_eq!(pinned.run_id, "run-1");
            assert!(dir.join(HISTORY_INDEX_FILE).is_file());
            assert!(dir.join("run-1.json").is_file());
            assert!(dir.join("run-2.json").is_file());
        }

        // Reload from disk in a fresh store instance
        let reloaded = RunHistoryStore::open(&dir, &redactor).unwrap();
        assert_eq!(reloaded.list_runs().len(), 2);
        assert_eq!(
            reloaded.get_pinned_baseline().map(|b| b.run_id.as_str()),
            Some("run-1")
        );
        assert_eq!(reloaded.list_runs()[0].tags, vec!["baseline", "smoke"]);

        let loaded_report = reloaded.load_report("run-2", &redactor).unwrap();
        assert_eq!(loaded_report.run_id, "run-2");
        assert_eq!(loaded_report.summary.rps, 450.0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_trends_filters_by_target_and_tag() {
        let dir = temp_store_dir("trends");
        let redactor = Redactor::new();

        let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
        store
            .upsert_run(
                &sample_report(
                    "run-a",
                    "2026-11-27T09:00:00Z",
                    "https://svc-a.example.com",
                    100.0,
                    30.0,
                ),
                &redactor,
            )
            .unwrap();
        store
            .upsert_run(
                &sample_report(
                    "run-b",
                    "2026-11-27T10:00:00Z",
                    "https://svc-b.example.com",
                    200.0,
                    22.0,
                ),
                &redactor,
            )
            .unwrap();
        store
            .upsert_run(
                &sample_report(
                    "run-c",
                    "2026-11-27T11:00:00Z",
                    "https://svc-a.example.com",
                    250.0,
                    18.0,
                ),
                &redactor,
            )
            .unwrap();

        store.tag_run("run-a", vec!["nightly".to_string()]).unwrap();
        store
            .tag_run("run-b", vec!["nightly".to_string(), "canary".to_string()])
            .unwrap();
        store.tag_run("run-c", vec!["release".to_string()]).unwrap();
        store.pin_baseline("run-a").unwrap();

        let all = store.query_trends(&TrendQuery::default());
        assert_eq!(all.len(), 3);
        assert!(all[0].is_baseline);
        assert!(!all[1].is_baseline);

        let svc_a = store.query_trends(&TrendQuery {
            target: Some("https://svc-a.example.com".to_string()),
            tag: None,
        });
        assert_eq!(svc_a.len(), 2);
        assert_eq!(svc_a[0].run_id, "run-a");
        assert_eq!(svc_a[1].run_id, "run-c");

        let nightly = store.query_trends(&TrendQuery {
            target: None,
            tag: Some("nightly".to_string()),
        });
        assert_eq!(nightly.len(), 2);
        assert_eq!(nightly[0].run_id, "run-a");
        assert_eq!(nightly[1].run_id, "run-b");

        let both = store.query_trends(&TrendQuery {
            target: Some("https://svc-a.example.com".to_string()),
            tag: Some("release".to_string()),
        });
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].run_id, "run-c");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_run_and_invalid_run_id_errors() {
        let dir = temp_store_dir("errors");
        let redactor = Redactor::new();
        let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();

        assert!(matches!(
            store.tag_run("missing", vec!["x".to_string()]),
            Err(ReportError::RunNotFound(_))
        ));
        assert!(matches!(
            store.pin_baseline("missing"),
            Err(ReportError::RunNotFound(_))
        ));

        let bad_report = sample_report(
            "../escape",
            "2026-11-27T10:00:00Z",
            "https://api.example.com",
            100.0,
            20.0,
        );
        assert!(matches!(
            store.upsert_run(&bad_report, &redactor),
            Err(ReportError::InvalidRunId(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_preexisting_run_report_files_in_dir() {
        let dir = temp_store_dir("discover");
        std::fs::create_dir_all(&dir).unwrap();
        let redactor = Redactor::new();

        let r1 = sample_report(
            "legacy-1",
            "2026-11-27T08:00:00Z",
            "https://legacy.example.com",
            180.0,
            30.0,
        );
        std::fs::write(
            dir.join("legacy1.json"),
            r1.to_json_string(&redactor).unwrap(),
        )
        .unwrap();

        let store = RunHistoryStore::open(&dir, &redactor).unwrap();
        assert_eq!(store.list_runs().len(), 1);
        assert_eq!(store.list_runs()[0].run_id, "legacy-1");
        assert!(dir.join(HISTORY_INDEX_FILE).is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
