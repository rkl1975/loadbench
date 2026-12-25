//! Pure-Rust persistent run-history store backed by an atomic JSON index
//! (`history-index.json`) and individual `RunReport` JSON files.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};

use crate::{ReportError, RunReport, SCHEMA_VERSION};

/// Filename of the atomic JSON index stored inside the runs directory.
pub const HISTORY_INDEX_FILE: &str = "history-index.json";

/// Sidecar advisory lock file used to serialize mutations to `history-index.json`
/// across concurrent `RunHistoryStore` instances and processes without binding to
/// the replaced inode of `history-index.json`.
const HISTORY_INDEX_LOCK_FILE: &str = ".history-index.lock";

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
        if runs_dir.exists() && !runs_dir.is_dir() {
            return Err(ReportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "runs directory path '{}' exists and is not a directory",
                    runs_dir.display()
                ),
            )));
        }
        let index_path = runs_dir.join(HISTORY_INDEX_FILE);
        if index_path.exists() && !index_path.is_file() {
            return Err(ReportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "history index path '{}' exists and is not a regular file",
                    index_path.display()
                ),
            )));
        }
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

        let _lock = self.acquire_index_lock()?;
        self.reload_index_from_disk()?;

        let mut changed = false;
        let before_len = self.index.runs.len();
        self.index.runs.retain(|entry| {
            is_safe_entry_filename(&entry.file)
                && validate_run_id(&entry.run_id).is_ok()
                && self.runs_dir.join(&entry.file).is_file()
        });
        if self.index.runs.len() != before_len {
            changed = true;
        }

        // Deduplicate any pre-existing duplicate run_ids deterministically, preferring
        // canonical `{run_id}.json` when present, else first seen.
        let mut deduped: Vec<RunIndexEntry> = Vec::with_capacity(self.index.runs.len());
        let mut seen_run_ids: HashMap<String, usize> =
            HashMap::with_capacity(self.index.runs.len());
        for entry in self.index.runs.drain(..) {
            let canonical = format!("{}.json", entry.run_id);
            if let Some(&pos) = seen_run_ids.get(&entry.run_id) {
                changed = true;
                if entry.file == canonical && deduped[pos].file != canonical {
                    let mut replacement = entry;
                    if replacement.tags.is_empty() && !deduped[pos].tags.is_empty() {
                        replacement.tags = deduped[pos].tags.clone();
                    }
                    deduped[pos] = replacement;
                }
            } else {
                seen_run_ids.insert(entry.run_id.clone(), deduped.len());
                deduped.push(entry);
            }
        }
        self.index.runs = deduped;

        if let Some(pinned) = &self.index.pinned_baseline
            && !seen_run_ids.contains_key(pinned)
        {
            self.index.pinned_baseline = None;
            changed = true;
        }

        let mut indexed_files: HashSet<String> =
            self.index.runs.iter().map(|r| r.file.clone()).collect();

        let entries = std::fs::read_dir(&self.runs_dir)?;
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                    && p.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                        !n.eq_ignore_ascii_case(HISTORY_INDEX_FILE) && is_safe_entry_filename(n)
                    })
            })
            .collect();
        files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

        for path in files {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if indexed_files.contains(file_name) {
                continue;
            }
            let Ok(report) = RunReport::from_json_file(&path) else {
                continue;
            };
            let scrubbed = report.scrubbed(redactor);
            if validate_run_id(&scrubbed.run_id).is_err() {
                continue;
            }
            let canonical = format!("{}.json", scrubbed.run_id);
            if let Some(&pos) = seen_run_ids.get(&scrubbed.run_id) {
                if file_name == canonical && self.index.runs[pos].file != canonical {
                    let existing_tags = self.index.runs[pos].tags.clone();
                    self.index.runs[pos] =
                        RunIndexEntry::from_report(&scrubbed, file_name.to_string(), existing_tags);
                    indexed_files.insert(file_name.to_string());
                    changed = true;
                }
                continue;
            }
            let entry = RunIndexEntry::from_report(&scrubbed, file_name.to_string(), Vec::new());
            let idx = self.index.runs.len();
            seen_run_ids.insert(scrubbed.run_id, idx);
            indexed_files.insert(file_name.to_string());
            self.index.runs.push(entry);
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
        let _lock = self.acquire_index_lock()?;
        self.reload_index_from_disk()?;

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
        if !self.runs_dir.is_dir() {
            return Err(ReportError::RunNotFound(run_id.to_string()));
        }
        let _lock = self.acquire_index_lock()?;
        self.reload_index_from_disk()?;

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
        if !self.runs_dir.is_dir() {
            return Err(ReportError::RunNotFound(run_id.to_string()));
        }
        let _lock = self.acquire_index_lock()?;
        self.reload_index_from_disk()?;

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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn get_pinned_baseline(&self) -> Option<&RunIndexEntry> {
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

    /// Deterministic baseline-window query: runs carrying `tag`, minus any `run_id` in
    /// `exclude_run_ids`, truncated to the most recent `last_n`, returned oldest-first.
    ///
    /// Recency is the store's canonical `(timestamp, run_id)` order, so equal timestamps are
    /// broken by `run_id` and the same store contents always yield the same window.
    #[must_use]
    pub fn baseline_window(
        &self,
        tag: &str,
        last_n: usize,
        exclude_run_ids: &[String],
    ) -> Vec<RunIndexEntry> {
        let tag = tag.trim();
        let matching: Vec<&RunIndexEntry> = self
            .index
            .runs
            .iter()
            .filter(|r| r.tags.iter().any(|t| t == tag))
            .filter(|r| !exclude_run_ids.iter().any(|x| x == &r.run_id))
            .collect();
        let skip = matching.len().saturating_sub(last_n);
        matching.into_iter().skip(skip).cloned().collect()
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

    fn acquire_index_lock(&self) -> Result<std::fs::File, ReportError> {
        let lock_path = self.runs_dir.join(HISTORY_INDEX_LOCK_FILE);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        file.lock()?;
        Ok(file)
    }

    fn reload_index_from_disk(&mut self) -> Result<(), ReportError> {
        let index_path = self.runs_dir.join(HISTORY_INDEX_FILE);
        if !index_path.is_file() {
            return Ok(());
        }
        let contents = std::fs::read_to_string(&index_path)?;
        let parsed: HistoryIndex = serde_json::from_str(&contents)?;
        if parsed.schema_version != SCHEMA_VERSION {
            return Err(ReportError::UnsupportedSchemaVersion(parsed.schema_version));
        }
        self.index = parsed;
        self.sort_runs();
        Ok(())
    }

    fn persist_index(&self) -> Result<(), ReportError> {
        std::fs::create_dir_all(&self.runs_dir)?;
        let index_path = self.runs_dir.join(HISTORY_INDEX_FILE);
        let mut json = serde_json::to_string_pretty(&self.index)?;
        json.push('\n');
        atomic_write(&index_path, json.as_bytes())
    }
}

pub(crate) fn validate_run_id(run_id: &str) -> Result<(), ReportError> {
    if run_id.is_empty()
        || run_id != run_id.trim()
        || run_id.starts_with('.')
        || run_id.eq_ignore_ascii_case("history-index")
        || run_id.contains('/')
        || run_id.contains('\\')
        || run_id.contains("..")
        || run_id.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(ReportError::InvalidRunId(run_id.to_string()));
    }
    Ok(())
}

fn is_safe_entry_filename(file: &str) -> bool {
    !file.is_empty()
        && file == file.trim()
        && !file.starts_with('.')
        && !file.eq_ignore_ascii_case(HISTORY_INDEX_FILE)
        && !file.contains('/')
        && !file.contains('\\')
        && !file.contains("..")
        && !file.chars().any(|c| c == '\0' || c.is_control())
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
#[path = "store_tests.rs"]
mod tests;
