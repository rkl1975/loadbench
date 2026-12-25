//! Pure-Rust persistent run-history store backed by an atomic JSON index
//! (`history-index.json`) and individual `RunReport` JSON files.

mod fs_store;
mod types;

pub use fs_store::RunHistoryStore;
#[cfg(test)]
pub(crate) use fs_store::validate_run_id;
pub use types::{HISTORY_INDEX_FILE, HistoryIndex, RunIndexEntry, TrendPoint, TrendQuery};

#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::Ordering;

#[cfg(test)]
use loadbench_core::safety::Redactor;

#[cfg(test)]
use crate::{ReportError, RunReport, SCHEMA_VERSION};
#[cfg(test)]
use fs_store::TMP_COUNTER;

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
