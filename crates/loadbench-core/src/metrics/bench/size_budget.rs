//! Binary-size budget specifications and enforcement helpers.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::BenchError;

/// Default binary-size budget for the slim `loadbench` binary (15 MiB).
pub const DEFAULT_SLIM_BINARY_BUDGET_BYTES: u64 = 15 * 1024 * 1024;

/// Default binary-size budget for the full-featured `loadbench` binary (35 MiB).
pub const DEFAULT_FULL_BINARY_BUDGET_BYTES: u64 = 35 * 1024 * 1024;

/// Binary-size budget specification for a compiled artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySizeBudget {
    pub name: String,
    pub max_bytes: u64,
}

impl BinarySizeBudget {
    /// Construct a new [`BinarySizeBudget`].
    #[must_use]
    pub fn new(name: impl Into<String>, max_bytes: u64) -> Self {
        Self {
            name: name.into(),
            max_bytes,
        }
    }

    /// Default budget for the slim `loadbench` binary.
    #[must_use]
    pub fn slim() -> Self {
        Self::new("loadbench-slim", DEFAULT_SLIM_BINARY_BUDGET_BYTES)
    }

    /// Default budget for the full-featured `loadbench` binary.
    #[must_use]
    pub fn full() -> Self {
        Self::new("loadbench-full", DEFAULT_FULL_BINARY_BUDGET_BYTES)
    }
}

/// Result of checking a binary file against a [`BinarySizeBudget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySizeCheck {
    pub name: String,
    pub path: PathBuf,
    pub actual_bytes: u64,
    pub max_bytes: u64,
    pub within_budget: bool,
}

/// Check the size of `path` against `budget` without failing if over budget.
pub fn check_binary_size_budget(
    path: &Path,
    budget: &BinarySizeBudget,
) -> Result<BinarySizeCheck, BenchError> {
    let meta = std::fs::metadata(path)?;
    let actual_bytes = meta.len();
    Ok(BinarySizeCheck {
        name: budget.name.clone(),
        path: path.to_path_buf(),
        actual_bytes,
        max_bytes: budget.max_bytes,
        within_budget: actual_bytes <= budget.max_bytes,
    })
}

/// Check the size of `path` against `budget`, returning [`BenchError::BinarySizeBudgetExceeded`] if exceeded.
pub fn enforce_binary_size_budget(
    path: &Path,
    budget: &BinarySizeBudget,
) -> Result<BinarySizeCheck, BenchError> {
    let check = check_binary_size_budget(path, budget)?;
    if !check.within_budget {
        return Err(BenchError::BinarySizeBudgetExceeded {
            name: check.name,
            path: check.path,
            actual_bytes: check.actual_bytes,
            max_bytes: check.max_bytes,
        });
    }
    Ok(check)
}
