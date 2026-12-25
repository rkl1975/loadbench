//! Automated loopback throughput, p99 timer-lag, RSS memory, and binary-size benchmark suite.

mod loopback;
mod rss;
mod size_budget;

use std::path::PathBuf;

use thiserror::Error;

use crate::transport::TransportError;

pub use loopback::{BenchmarkConfig, BenchmarkResult, run_loopback_benchmark};
pub use rss::{parse_proc_statm_rss_bytes, parse_ps_rss_kib, read_process_rss_bytes};
pub use size_budget::{
    BinarySizeBudget, BinarySizeCheck, DEFAULT_FULL_BINARY_BUDGET_BYTES,
    DEFAULT_SLIM_BINARY_BUDGET_BYTES, check_binary_size_budget, enforce_binary_size_budget,
};

/// Errors returned by the benchmark harness, RSS reader, or binary-size checker.
#[derive(Debug, Error)]
pub enum BenchError {
    #[error("invalid benchmark configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to read process RSS: {0}")]
    RssUnavailable(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("histogram error: {0}")]
    Histogram(String),
    #[error(
        "binary '{name}' at {path} is {actual_bytes} bytes, exceeding budget of {max_bytes} bytes"
    )]
    BinarySizeBudgetExceeded {
        name: String,
        path: PathBuf,
        actual_bytes: u64,
        max_bytes: u64,
    },
}

#[cfg(test)]
#[path = "bench_tests.rs"]
mod tests;
