use thiserror::Error;

use crate::common::DEFAULT_MAX_OPERATIONS;

/// Errors returned by sandboxed Rhai hook compilation or execution.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RhaiHookError {
    #[error("failed to compile rhai hook: {0}")]
    Compile(String),
    #[error("rhai hook exceeded maximum operations cap ({limit})")]
    OperationsLimitExceeded { limit: u64 },
    #[error("rhai hook execution failed: {0}")]
    Runtime(String),
    #[error("invalid branch directive returned by rhai hook: {0}")]
    InvalidBranchResult(String),
    #[error("rhai scripting hooks are rejected in MCP mode")]
    McpSandboxRejected,
}

/// Resource and execution limits applied to the thread-local Rhai `Engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RhaiHookConfig {
    pub max_operations: u64,
    pub max_call_levels: usize,
    pub max_expr_depth: usize,
    pub max_function_expr_depth: usize,
    pub max_string_size: usize,
    pub max_array_size: usize,
    pub max_map_size: usize,
}

impl Default for RhaiHookConfig {
    fn default() -> Self {
        Self {
            max_operations: DEFAULT_MAX_OPERATIONS,
            max_call_levels: 16,
            max_expr_depth: 32,
            max_function_expr_depth: 32,
            max_string_size: 64 * 1024,
            max_array_size: 1024,
            max_map_size: 1024,
        }
    }
}

impl RhaiHookConfig {
    /// Create a configuration with a custom `max_operations` cap and default structural limits.
    pub fn with_max_operations(max_operations: u64) -> Self {
        Self {
            max_operations,
            ..Self::default()
        }
    }
}
