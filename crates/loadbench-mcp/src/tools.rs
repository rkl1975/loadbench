//! MCP tool definitions, async `run_id` registry, and sandboxed tool handlers.

mod handlers_analysis;
mod handlers_run;
mod registry;
mod schemas;

pub use handlers_run::dispatch_tool;
pub use registry::{RunRegistry, RunStatus};
pub use schemas::{all_tools, get_tool_by_name};

#[cfg(test)]
use handlers_analysis::{run_entry_to_report, scrub_error_counts};
#[cfg(test)]
use handlers_run::{handle_get_live_metrics, handle_scale_load, handle_stop_test};
#[cfg(test)]
use registry::{RunEntry, evict_terminal_entries, spawn_run_supervisor};
#[cfg(test)]
use schemas::{RunIdParams, ScaleLoadParams, StopTestParams, ToolName};

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
