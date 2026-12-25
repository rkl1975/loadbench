//! MCP tool definitions, async `run_id` registry, and sandboxed tool handlers.

mod handlers_analysis;
mod handlers_run;
mod registry;
mod schemas;

pub use handlers_run::dispatch_tool;
pub use registry::{RunRegistry, RunStatus};
pub use schemas::{all_tools, get_tool_by_name};

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
