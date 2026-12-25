//! MCP tool definitions, async `run_id` registry, and sandboxed tool handlers.

mod control;
mod diff;
mod dispatch;
mod find_limit;
mod registry;
mod replay;
mod run;
mod schemas;
mod validate;

pub use dispatch::dispatch_tool;
pub use registry::{RunRegistry, RunStatus};
pub use schemas::{all_tools, get_tool_by_name};

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
