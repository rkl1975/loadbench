//! `loadbench run` subcommand.

mod args;
mod execute;
mod repeat;
mod report;

pub use args::RunArgs;
pub(crate) use args::validate_metrics_server_bind;
pub use execute::execute_run;
pub(crate) use execute::post_run_error_exit_code;
pub(crate) use report::{build_run_report_with_details, evaluate_baseline_diff};

#[cfg(test)]
#[path = "run_tests.rs"]
pub(crate) mod tests;
