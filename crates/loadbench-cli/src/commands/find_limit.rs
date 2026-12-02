//! `loadbench find-limit (#122)` subcommand handler (ADR-0013).
//!
//! Pre-wired stub: the owning M7 story replaces this module's contents.

use std::process::ExitCode;

use clap::Args;

/// Arguments for `loadbench find-limit`.
#[derive(Debug, Clone, Args)]
pub struct FindLimitArgs {}

/// Execute `loadbench find-limit`.
pub fn execute_find_limit(_args: &FindLimitArgs) -> ExitCode {
    eprintln!("error: `loadbench find-limit` is not implemented yet");
    ExitCode::from(3)
}
