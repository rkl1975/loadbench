//! `loadbench compare (#126)` subcommand handler (ADR-0013).
//!
//! Pre-wired stub: the owning M7 story replaces this module's contents.

use std::process::ExitCode;

use clap::Args;

/// Arguments for `loadbench compare`.
#[derive(Debug, Clone, Args)]
pub struct CompareArgs {}

/// Execute `loadbench compare`.
pub fn execute_compare(_args: &CompareArgs) -> ExitCode {
    eprintln!("error: `loadbench compare` is not implemented yet");
    ExitCode::from(3)
}
