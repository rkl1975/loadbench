//! `loadbench replay (#130)` subcommand handler (ADR-0013).
//!
//! Pre-wired stub: the owning M7 story replaces this module's contents.

use std::process::ExitCode;

use clap::Args;

/// Arguments for `loadbench replay`.
#[derive(Debug, Clone, Args)]
pub struct ReplayArgs {}

/// Execute `loadbench replay`.
pub fn execute_replay(_args: &ReplayArgs) -> ExitCode {
    eprintln!("error: `loadbench replay` is not implemented yet");
    ExitCode::from(3)
}
