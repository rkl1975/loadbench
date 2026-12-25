//! `loadbench replay` subcommand handler (ADR-0013, #131/#132/#133).
//!
//! Replays a recorded HAR 1.2 / NDJSON access-log / OTLP JSON trace with its original
//! inter-arrival timing (scaled by `--speed`). Safe by default: mutating methods are skipped,
//! credentials are stripped, URLs are rebased onto `--target`, and every request passes the SSRF
//! policy. The run is described by either direct flags (`<LOG>` + `--target`) or a spec file with
//! `kind: replay` and a `replay:` block (`--spec`).

mod args;
mod execute;
mod report;

pub use args::ReplayArgs;
pub use execute::execute_replay;

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;
