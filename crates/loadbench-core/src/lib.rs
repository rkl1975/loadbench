//! Core load-testing engine, monotonic open-loop pacing, hyper transport, and safety policy.

pub const CRATE_NAME: &str = "loadbench-core";

pub mod config;
pub mod engine;
pub mod feeders;
pub mod importers;
pub mod metrics;
#[cfg(any(feature = "protocols", feature = "http3"))]
pub mod protocols;
pub mod safety;
pub mod schedule;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
pub use loadbench_scripting as scripting;
#[cfg(feature = "telemetry")]
pub mod telemetry;
pub mod thresholds;
pub mod transport;
