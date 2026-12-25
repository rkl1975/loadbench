//! Telemetry export (`prometheus_remote_write`, `otlp`) and live `/metrics`
//! server orchestration for [`ScenarioRunner`](super::ScenarioRunner), paired
//! with a zero-sized no-op stub when the `telemetry` feature is disabled.

#[cfg(feature = "telemetry")]
mod active;
#[cfg(not(feature = "telemetry"))]
mod stub;

#[cfg(feature = "telemetry")]
pub(super) use active::{TelemetryRuntime, compile_telemetry_runtime, start_telemetry_run};
#[cfg(not(feature = "telemetry"))]
pub(super) use stub::{TelemetryRuntime, compile_telemetry_runtime, start_telemetry_run};

#[cfg(all(test, not(feature = "telemetry")))]
#[path = "telemetry_tests.rs"]
mod tests;
