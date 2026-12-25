//! Runner error types and core execution limits.

use thiserror::Error;

use crate::config::ConfigError;
use crate::engine::lifecycle::LifecycleError;
use crate::feeders::FeederError;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::ProtocolError;
#[cfg(feature = "scripting")]
use crate::scripting::RhaiHookError;
#[cfg(feature = "wasm-hooks")]
use crate::scripting::WasmHookError;
#[cfg(feature = "telemetry")]
use crate::telemetry::TelemetryError;
use crate::transport::TransportError;

/// Default minimum samples before `safety.abort_on` can trip.
pub const DEFAULT_ABORT_ON_MIN_SAMPLES: u64 = 20;

/// Maximum dynamic `JumpToStep` transitions permitted within a single VU iteration.
pub const MAX_STEP_JUMPS_PER_ITERATION: usize = 64;

/// Errors raised while constructing or executing [`ScenarioRunner`](super::super::ScenarioRunner).
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    #[error(transparent)]
    Feeder(#[from] FeederError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[cfg(any(feature = "protocols", feature = "http3"))]
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[cfg(feature = "telemetry")]
    #[error(transparent)]
    Telemetry(#[from] TelemetryError),
    #[cfg(feature = "scripting")]
    #[error(transparent)]
    Scripting(#[from] RhaiHookError),
    /// WASM hook compile / load / sandbox error (never contains module bytes).
    #[cfg(feature = "wasm-hooks")]
    #[error(transparent)]
    WasmHook(#[from] WasmHookError),
    /// `auth.aws_sigv4` / `auth.mtls_client_rotation` setup failed.
    #[error(transparent)]
    TransportAuth(#[from] crate::transport::TransportAuthError),
    #[error("scenario list must not be empty")]
    EmptyScenarios,
    #[error("histogram initialization error: {0}")]
    Histogram(String),
}
