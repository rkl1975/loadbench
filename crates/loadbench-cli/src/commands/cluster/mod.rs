//! Distributed cluster CLI subcommands (`loadbench coordinator` and `loadbench worker`).

mod console;
mod coordinator;
mod coordinator_spec;
mod worker;

#[cfg(test)]
mod tests;

use std::process::ExitCode;

use loadbench_cluster::ClusterError;

pub use coordinator::{CoordinatorArgs, execute_coordinator};
pub use worker::{WorkerArgs, execute_worker};

pub(super) fn exit_code_for_cluster_error(err: &ClusterError) -> ExitCode {
    match err {
        ClusterError::PolicyViolation(_)
        | ClusterError::FeatureParityMismatch { .. }
        | ClusterError::Config(_)
        | ClusterError::TelemetryConfig(_)
        | ClusterError::InvalidEndpoint(_, _)
        | ClusterError::PlaintextTokenRejected(_)
        | ClusterError::PlaintextDisallowed(_)
        | ClusterError::MissingTlsCredentials
        | ClusterError::CaPinMismatch { .. }
        | ClusterError::InvalidToken(_)
        | ClusterError::Policy(_) => ExitCode::from(3),
        ClusterError::DataSync(ds) if ds.exit_code() == 3 => ExitCode::from(3),
        #[cfg(feature = "telemetry")]
        ClusterError::Telemetry(_) => ExitCode::from(3),
        ClusterError::Runner(
            loadbench_core::engine::RunnerError::Config(_)
            | loadbench_core::engine::RunnerError::Feeder(_),
        ) => ExitCode::from(3),
        #[cfg(feature = "scripting")]
        ClusterError::Runner(loadbench_core::engine::RunnerError::Scripting(_)) => {
            ExitCode::from(3)
        }
        #[cfg(feature = "wasm-hooks")]
        ClusterError::Runner(loadbench_core::engine::RunnerError::WasmHook(_)) => ExitCode::from(3),
        #[cfg(any(feature = "protocols", feature = "http3"))]
        ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(
            loadbench_core::protocols::ProtocolError::Proto(_)
            | loadbench_core::protocols::ProtocolError::Io(_),
        )) => ExitCode::from(3),
        _ => ExitCode::from(4),
    }
}
