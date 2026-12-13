//! `tonic` gRPC coordinator server and worker client with mandatory mTLS,
//! CA-pinned join tokens, `3x` heartbeat dead-man lease, and separate control RPCs.

mod coordinator_dispatch;
mod coordinator_state;
mod retry;
mod service;
#[cfg(feature = "telemetry")]
mod telemetry;
#[cfg(test)]
mod tests;
mod worker_exec;
mod worker_session;

use std::time::{SystemTime, UNIX_EPOCH};

pub use coordinator_state::{CoordinatorState, CoordinatorTlsConfig};
pub use retry::{
    ConnectRetryConfig, connect_coordinator_client, connect_coordinator_client_with_retry,
    is_transient_connect_error,
};
pub use service::{CoordinatorService, spawn_coordinator_server};
#[cfg(feature = "telemetry")]
pub use telemetry::{
    CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig, CoordinatorTelemetryHandle,
};
#[cfg(feature = "protocols")]
pub use worker_exec::resolve_spec_proto_bundle;
pub use worker_exec::{
    apply_phase_allocations_to_worker_spec, apply_slice_to_worker_spec, fetch_feeder_bundle,
    fetch_feeder_bundle_with_session, fetch_proto_bundle, fetch_proto_bundle_with_session,
    fetch_verified_proto_bundle, fetch_verified_proto_bundle_with_session,
    fetch_wasm_module_with_session,
};
pub use worker_session::{
    ClientCertReloadState, WorkerRuntimeState, WorkerSessionOptions, run_worker_session,
    run_worker_session_with_options, run_worker_session_with_retry,
};

pub(crate) fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
