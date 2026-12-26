//! Worker-side spec slicing, bundle fetching, scenario execution, runtime state, and session loop.

mod exec;
mod fetch_bundles;
mod runtime_state;
mod session;
mod slice;

#[cfg(test)]
pub(super) use exec::execute_worker_spec_run;
#[cfg(feature = "protocols")]
pub use fetch_bundles::resolve_spec_proto_bundle;
pub use fetch_bundles::{
    fetch_feeder_bundle, fetch_feeder_bundle_with_session, fetch_proto_bundle,
    fetch_proto_bundle_with_session, fetch_verified_feeder_bundle_with_session,
    fetch_verified_proto_bundle, fetch_verified_proto_bundle_with_limit,
    fetch_verified_proto_bundle_with_session, fetch_wasm_module_with_session,
};
pub use runtime_state::{ClientCertReloadState, WorkerRuntimeState};
#[cfg(test)]
pub(super) use session::join_run_task;
pub use session::{
    WorkerSessionOptions, run_worker_session, run_worker_session_with_options,
    run_worker_session_with_retry,
};
#[cfg(test)]
pub(super) use slice::clamp_optional_u64;
pub use slice::{apply_phase_allocations_to_worker_spec, apply_slice_to_worker_spec};
pub(super) use slice::{start_run_max_in_flight, start_run_max_rps};
