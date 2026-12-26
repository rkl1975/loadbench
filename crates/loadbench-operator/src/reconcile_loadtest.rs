//! `LoadTest` reconciler: mTLS Secret, coordinator Job + Service, worker Job, finalizer.

mod cleanup;
mod job_status;
mod manifests;
mod reconcile;

/// Finalizer guarding Job / Secret / status-task cleanup.
pub const FINALIZER: &str = "loadbench.dev/cleanup";

/// Mount path of the per-run TLS material.
pub const TLS_MOUNT: &str = "/etc/loadbench/tls";
/// Mount path of the spec ConfigMap (coordinator only).
pub const SPEC_MOUNT: &str = "/etc/loadbench/spec";
/// Mount path of the operator policy ConfigMap.
pub const POLICY_MOUNT: &str = "/etc/loadbench/policy";
/// Mount path of projected scenario assets (coordinator only, ADR-0022).
pub use crate::assets::ASSETS_MOUNT;
/// Default ConfigMap key holding the spec YAML.
pub const DEFAULT_SPEC_KEY: &str = "loadbench.yaml";
/// Default heartbeat interval in seconds.
pub const DEFAULT_HEARTBEAT_SECONDS: u32 = 5;
/// Env var carrying the join token (never passed on argv).
pub const JOIN_TOKEN_ENV: &str = "LOADBENCH_JOIN_TOKEN";

pub use job_status::coordinator_job_run_id;
pub use manifests::{
    build_coordinator_job, build_coordinator_service, build_policy_configmap, build_worker_job,
    loadtest_policy_configmap, loadtest_run_id,
};
pub use reconcile::{error_policy, reconcile, run_controller};
