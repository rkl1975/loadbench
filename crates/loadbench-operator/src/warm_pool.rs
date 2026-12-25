//! `LoadTestCluster` warm worker-pool reconciler and pool claim / release.
//!
//! Each `LoadTestCluster` owns one worker Deployment (`{ltc}-pool`). Workers run
//! `loadbench worker` and are reused across `LoadTest` runs; a pool is claimed by recording
//! the `LoadTest` name in `status.activeLoadTest` using optimistic concurrency
//! (`metadata.resourceVersion` in the status merge patch).

mod claim;
mod deployment;
mod reconcile;

pub use claim::{claim_pool, release_pool};
pub use deployment::{
    APP_NAME, LABEL_APP_COMPONENT, LABEL_APP_NAME, build_worker_deployment,
    pool_coordinator_service, pool_secret_name,
};
pub use reconcile::{error_policy, reconcile, run_controller};
