//! `LoadTestCluster` warm worker-pool reconciler and pool claim / release.

use std::sync::Arc;

use k8s_openapi::api::apps::v1::Deployment;
use kube::runtime::controller::Action;

use crate::context::Context;
use crate::crd::LoadTestCluster;
use crate::error::{OperatorError, Result};

/// Run the `LoadTestCluster` controller until shutdown.
pub async fn run_controller(ctx: Arc<Context>) {
    let _ = ctx;
    todo!("M8 B6: warm_pool::run_controller")
}

/// Reconcile one `LoadTestCluster`.
pub async fn reconcile(ltc: Arc<LoadTestCluster>, ctx: Arc<Context>) -> Result<Action> {
    let _ = (ltc, ctx);
    todo!("M8 B6: warm_pool::reconcile")
}

/// Requeue policy on reconcile errors.
#[must_use]
pub fn error_policy(ltc: Arc<LoadTestCluster>, err: &OperatorError, ctx: Arc<Context>) -> Action {
    let _ = (ltc, err);
    Action::requeue(ctx.config.requeue_interval)
}

/// Build the warm worker-pool Deployment for `ltc`.
pub fn build_worker_deployment(ltc: &LoadTestCluster, ctx: &Context) -> Result<Deployment> {
    let _ = (ltc, ctx);
    todo!("M8 B6: build_worker_deployment")
}

/// Claim pool `cluster` in `ns` for `LoadTest` `lt`. Returns `false` if already busy.
// M8 stub: always grants the claim until B6 implements status-based claiming.
pub async fn claim_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<bool> {
    let _ = (ctx, ns, cluster, lt);
    Ok(true)
}

/// Release pool `cluster` after `LoadTest` `lt` finished.
// M8 stub: no-op until B6.
pub async fn release_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<()> {
    let _ = (ctx, ns, cluster, lt);
    Ok(())
}
