//! `LoadTest` reconciler: mTLS Secret, coordinator Job + Service, worker Job, finalizer.

use std::sync::Arc;

use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::Service;
use kube::runtime::controller::Action;
use loadbench_core::safety::OperatorPolicy;

use crate::context::Context;
use crate::crd::LoadTest;
use crate::error::{OperatorError, Result};

// M8 stub: B4 drives the `kube::runtime::Controller` stream with `futures_util::StreamExt`.
use futures_util as _;

/// Finalizer guarding Job / Secret / status-task cleanup.
pub const FINALIZER: &str = "loadbench.dev/cleanup";

/// Run the `LoadTest` controller until shutdown.
pub async fn run_controller(ctx: Arc<Context>) {
    let _ = ctx;
    todo!("M8 B4: reconcile_loadtest::run_controller")
}

/// Reconcile one `LoadTest`.
pub async fn reconcile(lt: Arc<LoadTest>, ctx: Arc<Context>) -> Result<Action> {
    let _ = (lt, ctx);
    todo!("M8 B4: reconcile_loadtest::reconcile")
}

/// Requeue policy on reconcile errors.
#[must_use]
pub fn error_policy(lt: Arc<LoadTest>, err: &OperatorError, ctx: Arc<Context>) -> Action {
    let _ = (lt, err);
    Action::requeue(ctx.config.requeue_interval)
}

/// Build the coordinator Job for `lt`.
pub fn build_coordinator_job(lt: &LoadTest, ctx: &Context, policy: &OperatorPolicy) -> Result<Job> {
    let _ = (lt, ctx, policy);
    todo!("M8 B4: build_coordinator_job")
}

/// Build the worker Job (`spec.workers` parallel pods) for `lt`.
pub fn build_worker_job(lt: &LoadTest, ctx: &Context, policy: &OperatorPolicy) -> Result<Job> {
    let _ = (lt, ctx, policy);
    todo!("M8 B4: build_worker_job")
}

/// Build the coordinator ClusterIP Service for `lt`.
pub fn build_coordinator_service(
    lt: &LoadTest,
    ctx: &Context,
    policy: &OperatorPolicy,
) -> Result<Service> {
    let _ = (lt, ctx, policy);
    todo!("M8 B4: build_coordinator_service")
}
