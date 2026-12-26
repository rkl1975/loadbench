//! `LoadTestCluster` controller loop, reconcile logic, and error policy.

use std::sync::Arc;

use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Api, Resource, ResourceExt};

use super::deployment::{build_worker_deployment, pool_coordinator_service, pool_secret_name};
use crate::context::Context;
use crate::crd::{ClusterPhase, LoadTestCluster};
use crate::error::{OperatorError, Result};
use crate::image_policy::resolve_spec_image;
use crate::naming::{FIELD_MANAGER, cluster_pool_deployment, coordinator_dns};

/// Run the `LoadTestCluster` controller until shutdown.
pub async fn run_controller(ctx: Arc<Context>) {
    let clusters: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), &ctx.namespace);
    let deployments: Api<Deployment> = Api::namespaced(ctx.client.clone(), &ctx.namespace);
    Controller::new(clusters, watcher::Config::default())
        .owns(deployments, watcher::Config::default())
        .run(reconcile, error_policy, ctx)
        .for_each(|res| async move {
            if let Err(e) = res {
                eprintln!("loadtestcluster reconcile error: {e}");
            }
        })
        .await;
}

fn phase_for(ready: u32, pool_size: u32, busy: bool) -> ClusterPhase {
    if busy {
        ClusterPhase::Busy
    } else if pool_size > 0 && ready >= pool_size {
        ClusterPhase::Ready
    } else if ready > 0 {
        ClusterPhase::Degraded
    } else {
        ClusterPhase::Pending
    }
}

/// Reconcile one `LoadTestCluster`: apply the pool Deployment and mirror readiness to status.
pub async fn reconcile(ltc: Arc<LoadTestCluster>, ctx: Arc<Context>) -> Result<Action> {
    if !*ctx.is_leader.borrow() {
        return Ok(Action::requeue(ctx.config.requeue_interval));
    }
    let ns = ltc.namespace().unwrap_or_else(|| ctx.namespace.clone());
    let name = ltc.name_any();
    let ltc_api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), &ns);
    if let Err(err) = resolve_spec_image(
        ltc.spec.image.as_deref(),
        &ctx.config.default_image,
        &ctx.config.allowed_image_digests,
    ) {
        // ClusterPhase has no Failed variant: mark the pool Degraded, keep any existing pods
        // untouched, and wait for a corrected spec instead of continuously requeueing.
        let msg = err.to_string();
        let ready = ltc.status.as_ref().map_or(0, |s| s.ready_replicas);
        let already_reported = ltc.status.as_ref().is_some_and(|s| {
            s.phase == ClusterPhase::Degraded
                && s.observed_generation == ltc.metadata.generation
                && s.message.as_deref() == Some(msg.as_str())
        });
        if !already_reported {
            let patch = serde_json::json!({ "status": {
                "phase": ClusterPhase::Degraded,
                "observedGeneration": ltc.metadata.generation,
                "readyReplicas": ready,
                "message": msg,
            }});
            ltc_api
                .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
                .await?;
        }
        return Err(err);
    }
    let deployment = build_worker_deployment(&ltc, &ctx)?;
    // One CA per pool: coordinator cert SANs cover the pool coordinator Service.
    let svc = pool_coordinator_service(&name);
    let sans = vec![
        svc.clone(),
        format!("{svc}.{ns}"),
        coordinator_dns(&svc, &ns),
    ];
    if let Some(owner) = ltc.controller_owner_ref(&())
        && let Err(err) = crate::secrets::ensure_mtls_secret(
            &ctx.client,
            &ns,
            &pool_secret_name(&name),
            owner,
            &sans,
        )
        .await
    {
        if matches!(err, OperatorError::InvalidSpec(_)) {
            let msg = err.to_string();
            let ready = ltc.status.as_ref().map_or(0, |s| s.ready_replicas);
            let patch = serde_json::json!({ "status": {
                "phase": ClusterPhase::Degraded,
                "observedGeneration": ltc.metadata.generation,
                "readyReplicas": ready,
                "message": msg,
            }});
            ltc_api
                .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
                .await?;
            return Err(err);
        }
        if matches!(err, OperatorError::Policy(_)) {
            return Ok(Action::requeue(ctx.config.requeue_interval));
        }
        return Err(err);
    }
    let dep_api: Api<Deployment> = Api::namespaced(ctx.client.clone(), &ns);
    let applied = dep_api
        .patch(
            &cluster_pool_deployment(&name),
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&deployment),
        )
        .await?;
    let ready = applied
        .status
        .as_ref()
        .and_then(|s| s.ready_replicas)
        .and_then(|r| u32::try_from(r).ok())
        .unwrap_or(0);
    let busy = ltc
        .status
        .as_ref()
        .is_some_and(|s| s.active_load_test.is_some());
    let phase = phase_for(ready, ltc.spec.pool_size, busy);
    // Partial merge patch: never touches activeLoadTest / runsCompleted.
    let patch = serde_json::json!({ "status": {
        "phase": phase,
        "observedGeneration": ltc.metadata.generation,
        "readyReplicas": ready,
        "message": serde_json::Value::Null,
    }});
    ltc_api
        .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(Action::requeue(ctx.config.requeue_interval))
}

/// Requeue policy on reconcile errors. Static invalid specs wait for a watch event instead of
/// requeueing forever; transient API, certificate, and serialization errors still requeue.
#[must_use]
pub fn error_policy(ltc: Arc<LoadTestCluster>, err: &OperatorError, ctx: Arc<Context>) -> Action {
    let _ = ltc;
    if matches!(err, OperatorError::InvalidSpec(_)) {
        Action::await_change()
    } else {
        Action::requeue(ctx.config.requeue_interval)
    }
}
