//! `LoadTest` finalizer cleanup, pool release, and resource deletion helpers.

use std::sync::Arc;

use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{DeleteParams, Patch, PatchParams, Preconditions};
use kube::runtime::controller::Action;
use kube::{Api, Resource, ResourceExt};

use super::FINALIZER;
use super::manifests::{coordinator_job_name, coordinator_service_name, lt_namespace, owner_ref};
use crate::context::Context;
use crate::crd::{LoadTest, LoadTestCluster};
use crate::error::Result;
use crate::naming::{has_controller_owner, loadtest_mtls_secret, loadtest_workers_job};
use crate::status::{is_terminal, stop_status_sync};
use crate::warm_pool::release_pool;

async fn delete_if_owned<K>(api: &Api<K>, name: &str, owner: &OwnerReference) -> Result<()>
where
    K: Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let Some(existing) = api.get_opt(name).await? else {
        return Ok(());
    };
    if !has_controller_owner(existing.meta(), owner) {
        return Ok(());
    }
    let mut params = DeleteParams::background();
    if let Some(uid) = existing.meta().uid.clone() {
        params.preconditions = Some(Preconditions {
            uid: Some(uid),
            resource_version: None,
        });
    }
    match api.delete(name, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409 | 412) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(super) async fn set_finalizers(
    api: &Api<LoadTest>,
    name: &str,
    finalizers: &[String],
) -> Result<()> {
    let patch = serde_json::json!({ "metadata": { "finalizers": finalizers } });
    api.patch(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(())
}

pub(super) fn status_key(ns: &str, name: &str) -> String {
    format!("{ns}/{name}")
}

/// Delete `{cluster}` coordinator Job/Service and release the pool iff `lt_name` still holds it.
///
/// Deleting the shared coordinator resources *before* `release_pool` prevents a queued
/// `LoadTest` from claiming the pool and hitting 409 / losing its coordinator to a late delete.
pub(super) async fn release_cluster_if_held(
    ctx: &Context,
    ns: &str,
    cluster: &str,
    lt_name: &str,
    lt: &LoadTest,
) -> Result<()> {
    let ltc_api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), ns);
    let Some(cur) = ltc_api.get_opt(cluster).await? else {
        return Ok(());
    };
    if cur
        .status
        .as_ref()
        .and_then(|s| s.active_load_test.as_deref())
        != Some(lt_name)
    {
        return Ok(());
    }
    let owner = owner_ref(lt)?;
    let jobs: Api<Job> = Api::namespaced(ctx.client.clone(), ns);
    let svcs: Api<Service> = Api::namespaced(ctx.client.clone(), ns);
    delete_if_owned(&jobs, &coordinator_job_name(lt), &owner).await?;
    delete_if_owned(&svcs, &coordinator_service_name(lt), &owner).await?;
    release_pool(ctx, ns, cluster, lt_name).await
}

pub(super) async fn cleanup(
    lt: &LoadTest,
    ctx: &Arc<Context>,
    api: &Api<LoadTest>,
) -> Result<Action> {
    let ns = lt_namespace(lt, ctx);
    let name = lt.name_any();
    if !lt.finalizers().iter().any(|f| f == FINALIZER) {
        return Ok(Action::await_change());
    }
    stop_status_sync(ctx, &status_key(&ns, &name)).await;
    let owner = owner_ref(lt)?;
    let jobs: Api<Job> = Api::namespaced(ctx.client.clone(), &ns);
    let svcs: Api<Service> = Api::namespaced(ctx.client.clone(), &ns);
    let secrets: Api<Secret> = Api::namespaced(ctx.client.clone(), &ns);
    if let Some(cluster) = &lt.spec.cluster_ref {
        let ltc_api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), &ns);
        let active = ltc_api
            .get_opt(cluster)
            .await?
            .and_then(|c| c.status)
            .and_then(|s| s.active_load_test);
        let terminal = lt.status.as_ref().is_some_and(|s| is_terminal(s.phase));
        // Delete shared coordinator resources before releasing only when owned by `lt` (checked
        // via `delete_if_owned` with UID preconditions so a concurrent pool claim cannot be hit).
        if active.as_deref() == Some(name.as_str()) || (!terminal && active.is_none()) {
            delete_if_owned(&jobs, &coordinator_job_name(lt), &owner).await?;
            delete_if_owned(&svcs, &coordinator_service_name(lt), &owner).await?;
        }
        if active.as_deref() == Some(name.as_str()) {
            release_pool(ctx, &ns, cluster, &name).await?;
        }
    } else {
        delete_if_owned(&jobs, &coordinator_job_name(lt), &owner).await?;
        delete_if_owned(&svcs, &coordinator_service_name(lt), &owner).await?;
        // The pool's Secret belongs to the LoadTestCluster and must survive the run.
        delete_if_owned(&jobs, &loadtest_workers_job(&name), &owner).await?;
        delete_if_owned(&secrets, &loadtest_mtls_secret(&name), &owner).await?;
    }
    let remaining: Vec<String> = lt
        .finalizers()
        .iter()
        .filter(|f| f.as_str() != FINALIZER)
        .cloned()
        .collect();
    set_finalizers(api, &name, &remaining).await?;
    Ok(Action::await_change())
}
