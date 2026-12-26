//! `LoadTest` controller loop, apply flow, and reconcile error policy.

use std::sync::Arc;

use futures_util::StreamExt;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ConfigMap, Service};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use k8s_openapi::jiff::Timestamp;
use kube::api::PostParams;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Api, Resource, ResourceExt};

use super::FINALIZER;
use super::cleanup::{cleanup, release_cluster_if_held, set_finalizers, status_key};
use super::job_status::{
    coordinator_job_run_id, job_belongs_to_other_or_terminating, job_complete_message,
    job_condition_true, job_failure_message,
};
use super::manifests::{
    build_coordinator_job, build_coordinator_service, build_policy_configmap, build_worker_job,
    check_spec, coordinator_job_name, coordinator_service_name, image, loadtest_run_id,
    lt_namespace, owner_ref,
};
use crate::assets::{validate_asset_refs, verify_asset_refs_exist};
use crate::context::{
    Context, patch_loadtest_status_fields_with_rv, patch_loadtest_status_with_rv,
};
use crate::crd::{LoadTest, LoadTestPhase};
use crate::error::{OperatorError, Result};
use crate::naming::{
    COORDINATOR_PORT, coordinator_dns, has_controller_owner, loadtest_mtls_secret,
    loadtest_workers_job,
};
use crate::policy::{effective_policy_for, load_operator_policy, validate_loadtest};
use crate::secrets::ensure_mtls_secret;
use crate::status::{
    apply_phase_transition, ensure_status_sync, is_terminal, stop_all_status_sync, stop_status_sync,
};
use crate::warm_pool::claim_pool;

/// Run the `LoadTest` controller until shutdown.
pub async fn run_controller(ctx: Arc<Context>) {
    let client = ctx.client.clone();
    let loadtests: Api<LoadTest> = Api::namespaced(client.clone(), &ctx.namespace);
    let jobs: Api<Job> = Api::namespaced(client, &ctx.namespace);
    Controller::new(loadtests, watcher::Config::default())
        .owns(jobs, watcher::Config::default())
        .run(reconcile, error_policy, ctx)
        .for_each(|res| async move {
            if let Err(e) = res {
                eprintln!("loadtest reconcile error: {e}");
            }
        })
        .await;
}

/// Create `obj` unless it already exists (409 is success): Job templates are immutable and the
/// mTLS PKI must never rotate under a live run. Returns `true` if created, `false` on 409.
async fn create_if_missing<K>(api: &Api<K>, obj: &K) -> Result<bool>
where
    K: Resource + Clone + serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
{
    match api.create(&PostParams::default(), obj).await {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(e)) if e.code == 409 => Ok(false),
        Err(e) => Err(e.into()),
    }
}

async fn fail_loadtest(
    lt: &LoadTest,
    ctx: &Arc<Context>,
    api: &Api<LoadTest>,
    reason: &str,
    msg: String,
) -> Result<Action> {
    let ns = lt_namespace(lt, ctx);
    let name = lt.name_any();
    let current_rv = lt.metadata.resource_version.as_deref();
    let current_phase = lt.status.as_ref().map(|s| s.phase);
    let mut status = lt.status.clone().unwrap_or_default();
    status.observed_generation = lt.metadata.generation;
    status.message = Some(msg.clone());
    apply_phase_transition(
        &mut status,
        LoadTestPhase::Failed,
        reason,
        &msg,
        Timestamp::now(),
    );
    let _ = patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase).await?;
    stop_status_sync(ctx, &status_key(&ns, &name)).await;
    if let Some(cluster) = &lt.spec.cluster_ref {
        release_cluster_if_held(ctx, &ns, cluster, &name, lt).await?;
    }
    Ok(Action::await_change())
}

async fn apply(lt: &LoadTest, ctx: &Arc<Context>, api: &Api<LoadTest>) -> Result<Action> {
    let ns = lt_namespace(lt, ctx);
    let name = lt.name_any();
    let requeue = Action::requeue(ctx.config.requeue_interval);

    if !lt.finalizers().iter().any(|f| f == FINALIZER) {
        let mut fin: Vec<String> = lt.finalizers().to_vec();
        fin.push(FINALIZER.to_string());
        set_finalizers(api, &name, &fin).await?;
    }

    if lt.status.as_ref().is_some_and(|s| is_terminal(s.phase)) {
        stop_status_sync(ctx, &status_key(&ns, &name)).await;
        if let Some(cluster) = &lt.spec.cluster_ref {
            release_cluster_if_held(ctx, &ns, cluster, &name, lt).await?;
        }
        return Ok(Action::await_change());
    }

    let current_rv = lt.metadata.resource_version.as_deref();
    let current_phase = lt.status.as_ref().map(|s| s.phase);

    // `policyConfigMapRef` can only narrow the operator policy (strict intersection).
    let narrowing = match &lt.spec.policy_config_map_ref {
        Some(cm) => match load_operator_policy(&ctx.client, &ns, cm).await {
            Ok(p) => Some(p),
            Err(e) => {
                return fail_loadtest(
                    lt,
                    ctx,
                    api,
                    "PolicyConfigMapError",
                    format!("policyConfigMapRef: {e}"),
                )
                .await;
            }
        },
        None => None,
    };
    let policy = effective_policy_for(&ctx.operator_policy, narrowing.as_ref());
    if let Err(e) = check_spec(lt)
        .and_then(|()| image(lt, ctx).map(|_| ()))
        .and_then(|()| validate_loadtest(lt, &policy))
    {
        return fail_loadtest(lt, ctx, api, "InvalidSpec", e.to_string()).await;
    }

    let validated_assets = match validate_asset_refs(&lt.spec.asset_refs) {
        Ok(assets) => assets,
        Err(e) => return fail_loadtest(lt, ctx, api, "InvalidAssetRefs", e.to_string()).await,
    };
    if current_phase.unwrap_or_default() == LoadTestPhase::Pending && !validated_assets.is_empty() {
        match verify_asset_refs_exist(
            &ctx.client,
            &ns,
            &validated_assets,
            &ctx.config.policy_configmap,
        )
        .await
        {
            Ok(()) => {}
            Err(OperatorError::InvalidSpec(msg)) => {
                return fail_loadtest(lt, ctx, api, "MissingAssetRef", msg).await;
            }
            Err(err) => return Err(err),
        }
    }

    let owner = owner_ref(lt)?;

    // With `clusterRef` the pool owns the CA / Secret (created by the pool reconciler), so no
    // per-run Secret is made: the coordinator must present a cert the pool workers trust.
    if lt.spec.cluster_ref.is_none() {
        let svc_name = coordinator_service_name(lt);
        let sans = vec![
            svc_name.clone(),
            format!("{svc_name}.{ns}"),
            coordinator_dns(&svc_name, &ns),
            format!("{}.cluster.local", coordinator_dns(&svc_name, &ns)),
        ];
        if let Err(err) = ensure_mtls_secret(
            &ctx.client,
            &ns,
            &loadtest_mtls_secret(&name),
            owner.clone(),
            &sans,
        )
        .await
        {
            return match err {
                OperatorError::InvalidSpec(msg) => {
                    fail_loadtest(lt, ctx, api, "MtlsSecretConflict", msg).await
                }
                OperatorError::Policy(_) => Ok(requeue),
                other => Err(other),
            };
        }
    }

    if let Some(cluster) = &lt.spec.cluster_ref
        && !claim_pool(ctx, &ns, cluster, &name).await?
    {
        let mut status = lt.status.clone().unwrap_or_default();
        status.observed_generation = lt.metadata.generation;
        let msg = format!("waiting for pool '{cluster}' to become free");
        status.message = Some(msg.clone());
        apply_phase_transition(
            &mut status,
            LoadTestPhase::Pending,
            "WaitingForPool",
            &msg,
            Timestamp::now(),
        );
        let _ =
            patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase).await?;
        return Ok(requeue);
    }

    if lt.spec.policy_config_map_ref.is_some() {
        let cms: Api<ConfigMap> = Api::namespaced(ctx.client.clone(), &ns);
        let expected_cm = build_policy_configmap(lt, ctx, &policy)?;
        if !create_if_missing(&cms, &expected_cm).await? {
            let cm_name = expected_cm.name_any();
            let Some(existing) = cms.get_opt(&cm_name).await? else {
                return Ok(requeue);
            };
            if existing.metadata.deletion_timestamp.is_some() {
                return Ok(requeue);
            }
            let expected_yaml = expected_cm
                .data
                .as_ref()
                .and_then(|d| d.get(crate::policy::POLICY_CONFIGMAP_KEY));
            let actual_yaml = existing
                .data
                .as_ref()
                .and_then(|d| d.get(crate::policy::POLICY_CONFIGMAP_KEY));
            if !has_controller_owner(&existing.metadata, &owner)
                || existing.immutable != Some(true)
                || actual_yaml != expected_yaml
            {
                return fail_loadtest(
                    lt,
                    ctx,
                    api,
                    "PolicyConfigMapConflict",
                    format!(
                        "policy ConfigMap '{cm_name}' already exists and does not match the \
                         expected immutable ConfigMap owned by LoadTest '{name}'"
                    ),
                )
                .await;
            }
        }
    }
    let svcs: Api<Service> = Api::namespaced(ctx.client.clone(), &ns);
    let jobs: Api<Job> = Api::namespaced(ctx.client.clone(), &ns);
    let expected_svc = build_coordinator_service(lt, ctx, &policy)?;
    if !create_if_missing(&svcs, &expected_svc).await? {
        let svc_name = expected_svc.name_any();
        let Some(existing) = svcs.get_opt(&svc_name).await? else {
            return Ok(requeue);
        };
        if existing.metadata.deletion_timestamp.is_some() {
            return Ok(requeue);
        }
        if !has_controller_owner(&existing.metadata, &owner) {
            let owned_by_other_lt =
                existing
                    .metadata
                    .owner_references
                    .as_deref()
                    .is_some_and(|refs| {
                        refs.iter().any(|r| {
                            r.controller == Some(true)
                                && r.api_version == "loadbench.dev/v1alpha1"
                                && r.kind == "LoadTest"
                        })
                    });
            if lt.spec.cluster_ref.is_some() && owned_by_other_lt {
                return Ok(requeue);
            }
            return fail_loadtest(
                lt,
                ctx,
                api,
                "CoordinatorServiceConflict",
                format!(
                    "coordinator Service '{svc_name}' already exists and is not owned by \
                     LoadTest '{name}'"
                ),
            )
            .await;
        }
        let expected_spec = expected_svc.spec.as_ref();
        let actual_spec = existing.spec.as_ref();
        let ports_match = actual_spec
            .and_then(|s| s.ports.as_deref())
            .is_some_and(|ports| {
                matches!(
                    ports,
                    [port]
                        if port.port == COORDINATOR_PORT
                            && matches!(
                                port.target_port,
                                None | Some(IntOrString::Int(COORDINATOR_PORT))
                            )
                            && matches!(port.protocol.as_deref(), None | Some("TCP"))
                )
            });
        if actual_spec.and_then(|s| s.cluster_ip.as_deref()) != Some("None")
            || actual_spec.and_then(|s| s.selector.as_ref())
                != expected_spec.and_then(|s| s.selector.as_ref())
            || !ports_match
        {
            return fail_loadtest(
                lt,
                ctx,
                api,
                "CoordinatorServiceConflict",
                format!(
                    "coordinator Service '{svc_name}' spec does not match expected headless \
                     Service selector and port for LoadTest '{name}'"
                ),
            )
            .await;
        }
    }
    let coord_job = build_coordinator_job(lt, ctx, &policy)?;
    let mut existing_coord_job: Option<Job> = None;
    let resolved_run_id = if create_if_missing(&jobs, &coord_job).await? {
        loadtest_run_id(lt)
    } else {
        let Some(existing) = jobs.get_opt(&coordinator_job_name(lt)).await? else {
            return Ok(requeue);
        };
        if job_belongs_to_other_or_terminating(lt, &existing) {
            return Ok(requeue);
        }
        let run_id = coordinator_job_run_id(&existing).unwrap_or_else(|| loadtest_run_id(lt));
        existing_coord_job = Some(existing);
        run_id
    };
    let mut existing_worker_job: Option<Job> = None;
    if lt.spec.cluster_ref.is_none()
        && !create_if_missing(&jobs, &build_worker_job(lt, ctx, &policy)?).await?
        && let Some(existing) = jobs.get_opt(&loadtest_workers_job(&name)).await?
        && !job_belongs_to_other_or_terminating(lt, &existing)
    {
        existing_worker_job = Some(existing);
    }

    let terminal_from_jobs = if let Some(cond) = existing_coord_job
        .as_ref()
        .and_then(|j| job_condition_true(j, "Failed"))
    {
        Some((
            LoadTestPhase::Failed,
            "CoordinatorJobFailed",
            job_failure_message("coordinator", cond),
        ))
    } else if let Some(cond) = existing_worker_job
        .as_ref()
        .and_then(|j| job_condition_true(j, "Failed"))
    {
        Some((
            LoadTestPhase::Failed,
            "WorkerJobFailed",
            job_failure_message("worker", cond),
        ))
    } else {
        existing_coord_job
            .as_ref()
            .and_then(|j| job_condition_true(j, "Complete"))
            .map(|cond| {
                (
                    LoadTestPhase::Succeeded,
                    "CoordinatorJobComplete",
                    job_complete_message(cond),
                )
            })
    };

    if let Some((target_phase, reason, msg)) = terminal_from_jobs {
        let mut status = lt.status.clone().unwrap_or_default();
        status.observed_generation = lt.metadata.generation;
        status.run_id.get_or_insert_with(|| resolved_run_id.clone());
        status.message = Some(msg.clone());
        apply_phase_transition(&mut status, target_phase, reason, &msg, Timestamp::now());
        let _ =
            patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase).await?;
        stop_status_sync(ctx, &status_key(&ns, &name)).await;
        if let Some(cluster) = &lt.spec.cluster_ref {
            release_cluster_if_held(ctx, &ns, cluster, &name, lt).await?;
        }
        return Ok(Action::await_change());
    }

    let phase = lt.status.as_ref().map(|s| s.phase).unwrap_or_default();
    if phase == LoadTestPhase::Pending {
        let mut status = lt.status.clone().unwrap_or_default();
        status.observed_generation = lt.metadata.generation;
        status.run_id = Some(resolved_run_id.clone());
        status.message = None;
        apply_phase_transition(
            &mut status,
            LoadTestPhase::Provisioning,
            "Provisioning",
            "coordinator and workers created",
            Timestamp::now(),
        );
        let _ =
            patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase).await?;
    } else if lt.status.as_ref().and_then(|s| s.run_id.as_deref()) != Some(resolved_run_id.as_str())
    {
        stop_status_sync(ctx, &status_key(&ns, &name)).await;
        let mut status_patch = serde_json::Map::new();
        if let Some(generation) = lt.metadata.generation {
            status_patch.insert(
                "observedGeneration".to_string(),
                serde_json::json!(generation),
            );
        }
        status_patch.insert("runId".to_string(), serde_json::json!(resolved_run_id));
        let _ = patch_loadtest_status_fields_with_rv(
            api,
            &name,
            serde_json::Value::Object(status_patch),
            current_rv,
            current_phase,
        )
        .await?;
    }

    ensure_status_sync(ctx, lt).await?;
    Ok(requeue)
}

/// Reconcile one `LoadTest`.
pub async fn reconcile(lt: Arc<LoadTest>, ctx: Arc<Context>) -> Result<Action> {
    if !*ctx.is_leader.borrow() {
        stop_all_status_sync(&ctx).await;
        return Ok(Action::requeue(ctx.config.requeue_interval));
    }
    let ns = lt_namespace(&lt, &ctx);
    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), &ns);
    if lt.metadata.deletion_timestamp.is_some() {
        cleanup(&lt, &ctx, &api).await
    } else {
        apply(&lt, &ctx, &api).await
    }
}

/// Requeue policy on reconcile errors.
#[must_use]
pub fn error_policy(lt: Arc<LoadTest>, err: &OperatorError, ctx: Arc<Context>) -> Action {
    let _ = (lt, err);
    Action::requeue(ctx.config.requeue_interval)
}
