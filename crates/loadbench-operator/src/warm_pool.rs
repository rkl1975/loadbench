//! `LoadTestCluster` warm worker-pool reconciler and pool claim / release.
//!
//! Each `LoadTestCluster` owns one worker Deployment (`{ltc}-pool`). Workers run
//! `loadbench worker` and are reused across `LoadTest` runs; a pool is claimed by recording
//! the `LoadTest` name in `status.activeLoadTest` using optimistic concurrency
//! (`metadata.resourceVersion` in the status merge patch).

use std::collections::BTreeMap;
use std::sync::Arc;

use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
use k8s_openapi::api::core::v1::{
    ConfigMapVolumeSource, Container, EnvVar, EnvVarSource, KeyToPath, ObjectFieldSelector,
    PodSpec, PodTemplateSpec, ResourceRequirements, SecretKeySelector, SecretVolumeSource, Volume,
    VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Api, Resource, ResourceExt};

use crate::context::Context;
use crate::crd::{ClusterPhase, LoadTestCluster};
use crate::error::{OperatorError, Result};
use crate::image_policy::resolve_spec_image;
use crate::naming::{
    COORDINATOR_PORT, FIELD_MANAGER, LABEL_CLUSTER, LABEL_ROLE, ROLE_WORKER, SECRET_KEY_CA_CRT,
    SECRET_KEY_CA_PIN, SECRET_KEY_JOIN_TOKEN, SECRET_KEY_WORKER_CRT, SECRET_KEY_WORKER_KEY,
    cluster_coordinator_service, cluster_mtls_secret, cluster_pool_deployment, coordinator_dns,
};
use crate::podsec::harden_pod_spec;
use crate::policy::POLICY_CONFIGMAP_KEY;
use crate::reconcile_loadtest::POLICY_MOUNT;

/// Standard `app.kubernetes.io/name` label (selected by `deploy/k8s/networkpolicy.yaml`).
pub const LABEL_APP_NAME: &str = "app.kubernetes.io/name";
/// Standard `app.kubernetes.io/component` label (`coordinator` / `worker` / `operator`).
pub const LABEL_APP_COMPONENT: &str = "app.kubernetes.io/component";
/// [`LABEL_APP_NAME`] value for every loadbench pod.
pub const APP_NAME: &str = "loadbench";

const MTLS_MOUNT: &str = "/etc/loadbench/mtls";
const MAX_POOL_SIZE: u32 = 1000;
const CLAIM_ATTEMPTS: usize = 3;

/// Name of the pool-owned mTLS Secret (single CA shared by coordinator, workers, operator).
#[must_use]
pub fn pool_secret_name(cluster: &str) -> String {
    cluster_mtls_secret(cluster)
}

/// Name of the pool's coordinator Service that pool workers connect to.
#[must_use]
pub fn pool_coordinator_service(cluster: &str) -> String {
    cluster_coordinator_service(cluster)
}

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
    if let Some(owner) = ltc.controller_owner_ref(&()) {
        crate::secrets::ensure_mtls_secret(
            &ctx.client,
            &ns,
            &pool_secret_name(&name),
            owner,
            &sans,
        )
        .await?;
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

/// Build the warm worker-pool Deployment for `ltc`.
pub fn build_worker_deployment(ltc: &LoadTestCluster, ctx: &Context) -> Result<Deployment> {
    let name = ltc.name_any();
    if name.is_empty() {
        return Err(OperatorError::MissingField("metadata.name"));
    }
    let size = ltc.spec.pool_size;
    if size == 0 || size > MAX_POOL_SIZE {
        return Err(OperatorError::InvalidSpec(format!(
            "poolSize must be 1..={MAX_POOL_SIZE}, got {size}"
        )));
    }
    let ns = ltc.namespace().unwrap_or_else(|| ctx.namespace.clone());
    let image = resolve_spec_image(
        ltc.spec.image.as_deref(),
        &ctx.config.default_image,
        &ctx.config.allowed_image_digests,
    )?;
    // The Deployment selector is immutable, so it keeps the original two labels; the pod
    // template additionally carries the `app.kubernetes.io/*` labels that
    // `deploy/k8s/networkpolicy.yaml` selects on (default-deny, IMDS egress block, and the
    // coordinator ingress allow for `component: worker`).
    let selector_labels: BTreeMap<String, String> = BTreeMap::from([
        (LABEL_CLUSTER.to_string(), name.clone()),
        (LABEL_ROLE.to_string(), ROLE_WORKER.to_string()),
    ]);
    let mut labels = selector_labels.clone();
    labels.insert(LABEL_APP_NAME.to_string(), APP_NAME.to_string());
    labels.insert(LABEL_APP_COMPONENT.to_string(), ROLE_WORKER.to_string());
    let secret = pool_secret_name(&name);
    let dns = coordinator_dns(&pool_coordinator_service(&name), &ns);
    let mut env = vec![
        EnvVar {
            name: "POD_NAME".to_string(),
            value_from: Some(EnvVarSource {
                field_ref: Some(ObjectFieldSelector {
                    field_path: "metadata.name".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
        EnvVar {
            name: "LOADBENCH_JOIN_TOKEN".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: secret.clone(),
                    key: SECRET_KEY_JOIN_TOKEN.to_string(),
                    optional: Some(false),
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
        EnvVar {
            name: "CA_PIN_SHA256".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: secret.clone(),
                    key: SECRET_KEY_CA_PIN.to_string(),
                    optional: Some(false),
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
    ];
    if let Some(max_runs) = ltc.spec.max_runs_per_worker {
        env.push(EnvVar {
            name: "LOADBENCH_MAX_RUNS".to_string(),
            value: Some(max_runs.to_string()),
            ..Default::default()
        });
    }
    let container = Container {
        name: "worker".to_string(),
        image: Some(image),
        args: Some(vec![
            "worker".to_string(),
            "--connect".to_string(),
            format!("https://{dns}:{COORDINATOR_PORT}"),
            "--ca".to_string(),
            format!("{MTLS_MOUNT}/{SECRET_KEY_CA_CRT}"),
            "--cert".to_string(),
            format!("{MTLS_MOUNT}/{SECRET_KEY_WORKER_CRT}"),
            "--key".to_string(),
            format!("{MTLS_MOUNT}/{SECRET_KEY_WORKER_KEY}"),
            "--ca-pin".to_string(),
            "$(CA_PIN_SHA256)".to_string(),
            "--policy".to_string(),
            format!("{POLICY_MOUNT}/{POLICY_CONFIGMAP_KEY}"),
            "--worker-id".to_string(),
            "$(POD_NAME)".to_string(),
        ]),
        env: Some(env),
        resources: ltc
            .spec
            .resources
            .clone()
            .or_else(|| Some(ResourceRequirements::default())),
        volume_mounts: Some(vec![
            VolumeMount {
                name: "mtls".to_string(),
                mount_path: MTLS_MOUNT.to_string(),
                read_only: Some(true),
                ..Default::default()
            },
            VolumeMount {
                name: "policy".to_string(),
                mount_path: POLICY_MOUNT.to_string(),
                read_only: Some(true),
                ..Default::default()
            },
        ]),
        ..Default::default()
    };
    let mut pod = PodSpec {
        containers: vec![container],
        volumes: Some(vec![
            Volume {
                name: "mtls".to_string(),
                secret: Some(SecretVolumeSource {
                    secret_name: Some(secret),
                    default_mode: Some(0o440),
                    // Only worker material: the pool Secret also holds the operator and
                    // coordinator keys, which must never reach a worker pod.
                    items: Some(
                        [
                            SECRET_KEY_CA_CRT,
                            SECRET_KEY_WORKER_CRT,
                            SECRET_KEY_WORKER_KEY,
                        ]
                        .iter()
                        .map(|k| KeyToPath {
                            key: (*k).to_string(),
                            path: (*k).to_string(),
                            mode: None,
                        })
                        .collect(),
                    ),
                    optional: Some(false),
                }),
                ..Default::default()
            },
            Volume {
                name: "policy".to_string(),
                config_map: Some(ConfigMapVolumeSource {
                    name: ctx.config.policy_configmap.clone(),
                    optional: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ]),
        ..Default::default()
    };
    harden_pod_spec(&mut pod);
    Ok(Deployment {
        metadata: kube::api::ObjectMeta {
            name: Some(cluster_pool_deployment(&name)),
            namespace: Some(ns),
            labels: Some(labels.clone()),
            owner_references: ltc.controller_owner_ref(&()).map(|o| vec![o]),
            ..Default::default()
        },
        spec: Some(DeploymentSpec {
            replicas: Some(i32::try_from(size).unwrap_or(i32::MAX)),
            selector: LabelSelector {
                match_labels: Some(selector_labels),
                ..Default::default()
            },
            template: PodTemplateSpec {
                metadata: Some(kube::api::ObjectMeta {
                    labels: Some(labels),
                    ..Default::default()
                }),
                spec: Some(pod),
            },
            ..Default::default()
        }),
        ..Default::default()
    })
}

async fn set_active(
    api: &Api<LoadTestCluster>,
    cur: &LoadTestCluster,
    active: Option<&str>,
) -> std::result::Result<(), kube::Error> {
    let name = cur.name_any();
    let st = cur.status.clone().unwrap_or_default();
    let (phase, runs) = match active {
        Some(_) => (ClusterPhase::Busy, st.runs_completed),
        None => (ClusterPhase::Ready, st.runs_completed + 1),
    };
    let patch = serde_json::json!({
        "metadata": { "resourceVersion": cur.resource_version() },
        "status": { "activeLoadTest": active, "phase": phase, "runsCompleted": runs },
    });
    api.patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map(|_| ())
}

fn is_conflict(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 409)
}

/// Claim pool `cluster` in `ns` for `LoadTest` `lt`. Returns `false` if already busy.
pub async fn claim_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<bool> {
    let api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), ns);
    for _ in 0..CLAIM_ATTEMPTS {
        let cur = api.get(cluster).await?;
        match cur
            .status
            .as_ref()
            .and_then(|s| s.active_load_test.as_deref())
        {
            Some(owner) if owner == lt => return Ok(true),
            Some(_) => return Ok(false),
            None => {}
        }
        match set_active(&api, &cur, Some(lt)).await {
            Ok(()) => return Ok(true),
            Err(e) if is_conflict(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// Release pool `cluster` after `LoadTest` `lt` finished. No-op if `lt` does not hold it.
pub async fn release_pool(ctx: &Context, ns: &str, cluster: &str, lt: &str) -> Result<()> {
    let api: Api<LoadTestCluster> = Api::namespaced(ctx.client.clone(), ns);
    for _ in 0..CLAIM_ATTEMPTS {
        let cur = api.get(cluster).await?;
        if cur
            .status
            .as_ref()
            .and_then(|s| s.active_load_test.as_deref())
            != Some(lt)
        {
            return Ok(());
        }
        match set_active(&api, &cur, None).await {
            Ok(()) => return Ok(()),
            Err(e) if is_conflict(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(OperatorError::InvalidSpec(format!(
        "release of pool {cluster} kept conflicting"
    )))
}
