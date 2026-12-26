//! Warm worker-pool naming helpers and `Deployment` manifest builder.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
use k8s_openapi::api::core::v1::{
    ConfigMapVolumeSource, Container, EnvVar, EnvVarSource, KeyToPath, ObjectFieldSelector,
    PodSpec, PodTemplateSpec, ResourceRequirements, SecretKeySelector, SecretVolumeSource, Volume,
    VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::{Resource, ResourceExt};

use crate::context::Context;
use crate::crd::LoadTestCluster;
use crate::error::{OperatorError, Result};
use crate::image_policy::resolve_spec_image;
use crate::naming::{
    COORDINATOR_PORT, LABEL_CLUSTER, LABEL_ROLE, ROLE_WORKER, SECRET_KEY_CA_CRT, SECRET_KEY_CA_PIN,
    SECRET_KEY_JOIN_TOKEN, SECRET_KEY_WORKER_CRT, SECRET_KEY_WORKER_KEY,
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
            "--operator-strict-assets".to_string(),
            "--max-bundle-bytes".to_string(),
            ctx.config.max_bundle_bytes.to_string(),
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
