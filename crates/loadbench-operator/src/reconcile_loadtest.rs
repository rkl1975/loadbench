//! `LoadTest` reconciler: mTLS Secret, coordinator Job + Service, worker Job, finalizer.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures_util::StreamExt;
use k8s_openapi::api::batch::v1::{Job, JobSpec};
use k8s_openapi::api::core::v1::Probe;
use k8s_openapi::api::core::v1::{
    ConfigMap, ConfigMapVolumeSource, Container, ContainerPort, EmptyDirVolumeSource, EnvVar,
    EnvVarSource, KeyToPath, PodSpec, PodTemplateSpec, Secret, SecretKeySelector,
    SecretVolumeSource, Service, ServicePort, ServiceSpec, TCPSocketAction, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use k8s_openapi::jiff::Timestamp;
use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Api, Resource, ResourceExt};
use loadbench_core::safety::{OperatorPolicy, Redactor};

use crate::context::{
    Context, patch_loadtest_status_fields_with_rv, patch_loadtest_status_with_rv,
};
use crate::crd::{LoadTest, LoadTestCluster, LoadTestPhase};
use crate::error::{OperatorError, Result};
use crate::image_policy::resolve_spec_image;
use crate::naming::{
    COORDINATOR_PORT, LABEL_LOADTEST, LABEL_ROLE, ROLE_COORDINATOR, ROLE_WORKER, SECRET_KEY_CA_CRT,
    SECRET_KEY_CA_PIN, SECRET_KEY_COORDINATOR_CRT, SECRET_KEY_COORDINATOR_KEY,
    SECRET_KEY_JOIN_TOKEN, SECRET_KEY_WORKER_CRT, SECRET_KEY_WORKER_KEY, coordinator_dns,
    loadtest_coordinator_job, loadtest_coordinator_service, loadtest_mtls_secret,
    loadtest_workers_job,
};
use crate::podsec::harden_pod_spec;
use crate::policy::{effective_policy_for, load_operator_policy, validate_loadtest};
use crate::secrets::ensure_mtls_secret;
use crate::status::{
    apply_phase_transition, ensure_status_sync, is_terminal, stop_all_status_sync, stop_status_sync,
};
use crate::warm_pool::{claim_pool, pool_coordinator_service, pool_secret_name, release_pool};

/// Finalizer guarding Job / Secret / status-task cleanup.
pub const FINALIZER: &str = "loadbench.dev/cleanup";

/// Mount path of the per-run TLS material.
pub const TLS_MOUNT: &str = "/etc/loadbench/tls";
/// Mount path of the spec ConfigMap (coordinator only).
pub const SPEC_MOUNT: &str = "/etc/loadbench/spec";
/// Mount path of the operator policy ConfigMap.
pub const POLICY_MOUNT: &str = "/etc/loadbench/policy";
/// Default ConfigMap key holding the spec YAML.
pub const DEFAULT_SPEC_KEY: &str = "loadbench.yaml";
/// Default heartbeat interval in seconds.
pub const DEFAULT_HEARTBEAT_SECONDS: u32 = 5;
/// Env var carrying the join token (never passed on argv).
pub const JOIN_TOKEN_ENV: &str = "LOADBENCH_JOIN_TOKEN";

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

fn lt_namespace(lt: &LoadTest, ctx: &Context) -> String {
    lt.namespace().unwrap_or_else(|| ctx.namespace.clone())
}

fn owner_ref(lt: &LoadTest) -> Result<OwnerReference> {
    lt.controller_owner_ref(&())
        .ok_or(OperatorError::MissingField("metadata.uid"))
}

fn labels(lt: &LoadTest, role: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "app.kubernetes.io/name".to_string(),
            "loadbench".to_string(),
        ),
        ("app.kubernetes.io/component".to_string(), role.to_string()),
        (LABEL_LOADTEST.to_string(), lt.name_any()),
        (LABEL_ROLE.to_string(), role.to_string()),
    ])
}

fn meta(lt: &LoadTest, ctx: &Context, name: String, role: &str) -> Result<ObjectMeta> {
    Ok(ObjectMeta {
        name: Some(name),
        namespace: Some(lt_namespace(lt, ctx)),
        labels: Some(labels(lt, role)),
        owner_references: Some(vec![owner_ref(lt)?]),
        ..Default::default()
    })
}

/// Name of the mTLS Secret this run uses: the pool's when `clusterRef` is set, else per-run.
fn mtls_secret_name(lt: &LoadTest) -> String {
    match &lt.spec.cluster_ref {
        Some(cluster) => pool_secret_name(cluster),
        None => loadtest_mtls_secret(&lt.name_any()),
    }
}

/// Coordinator Service name: the pool's (which pool workers dial) when `clusterRef` is set.
fn coordinator_service_name(lt: &LoadTest) -> String {
    match &lt.spec.cluster_ref {
        Some(cluster) => pool_coordinator_service(cluster),
        None => loadtest_coordinator_service(&lt.name_any()),
    }
}

/// Coordinator Job name (same `{ltc}-coordinator` shape as the Service for pooled runs).
fn coordinator_job_name(lt: &LoadTest) -> String {
    match &lt.spec.cluster_ref {
        Some(cluster) => pool_coordinator_service(cluster),
        None => loadtest_coordinator_job(&lt.name_any()),
    }
}

fn check_spec(lt: &LoadTest) -> Result<()> {
    if lt.spec.workers == 0 || lt.spec.workers > 1000 {
        return Err(OperatorError::InvalidSpec(format!(
            "workers must be in 1..=1000, got {}",
            lt.spec.workers
        )));
    }
    Ok(())
}

fn env_from_secret(name: &str, secret: &str, key: &str) -> EnvVar {
    EnvVar {
        name: name.to_string(),
        value_from: Some(EnvVarSource {
            secret_key_ref: Some(SecretKeySelector {
                name: secret.to_string(),
                key: key.to_string(),
                optional: Some(false),
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn item(key: &str) -> KeyToPath {
    KeyToPath {
        key: key.to_string(),
        path: key.to_string(),
        mode: None,
    }
}

fn tls_volume(secret: &str, keys: &[&str]) -> Volume {
    Volume {
        name: "tls-certs".to_string(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(secret.to_string()),
            default_mode: Some(0o440),
            items: Some(keys.iter().map(|k| item(k)).collect()),
            optional: Some(false),
        }),
        ..Default::default()
    }
}

fn mount(name: &str, path: &str, read_only: bool) -> VolumeMount {
    VolumeMount {
        name: name.to_string(),
        mount_path: path.to_string(),
        read_only: Some(read_only),
        ..Default::default()
    }
}

/// Name of the per-run policy ConfigMap generated when `policyConfigMapRef` narrows the
/// operator policy.
#[must_use]
pub fn loadtest_policy_configmap(lt: &str) -> String {
    format!("{lt}-policy")
}

/// Policy ConfigMap mounted into the run's pods: the generated per-run (narrowed) one when
/// `policyConfigMapRef` is set, else the operator's.
fn policy_configmap_name(lt: &LoadTest, ctx: &Context) -> String {
    if lt.spec.policy_config_map_ref.is_some() {
        loadtest_policy_configmap(&lt.name_any())
    } else {
        ctx.config.policy_configmap.clone()
    }
}

fn policy_volume(lt: &LoadTest, ctx: &Context) -> Volume {
    Volume {
        name: "policy".to_string(),
        config_map: Some(ConfigMapVolumeSource {
            name: policy_configmap_name(lt, ctx),
            optional: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn data_volume() -> Volume {
    Volume {
        name: "data".to_string(),
        empty_dir: Some(EmptyDirVolumeSource::default()),
        ..Default::default()
    }
}

fn image(lt: &LoadTest, ctx: &Context) -> Result<String> {
    resolve_spec_image(
        lt.spec.image.as_deref(),
        &ctx.config.default_image,
        &ctx.config.allowed_image_digests,
    )
}

fn job_meta_and_spec(
    lt: &LoadTest,
    ctx: &Context,
    name: String,
    role: &str,
    container: Container,
    volumes: Vec<Volume>,
    parallelism: Option<i32>,
) -> Result<Job> {
    // Coordinator runs never retry (a restart would lose the run); worker pods may.
    let backoff_limit = if parallelism.is_some() { 3 } else { 0 };
    let mut pod = PodSpec {
        restart_policy: Some("Never".to_string()),
        containers: vec![container],
        volumes: Some(volumes),
        ..Default::default()
    };
    harden_pod_spec(&mut pod);
    let ttl = lt
        .spec
        .ttl_seconds_after_finished
        .unwrap_or(ctx.config.job_ttl_seconds);
    Ok(Job {
        metadata: meta(lt, ctx, name, role)?,
        spec: Some(JobSpec {
            parallelism,
            completions: parallelism,
            backoff_limit: Some(backoff_limit),
            ttl_seconds_after_finished: Some(ttl),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(labels(lt, role)),
                    ..Default::default()
                }),
                spec: Some(pod),
            },
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Resolve the canonical `run_id` for `lt` (preferring `metadata.uid`, fallback `name`).
#[must_use]
pub fn loadtest_run_id(lt: &LoadTest) -> String {
    lt.metadata
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| lt.name_any())
}

/// Extract the `--run-id` argument from an existing coordinator `Job`, if present and non-empty.
#[must_use]
pub fn coordinator_job_run_id(job: &Job) -> Option<String> {
    let containers = &job.spec.as_ref()?.template.spec.as_ref()?.containers;
    let container = containers
        .iter()
        .find(|c| c.name == "coordinator")
        .or_else(|| containers.first())?;
    let args = container.args.as_ref()?;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--run-id" {
            if let Some(val) = iter.next().map(|s| s.trim()).filter(|v| !v.is_empty()) {
                return Some(val.to_string());
            }
        } else if let Some(val) = arg.strip_prefix("--run-id=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Build the coordinator Job for `lt`.
///
/// `policy` is the effective (possibly narrowed) policy; when it differs from the operator
/// policy it reaches the pod through the per-run policy ConfigMap
/// ([`build_policy_configmap`]) mounted at [`POLICY_MOUNT`].
pub fn build_coordinator_job(lt: &LoadTest, ctx: &Context, policy: &OperatorPolicy) -> Result<Job> {
    check_spec(lt)?;
    let run_id = loadtest_run_id(lt);
    let secret = mtls_secret_name(lt);
    let spec_ref = &lt.spec.spec_config_map_ref;
    let spec_key = spec_ref.key.as_deref().unwrap_or(DEFAULT_SPEC_KEY);
    let hb = lt
        .spec
        .heartbeat_interval_seconds
        .unwrap_or(DEFAULT_HEARTBEAT_SECONDS);
    let args: Vec<String> = [
        "coordinator",
        "--listen",
        &format!("0.0.0.0:{COORDINATOR_PORT}"),
        "--ca",
        &format!("{TLS_MOUNT}/{SECRET_KEY_CA_CRT}"),
        "--cert",
        &format!("{TLS_MOUNT}/{SECRET_KEY_COORDINATOR_CRT}"),
        "--key",
        &format!("{TLS_MOUNT}/{SECRET_KEY_COORDINATOR_KEY}"),
        "--heartbeat-interval",
        &format!("{hb}s"),
        "--spec",
        &format!("{SPEC_MOUNT}/{spec_key}"),
        "--policy",
        &format!("{POLICY_MOUNT}/{}", crate::policy::POLICY_CONFIGMAP_KEY),
        "--min-workers",
        &lt.spec.workers.to_string(),
        "--run-id",
        &run_id,
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let _ = policy;
    let container = Container {
        name: "coordinator".to_string(),
        image: Some(image(lt, ctx)?),
        image_pull_policy: Some("IfNotPresent".to_string()),
        args: Some(args),
        env: Some(vec![env_from_secret(
            JOIN_TOKEN_ENV,
            &secret,
            SECRET_KEY_JOIN_TOKEN,
        )]),
        ports: Some(vec![ContainerPort {
            name: Some("grpc".to_string()),
            container_port: COORDINATOR_PORT,
            protocol: Some("TCP".to_string()),
            ..Default::default()
        }]),
        readiness_probe: Some(Probe {
            tcp_socket: Some(TCPSocketAction {
                port: IntOrString::String("grpc".to_string()),
                host: None,
            }),
            initial_delay_seconds: Some(1),
            period_seconds: Some(2),
            timeout_seconds: Some(2),
            failure_threshold: Some(3),
            ..Default::default()
        }),
        resources: lt.spec.resources.clone(),
        volume_mounts: Some(vec![
            mount("tls-certs", TLS_MOUNT, true),
            mount("spec", SPEC_MOUNT, true),
            mount("policy", POLICY_MOUNT, true),
            mount("data", "/data", false),
        ]),
        ..Default::default()
    };
    let volumes = vec![
        tls_volume(
            &secret,
            &[
                SECRET_KEY_CA_CRT,
                SECRET_KEY_COORDINATOR_CRT,
                SECRET_KEY_COORDINATOR_KEY,
            ],
        ),
        Volume {
            name: "spec".to_string(),
            config_map: Some(ConfigMapVolumeSource {
                name: spec_ref.name.clone(),
                items: Some(vec![item(spec_key)]),
                optional: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        },
        policy_volume(lt, ctx),
        data_volume(),
    ];
    job_meta_and_spec(
        lt,
        ctx,
        coordinator_job_name(lt),
        ROLE_COORDINATOR,
        container,
        volumes,
        None,
    )
}

/// Build the worker Job (`spec.workers` parallel pods) for `lt`.
pub fn build_worker_job(lt: &LoadTest, ctx: &Context, policy: &OperatorPolicy) -> Result<Job> {
    check_spec(lt)?;
    let name = lt.name_any();
    let secret = loadtest_mtls_secret(&name);
    let svc = loadtest_coordinator_service(&name);
    let endpoint = format!(
        "https://{}:{COORDINATOR_PORT}",
        coordinator_dns(&svc, &lt_namespace(lt, ctx))
    );
    let mut args: Vec<String> = [
        "worker",
        "--connect",
        &endpoint,
        "--ca",
        &format!("{TLS_MOUNT}/{SECRET_KEY_CA_CRT}"),
        "--cert",
        &format!("{TLS_MOUNT}/{SECRET_KEY_WORKER_CRT}"),
        "--key",
        &format!("{TLS_MOUNT}/{SECRET_KEY_WORKER_KEY}"),
        "--ca-pin",
        "$(CA_PIN_SHA256)",
        "--policy",
        &format!("{POLICY_MOUNT}/{}", crate::policy::POLICY_CONFIGMAP_KEY),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    if let Some(rps) = policy.max_rps {
        args.extend(["--max-rps".to_string(), rps.to_string()]);
    }
    if let Some(n) = policy.max_in_flight {
        args.extend(["--max-in-flight".to_string(), n.to_string()]);
    }
    let container = Container {
        name: "worker".to_string(),
        image: Some(image(lt, ctx)?),
        image_pull_policy: Some("IfNotPresent".to_string()),
        args: Some(args),
        env: Some(vec![
            env_from_secret("CA_PIN_SHA256", &secret, SECRET_KEY_CA_PIN),
            env_from_secret(JOIN_TOKEN_ENV, &secret, SECRET_KEY_JOIN_TOKEN),
        ]),
        resources: lt.spec.resources.clone(),
        volume_mounts: Some(vec![
            mount("tls-certs", TLS_MOUNT, true),
            mount("policy", POLICY_MOUNT, true),
            mount("data", "/data", false),
        ]),
        ..Default::default()
    };
    let volumes = vec![
        tls_volume(
            &secret,
            &[
                SECRET_KEY_CA_CRT,
                SECRET_KEY_WORKER_CRT,
                SECRET_KEY_WORKER_KEY,
            ],
        ),
        policy_volume(lt, ctx),
        data_volume(),
    ];
    let workers = i32::try_from(lt.spec.workers)
        .map_err(|_| OperatorError::InvalidSpec("workers out of range".to_string()))?;
    job_meta_and_spec(
        lt,
        ctx,
        loadtest_workers_job(&name),
        ROLE_WORKER,
        container,
        volumes,
        Some(workers),
    )
}

/// Build the coordinator headless Service for `lt`.
pub fn build_coordinator_service(
    lt: &LoadTest,
    ctx: &Context,
    policy: &OperatorPolicy,
) -> Result<Service> {
    let _ = policy;
    check_spec(lt)?;
    let name = lt.name_any();
    let selector = BTreeMap::from([
        (LABEL_LOADTEST.to_string(), name.clone()),
        (LABEL_ROLE.to_string(), ROLE_COORDINATOR.to_string()),
    ]);
    Ok(Service {
        metadata: meta(lt, ctx, coordinator_service_name(lt), ROLE_COORDINATOR)?,
        spec: Some(ServiceSpec {
            type_: Some("ClusterIP".to_string()),
            cluster_ip: Some("None".to_string()),
            selector: Some(selector),
            ports: Some(vec![ServicePort {
                name: Some("grpc".to_string()),
                protocol: Some("TCP".to_string()),
                port: COORDINATOR_PORT,
                target_port: Some(IntOrString::Int(COORDINATOR_PORT)),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Build the per-run policy ConfigMap holding the effective (narrowed) `policy`, owned by `lt`.
pub fn build_policy_configmap(
    lt: &LoadTest,
    ctx: &Context,
    policy: &OperatorPolicy,
) -> Result<ConfigMap> {
    // JSON is valid YAML 1.2, which `OperatorPolicy::from_yaml_str` parses.
    let yaml = serde_json::to_string_pretty(policy)
        .map_err(|e| OperatorError::Policy(format!("serialize effective policy: {e}")))?;
    Ok(ConfigMap {
        metadata: meta(lt, ctx, loadtest_policy_configmap(&lt.name_any()), "policy")?,
        data: Some(BTreeMap::from([(
            crate::policy::POLICY_CONFIGMAP_KEY.to_string(),
            yaml,
        )])),
        immutable: Some(true),
        ..Default::default()
    })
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

async fn delete_ignore_missing<K>(api: &Api<K>, name: &str) -> Result<()>
where
    K: Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    match api.delete(name, &DeleteParams::background()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn set_finalizers(api: &Api<LoadTest>, name: &str, finalizers: &[String]) -> Result<()> {
    let patch = serde_json::json!({ "metadata": { "finalizers": finalizers } });
    api.patch(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(())
}

fn status_key(ns: &str, name: &str) -> String {
    format!("{ns}/{name}")
}

fn job_belongs_to_other_or_terminating(lt: &LoadTest, job: &Job) -> bool {
    if job.metadata.deletion_timestamp.is_some() {
        return true;
    }
    let lt_uid = lt.metadata.uid.as_deref();
    if job
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|owner| owner.kind == "LoadTest" && Some(owner.uid.as_str()) != lt_uid)
    {
        return true;
    }
    let lt_name = lt.name_any();
    job.metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL_LOADTEST))
        .is_some_and(|label| label != &lt_name)
}

const MAX_JOB_DIAGNOSTIC_BYTES: usize = 512;

fn sanitize_job_diagnostic(raw: &str) -> String {
    let scrubbed = Redactor::default().scrub_truncated_str(raw);
    if scrubbed.len() <= MAX_JOB_DIAGNOSTIC_BYTES {
        scrubbed
    } else {
        let mut end = MAX_JOB_DIAGNOSTIC_BYTES;
        while end > 0 && !scrubbed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &scrubbed[..end])
    }
}

fn job_condition_true<'a>(
    job: &'a Job,
    cond_type: &str,
) -> Option<&'a k8s_openapi::api::batch::v1::JobCondition> {
    job.status
        .as_ref()?
        .conditions
        .as_deref()?
        .iter()
        .find(|c| c.type_ == cond_type && c.status == "True")
}

fn job_failure_message(role: &str, cond: &k8s_openapi::api::batch::v1::JobCondition) -> String {
    let reason = cond.reason.as_deref().unwrap_or("Failed").trim();
    let msg = cond.message.as_deref().unwrap_or("").trim();
    let raw = if msg.is_empty() {
        format!("{role} job failed ({reason})")
    } else {
        format!("{role} job failed ({reason}): {msg}")
    };
    sanitize_job_diagnostic(&raw)
}

fn job_complete_message(cond: &k8s_openapi::api::batch::v1::JobCondition) -> String {
    let msg = cond.message.as_deref().unwrap_or("").trim();
    if msg.is_empty() {
        "coordinator job completed".to_string()
    } else {
        sanitize_job_diagnostic(msg)
    }
}

/// Delete `{cluster}-coordinator` Job/Service and release the pool iff `lt_name` still holds it.
///
/// Deleting the shared coordinator resources *before* `release_pool` prevents a queued
/// `LoadTest` from claiming the pool and hitting 409 / losing its coordinator to a late delete.
async fn release_cluster_if_held(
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
    let jobs: Api<Job> = Api::namespaced(ctx.client.clone(), ns);
    let svcs: Api<Service> = Api::namespaced(ctx.client.clone(), ns);
    delete_ignore_missing(&jobs, &coordinator_job_name(lt)).await?;
    delete_ignore_missing(&svcs, &coordinator_service_name(lt)).await?;
    release_pool(ctx, ns, cluster, lt_name).await
}

async fn cleanup(lt: &LoadTest, ctx: &Arc<Context>, api: &Api<LoadTest>) -> Result<Action> {
    let ns = lt_namespace(lt, ctx);
    let name = lt.name_any();
    if !lt.finalizers().iter().any(|f| f == FINALIZER) {
        return Ok(Action::await_change());
    }
    stop_status_sync(ctx, &status_key(&ns, &name)).await;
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
        // Delete shared `{cluster}-coordinator` before releasing only when we own the pool, or
        // when the run was deleted before reaching a terminal phase and the pool has no other owner.
        if active.as_deref() == Some(name.as_str()) || (!terminal && active.is_none()) {
            delete_ignore_missing(&jobs, &coordinator_job_name(lt)).await?;
            delete_ignore_missing(&svcs, &coordinator_service_name(lt)).await?;
        }
        if active.as_deref() == Some(name.as_str()) {
            release_pool(ctx, &ns, cluster, &name).await?;
        }
    } else {
        delete_ignore_missing(&jobs, &coordinator_job_name(lt)).await?;
        delete_ignore_missing(&svcs, &coordinator_service_name(lt)).await?;
        // The pool's Secret belongs to the LoadTestCluster and must survive the run.
        delete_ignore_missing(&jobs, &loadtest_workers_job(&name)).await?;
        delete_ignore_missing(&secrets, &loadtest_mtls_secret(&name)).await?;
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
                let mut status = lt.status.clone().unwrap_or_default();
                status.observed_generation = lt.metadata.generation;
                let msg = format!("policyConfigMapRef: {e}");
                status.message = Some(msg.clone());
                apply_phase_transition(
                    &mut status,
                    LoadTestPhase::Failed,
                    "PolicyConfigMapError",
                    &msg,
                    Timestamp::now(),
                );
                let _ =
                    patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase)
                        .await?;
                stop_status_sync(ctx, &status_key(&ns, &name)).await;
                if let Some(cluster) = &lt.spec.cluster_ref {
                    release_cluster_if_held(ctx, &ns, cluster, &name, lt).await?;
                }
                return Ok(Action::await_change());
            }
        },
        None => None,
    };
    let policy = effective_policy_for(&ctx.operator_policy, narrowing.as_ref());
    if let Err(e) = check_spec(lt)
        .and_then(|()| image(lt, ctx).map(|_| ()))
        .and_then(|()| validate_loadtest(lt, &policy))
    {
        let mut status = lt.status.clone().unwrap_or_default();
        status.observed_generation = lt.metadata.generation;
        let msg = e.to_string();
        status.message = Some(msg.clone());
        apply_phase_transition(
            &mut status,
            LoadTestPhase::Failed,
            "InvalidSpec",
            &msg,
            Timestamp::now(),
        );
        let _ =
            patch_loadtest_status_with_rv(api, &name, &status, current_rv, current_phase).await?;
        stop_status_sync(ctx, &status_key(&ns, &name)).await;
        if let Some(cluster) = &lt.spec.cluster_ref {
            release_cluster_if_held(ctx, &ns, cluster, &name, lt).await?;
        }
        return Ok(Action::await_change());
    }

    // With `clusterRef` the pool owns the CA / Secret (created by the pool reconciler), so no
    // per-run Secret is made: the coordinator must present a cert the pool workers trust.
    if lt.spec.cluster_ref.is_none() {
        let owner = owner_ref(lt)?;
        let svc_name = coordinator_service_name(lt);
        let sans = vec![
            svc_name.clone(),
            format!("{svc_name}.{ns}"),
            coordinator_dns(&svc_name, &ns),
            format!("{}.cluster.local", coordinator_dns(&svc_name, &ns)),
        ];
        ensure_mtls_secret(&ctx.client, &ns, &loadtest_mtls_secret(&name), owner, &sans).await?;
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
        let _ = create_if_missing(&cms, &build_policy_configmap(lt, ctx, &policy)?).await?;
    }
    let svcs: Api<Service> = Api::namespaced(ctx.client.clone(), &ns);
    let jobs: Api<Job> = Api::namespaced(ctx.client.clone(), &ns);
    let _ = create_if_missing(&svcs, &build_coordinator_service(lt, ctx, &policy)?).await?;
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
