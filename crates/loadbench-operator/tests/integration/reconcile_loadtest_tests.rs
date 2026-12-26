//! Builder and reconcile tests for the `LoadTest` controller (mock API server, no cluster).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response};
use kube::Api;
use kube::client::Body;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::context::{
    Context, OperatorConfig, patch_loadtest_status, patch_loadtest_status_with_rv,
};
use loadbench_operator::crd::{LoadTest, LoadTestPhase, LoadTestStatus};
use loadbench_operator::policy::POLICY_CONFIGMAP_KEY;
use loadbench_operator::reconcile_loadtest::{
    FINALIZER, build_coordinator_job, build_coordinator_service, build_policy_configmap,
    build_worker_job, coordinator_job_run_id, loadtest_run_id, reconcile,
};
use loadbench_operator::status::stop_all_status_sync;
use tokio::sync::{Notify, watch};

type Handle = tower_test::mock::Handle<Request<Body>, Response<Body>>;
type Recorded = Arc<Mutex<Vec<(String, String, String)>>>;

fn config_with_allowed(allowed: &[String]) -> OperatorConfig {
    OperatorConfig {
        default_image: "ghcr.io/example/loadbench:test".to_string(),
        allowed_image_digests: allowed.iter().cloned().collect(),
        policy_configmap: "loadbench-operator-policy".to_string(),
        lease_name: "loadbench-operator".to_string(),
        identity: "test".to_string(),
        requeue_interval: Duration::from_secs(30),
        job_ttl_seconds: 3600,
        observe_interval: Duration::from_millis(500),
        max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
    }
}

fn config() -> OperatorConfig {
    config_with_allowed(&[])
}

fn approved_digest(ch: char) -> String {
    format!(
        "ghcr.io/example/loadbench@sha256:{}",
        ch.to_string().repeat(64)
    )
}

fn make_lt(extra: serde_json::Value) -> LoadTest {
    let mut v = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": { "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 2 },
        "spec": { "specConfigMapRef": { "name": "my-spec" }, "workers": 3 }
    });
    if let Some(obj) = extra.as_object() {
        for (k, val) in obj {
            if k == "metadata" {
                for (mk, mv) in val.as_object().unwrap() {
                    v["metadata"][mk] = mv.clone();
                }
            } else {
                for (sk, sv) in val.as_object().unwrap() {
                    v[k][sk] = sv.clone();
                }
            }
        }
    }
    serde_json::from_value(v).unwrap()
}

fn make_ctx(leader: bool) -> (Arc<Context>, Handle) {
    make_ctx_with_policy(leader, OperatorPolicy::default())
}

fn make_ctx_with_policy(leader: bool, policy: OperatorPolicy) -> (Arc<Context>, Handle) {
    make_ctx_with_policy_and_config(leader, policy, config())
}

fn make_ctx_with_policy_and_config(
    leader: bool,
    policy: OperatorPolicy,
    config: OperatorConfig,
) -> (Arc<Context>, Handle) {
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    let (tx, rx) = watch::channel(leader);
    // Keep the sender alive for the whole test so `is_leader` stays readable.
    std::mem::forget(tx);
    let ctx = Context {
        client,
        namespace: "ns".to_string(),
        operator_policy: Arc::new(policy),
        config,
        is_leader: rx,
        status_tasks: tokio::sync::Mutex::new(HashMap::new()),
    };
    (Arc::new(ctx), handle)
}

/// Minimal fake API server: records every request and answers plausibly.
fn spawn_fake_api(mut handle: Handle, lt: &LoadTest) -> Recorded {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);
    let lt_json = serde_json::to_vec(lt).unwrap();
    let ltc_json = serde_json::to_vec(&serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTestCluster",
        "metadata": { "name": "pool1", "namespace": "ns", "uid": "uid-pool", "resourceVersion": "1" },
        "spec": { "poolSize": 3 },
    }))
    .unwrap();
    let narrow_cm_json = serde_json::to_vec(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "narrow-policy", "namespace": "ns" },
        "data": { "policy.yaml": "max_rps: 100\nmax_in_flight: 999999\n" },
    }))
    .unwrap();
    let lt_owner = serde_json::json!([{
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "name": lt.metadata.name,
        "uid": lt.metadata.uid,
        "controller": true,
        "blockOwnerDeletion": true
    }]);
    let is_delete_test = lt.metadata.deletion_timestamp.is_some();
    tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await.unwrap().to_vec();
            rec.lock().unwrap().push((
                method.clone(),
                path.clone(),
                String::from_utf8_lossy(&body).into(),
            ));
            let is_pool = path.contains("/loadtestclusters/");
            let is_narrow_cm = path == "/api/v1/namespaces/ns/configmaps/narrow-policy";
            let (code, out) = match method.as_str() {
                // `policyConfigMapRef` target (narrowing policy).
                "GET" if is_narrow_cm => (200, narrow_cm_json.clone()),
                // Pool claim (`warm_pool::claim_pool`): GET then optimistic status PATCH.
                "GET" | "PATCH" if is_pool => (200, ltc_json.clone()),
                "GET" if is_delete_test
                    && (path.contains("/jobs/")
                        || path.contains("/services/")
                        || path.contains("/secrets/")) =>
                {
                    let name = path.rsplit('/').next().unwrap();
                    let (api_version, kind) = if path.contains("/jobs/") {
                        ("batch/v1", "Job")
                    } else if path.contains("/services/") {
                        ("v1", "Service")
                    } else {
                        ("v1", "Secret")
                    };
                    (
                        200,
                        serde_json::to_vec(&serde_json::json!({
                            "apiVersion": api_version,
                            "kind": kind,
                            "metadata": {
                                "name": name,
                                "namespace": "ns",
                                "uid": format!("obj-{name}"),
                                "ownerReferences": lt_owner
                            }
                        }))
                        .unwrap(),
                    )
                }
                "GET" => (
                    404,
                    br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"nf"}"#.to_vec(),
                ),
                "POST" => (201, body),
                "DELETE" => (
                    200,
                    br#"{"kind":"Status","apiVersion":"v1","status":"Success","code":200}"#
                        .to_vec(),
                ),
                _ => (200, lt_json.clone()),
            };
            send.send_response(
                Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(out))
                    .unwrap(),
            );
        }
    });
    recorded
}

fn has(rec: &Recorded, method: &str, path: &str) -> bool {
    rec.lock()
        .unwrap()
        .iter()
        .any(|(m, p, _)| m == method && p == path)
}

#[test]
fn coordinator_job_args_env_labels_and_hardening() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({}));
    let job = build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).unwrap();
    assert_eq!(job.metadata.name.as_deref(), Some("lt-lt1-coordinator"));
    let owners = job.metadata.owner_references.as_ref().unwrap();
    assert_eq!(owners[0].uid, "uid-1");
    assert_eq!(owners[0].kind, "LoadTest");
    let labels = job.metadata.labels.as_ref().unwrap();
    assert_eq!(labels["loadbench.dev/loadtest"], "lt1");
    assert_eq!(labels["loadbench.dev/role"], "coordinator");
    let spec = job.spec.as_ref().unwrap();
    assert_eq!(spec.ttl_seconds_after_finished, Some(3600));
    let pod = spec.template.spec.as_ref().unwrap();
    assert_eq!(pod.automount_service_account_token, Some(false));
    assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some("ghcr.io/example/loadbench:test"));
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.allow_privilege_escalation, Some(false));
    assert_eq!(sc.read_only_root_filesystem, Some(true));
    let args = c.args.as_ref().unwrap();
    assert_eq!(args[0], "coordinator");
    for needle in [
        "0.0.0.0:50051",
        "/etc/loadbench/tls/coordinator.key",
        "/etc/loadbench/spec/loadbench.yaml",
        "/etc/loadbench/policy/policy.yaml",
        "5s",
    ] {
        assert!(
            args.iter().any(|a| a == needle),
            "missing {needle}: {args:?}"
        );
    }
    // Never on argv (visible in /proc and `kubectl describe`).
    assert!(
        !args
            .iter()
            .any(|a| a == "--token" || a.contains("JOIN_TOKEN"))
    );
    // The join token comes from the Secret, never inline.
    let env = c.env.as_ref().unwrap();
    assert_eq!(env[0].name, "LOADBENCH_JOIN_TOKEN");
    let sel = env[0]
        .value_from
        .as_ref()
        .unwrap()
        .secret_key_ref
        .as_ref()
        .unwrap();
    assert_eq!(sel.name, "lt-lt1-mtls");
    assert_eq!(sel.key, "join-token");
    // Only coordinator material is projected into the pod.
    let tls = pod
        .volumes
        .as_ref()
        .unwrap()
        .iter()
        .find(|v| v.name == "tls-certs")
        .unwrap();
    let keys: Vec<&str> = tls
        .secret
        .as_ref()
        .unwrap()
        .items
        .as_ref()
        .unwrap()
        .iter()
        .map(|i| i.key.as_str())
        .collect();
    assert_eq!(keys, ["ca.crt", "coordinator.crt", "coordinator.key"]);
}

#[test]
fn worker_job_parallelism_endpoint_and_policy_flags() {
    let digest = approved_digest('a');
    let (ctx, _h) = tokio_ctx_with_config(config_with_allowed(std::slice::from_ref(&digest)));
    let lt = make_lt(serde_json::json!({ "spec": { "image": digest } }));
    let policy = OperatorPolicy {
        max_rps: Some(500),
        ..Default::default()
    };
    let coordinator = build_coordinator_job(&lt, &ctx, &policy).unwrap();
    let coordinator_container = &coordinator
        .spec
        .as_ref()
        .unwrap()
        .template
        .spec
        .as_ref()
        .unwrap()
        .containers[0];
    assert_eq!(
        coordinator_container.image.as_deref(),
        Some(approved_digest('a').as_str())
    );
    let job = build_worker_job(&lt, &ctx, &policy).unwrap();
    assert_eq!(job.metadata.name.as_deref(), Some("lt-lt1-workers"));
    let spec = job.spec.as_ref().unwrap();
    assert_eq!(spec.parallelism, Some(3));
    assert_eq!(spec.completions, Some(3));
    let pod = spec.template.spec.as_ref().unwrap();
    assert_eq!(pod.automount_service_account_token, Some(false));
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some(approved_digest('a').as_str()));
    let args = c.args.as_ref().unwrap();
    assert!(
        args.iter()
            .any(|a| a == "https://lt-lt1-coordinator.ns.svc:50051")
    );
    assert!(args.iter().any(|a| a == "$(CA_PIN_SHA256)"));
    let pos = args.iter().position(|a| a == "--max-rps").unwrap();
    assert_eq!(args[pos + 1], "500");
    let env_names: Vec<&str> = c
        .env
        .as_ref()
        .unwrap()
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(env_names, ["CA_PIN_SHA256", "LOADBENCH_JOIN_TOKEN"]);
    assert!(
        !args
            .iter()
            .any(|a| a == "--token" || a.contains("JOIN_TOKEN"))
    );
    assert_eq!(
        job.metadata.labels.as_ref().unwrap()["loadbench.dev/role"],
        "worker"
    );
}

#[test]
fn coordinator_and_ephemeral_worker_enforce_strict_assets_boundary() {
    let mut cfg = config();
    cfg.max_bundle_bytes = 262_144;
    let (ctx, _h) = tokio_ctx_with_config(cfg);

    // Without assetRefs: strict mode still enabled, zero projected asset volume.
    let lt_plain = make_lt(serde_json::json!({}));
    let coord_plain = build_coordinator_job(&lt_plain, &ctx, &OperatorPolicy::default()).unwrap();
    let coord_plain_pod = coord_plain.spec.unwrap().template.spec.unwrap();
    let coord_plain_args = coord_plain_pod.containers[0].args.as_ref().unwrap();
    assert!(
        coord_plain_args
            .iter()
            .any(|a| a == "--operator-strict-assets")
    );
    assert!(
        coord_plain_args
            .windows(2)
            .any(|w| w == ["--operator-asset-root", "/etc/loadbench/assets"])
    );
    assert!(
        coord_plain_args
            .windows(2)
            .any(|w| w == ["--max-bundle-bytes", "262144"])
    );
    assert!(!coord_plain_args.iter().any(|a| a == "--operator-asset-ref"));
    assert!(
        coord_plain_pod
            .volumes
            .unwrap()
            .iter()
            .all(|v| v.name != "assets")
    );

    // With assetRefs: coordinator mounts read-only 0440 projected volume, worker mounts none.
    let lt_assets = make_lt(serde_json::json!({
        "spec": {
            "assetRefs": [
                {
                    "name": "data",
                    "configMap": {
                        "name": "checkout-assets",
                        "items": [
                            { "key": "users.csv", "path": "users.csv" },
                            { "key": "echo.proto", "path": "protos/echo.proto" }
                        ]
                    }
                },
                {
                    "name": "creds",
                    "secret": {
                        "name": "checkout-creds",
                        "items": [{ "key": "token", "path": "aws/token" }]
                    }
                }
            ]
        }
    }));
    let coord = build_coordinator_job(&lt_assets, &ctx, &OperatorPolicy::default()).unwrap();
    let coord_pod = coord.spec.unwrap().template.spec.unwrap();
    let coord_c = &coord_pod.containers[0];
    let coord_args = coord_c.args.as_ref().unwrap();
    assert!(coord_args.iter().any(|a| a == "--operator-strict-assets"));
    assert!(
        coord_args
            .windows(2)
            .any(|w| w == ["--max-bundle-bytes", "262144"])
    );
    let ref_flags: Vec<&str> = coord_args
        .windows(2)
        .filter(|w| w[0] == "--operator-asset-ref")
        .map(|w| w[1].as_str())
        .collect();
    assert_eq!(ref_flags, vec!["creds=secret", "data=configmap"]);
    let assets_mount = coord_c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .find(|m| m.name == "assets")
        .expect("coordinator assets volumeMount");
    assert_eq!(assets_mount.mount_path, "/etc/loadbench/assets");
    assert_eq!(assets_mount.read_only, Some(true));
    let assets_vol = coord_pod
        .volumes
        .as_ref()
        .unwrap()
        .iter()
        .find(|v| v.name == "assets")
        .expect("coordinator assets volume");
    let proj = assets_vol.projected.as_ref().expect("projected volume");
    assert_eq!(proj.default_mode, Some(0o440));
    let sources = proj.sources.as_ref().unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(
        sources[0].secret.as_ref().unwrap().items.as_ref().unwrap()[0].path,
        "creds/aws/token"
    );
    assert_eq!(
        sources[1]
            .config_map
            .as_ref()
            .unwrap()
            .items
            .as_ref()
            .unwrap()[1]
            .path,
        "data/protos/echo.proto"
    );

    // Ephemeral worker Job: strict mode + matching bundle cap, ZERO scenario asset volumes.
    let worker = build_worker_job(&lt_assets, &ctx, &OperatorPolicy::default()).unwrap();
    let worker_pod = worker.spec.unwrap().template.spec.unwrap();
    let worker_c = &worker_pod.containers[0];
    let worker_args = worker_c.args.as_ref().unwrap();
    assert!(worker_args.iter().any(|a| a == "--operator-strict-assets"));
    assert!(
        worker_args
            .windows(2)
            .any(|w| w == ["--max-bundle-bytes", "262144"])
    );
    assert!(!worker_args.iter().any(|a| a == "--operator-asset-ref"));
    assert!(!worker_args.iter().any(|a| a == "--operator-asset-root"));
    let vol_names: Vec<&str> = worker_pod
        .volumes
        .as_ref()
        .unwrap()
        .iter()
        .map(|v| v.name.as_str())
        .collect();
    assert_eq!(vol_names, vec!["tls-certs", "policy", "data"]);
    let mount_names: Vec<&str> = worker_c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(mount_names, vec!["tls-certs", "policy", "data"]);
}

fn spawn_asset_preflight_api(
    mut handle: Handle,
    lt: &LoadTest,
    cm_body: Option<serde_json::Value>,
    secret_body: Option<serde_json::Value>,
) -> Recorded {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);
    let lt_json = serde_json::to_vec(lt).unwrap();
    let not_found = br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"nf"}"#.to_vec();
    tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await.unwrap().to_vec();
            rec.lock().unwrap().push((
                method.clone(),
                path.clone(),
                String::from_utf8_lossy(&body).into(),
            ));
            let (code, out) = match method.as_str() {
                "GET" if path == "/api/v1/namespaces/ns/configmaps/checkout-assets" => {
                    match &cm_body {
                        Some(v) => (200, serde_json::to_vec(v).unwrap()),
                        None => (404, not_found.clone()),
                    }
                }
                "GET" if path == "/api/v1/namespaces/ns/secrets/checkout-creds" => {
                    match &secret_body {
                        Some(v) => (200, serde_json::to_vec(v).unwrap()),
                        None => (404, not_found.clone()),
                    }
                }
                "GET" => (404, not_found.clone()),
                "POST" => (201, body),
                _ => (200, lt_json.clone()),
            };
            send.send_response(
                Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(out))
                    .unwrap(),
            );
        }
    });
    recorded
}

#[tokio::test]
async fn reconcile_valid_asset_refs_preflights_and_creates_coordinator_volume_only() {
    let lt = make_lt(serde_json::json!({
        "spec": {
            "assetRefs": [
                {
                    "name": "data",
                    "configMap": {
                        "name": "checkout-assets",
                        "items": [{ "key": "users.csv", "path": "users.csv" }]
                    }
                },
                {
                    "name": "creds",
                    "secret": {
                        "name": "checkout-creds",
                        "items": [{ "key": "token", "path": "aws/token" }]
                    }
                }
            ]
        }
    }));
    let (ctx, handle) = make_ctx(true);
    let rec = spawn_asset_preflight_api(
        handle,
        &lt,
        Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "checkout-assets", "namespace": "ns" },
            "data": { "users.csv": "id\n1\n" }
        })),
        Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "checkout-creds", "namespace": "ns" },
            "data": { "token": "c3ludGhldGlj" }
        })),
    );
    let _ = reconcile(Arc::new(lt), ctx).await.unwrap();
    assert!(has(
        &rec,
        "GET",
        "/api/v1/namespaces/ns/configmaps/checkout-assets"
    ));
    assert!(has(
        &rec,
        "GET",
        "/api/v1/namespaces/ns/secrets/checkout-creds"
    ));
    assert!(has(&rec, "POST", "/apis/batch/v1/namespaces/ns/jobs"));
    let reqs = rec.lock().unwrap();
    let coord_post = reqs
        .iter()
        .find(|(m, p, b)| {
            m == "POST"
                && p == "/apis/batch/v1/namespaces/ns/jobs"
                && b.contains("lt-lt1-coordinator")
        })
        .expect("coordinator job POST");
    assert!(coord_post.2.contains("/etc/loadbench/assets"));
    assert!(coord_post.2.contains("creds=secret"));
    assert!(coord_post.2.contains("data=configmap"));
    let worker_post = reqs
        .iter()
        .find(|(m, p, b)| {
            m == "POST" && p == "/apis/batch/v1/namespaces/ns/jobs" && b.contains("lt-lt1-workers")
        })
        .expect("worker job POST");
    assert!(worker_post.2.contains("--operator-strict-assets"));
    assert!(!worker_post.2.contains("/etc/loadbench/assets"));
}

#[tokio::test]
async fn reconcile_invalid_asset_refs_fails_before_creating_resources() {
    let lt = make_lt(serde_json::json!({
        "spec": {
            "assetRefs": [
                {
                    "name": "data",
                    "configMap": {
                        "name": "checkout-assets",
                        "items": [
                            { "key": "a", "path": "foo" },
                            { "key": "b", "path": "foo/bar" }
                        ]
                    }
                }
            ]
        }
    }));
    let (ctx, handle) = make_ctx(true);
    let rec = spawn_asset_preflight_api(handle, &lt, None, None);
    let _ = reconcile(Arc::new(lt), ctx).await.unwrap();
    let reqs = rec.lock().unwrap();
    assert!(!reqs.iter().any(|(m, _, _)| m == "POST"));
    let status_patch = reqs
        .iter()
        .find(|(m, p, _)| m == "PATCH" && p.ends_with("/status"))
        .expect("status patch");
    assert!(status_patch.2.contains("Failed"));
    assert!(status_patch.2.contains("InvalidAssetRefs"));
}

#[tokio::test]
async fn reconcile_missing_asset_key_fails_without_leaking_secret_values() {
    let secret_marker = ["synthetic", "tok", "do-not-leak"].join("-");
    let lt = make_lt(serde_json::json!({
        "spec": {
            "assetRefs": [
                {
                    "name": "creds",
                    "secret": {
                        "name": "checkout-creds",
                        "items": [{ "key": "absent-key", "path": "aws/token" }]
                    }
                }
            ]
        }
    }));
    let (ctx, handle) = make_ctx(true);
    let rec = spawn_asset_preflight_api(
        handle,
        &lt,
        None,
        Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "checkout-creds", "namespace": "ns" },
            "stringData": { "other-key": secret_marker }
        })),
    );
    let _ = reconcile(Arc::new(lt), ctx).await.unwrap();
    let reqs = rec.lock().unwrap();
    assert!(!reqs.iter().any(|(m, _, _)| m == "POST"));
    let status_patch = reqs
        .iter()
        .find(|(m, p, _)| m == "PATCH" && p.ends_with("/status"))
        .expect("status patch");
    assert!(status_patch.2.contains("Failed"));
    assert!(status_patch.2.contains("MissingAssetRef"));
    assert!(!status_patch.2.contains(&secret_marker));
}

#[test]
fn omitted_image_uses_operator_default_for_coordinator_and_worker() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({}));
    for job in [
        build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).unwrap(),
        build_worker_job(&lt, &ctx, &OperatorPolicy::default()).unwrap(),
    ] {
        let pod = job.spec.as_ref().unwrap().template.spec.as_ref().unwrap();
        assert_eq!(
            pod.containers[0].image.as_deref(),
            Some("ghcr.io/example/loadbench:test")
        );
    }
}

#[test]
fn loadtest_image_override_requires_exact_operator_allowlist_entry() {
    let approved = approved_digest('a');
    let (ctx, _h) = tokio_ctx_with_config(config_with_allowed(&[approved]));
    let hex_a = "a".repeat(64);
    let unknown = approved_digest('b');
    for image in [
        "ghcr.io/example/loadbench:latest".to_string(),
        "ghcr.io/example/loadbench".to_string(),
        format!("ghcr.io/example/loadbench:v1@sha256:{hex_a}"),
        format!("ghcr.io/example/loadbench@sha256:{}", "a".repeat(63)),
        format!("ghcr.io/example/loadbench@sha256:{}", "z".repeat(64)),
        unknown,
    ] {
        let lt = make_lt(serde_json::json!({ "spec": { "image": image } }));
        assert!(
            build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).is_err(),
            "coordinator accepted {image}"
        );
        assert!(
            build_worker_job(&lt, &ctx, &OperatorPolicy::default()).is_err(),
            "worker accepted {image}"
        );
    }
}

#[test]
fn service_selects_coordinator_pods() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({}));
    let svc = build_coordinator_service(&lt, &ctx, &OperatorPolicy::default()).unwrap();
    assert_eq!(svc.metadata.name.as_deref(), Some("lt-lt1-coordinator"));
    assert_eq!(
        svc.metadata.owner_references.as_ref().unwrap()[0].uid,
        "uid-1"
    );
    let spec = svc.spec.unwrap();
    assert_eq!(spec.cluster_ip.as_deref(), Some("None"));
    let sel = spec.selector.unwrap();
    assert_eq!(sel["loadbench.dev/loadtest"], "lt1");
    assert_eq!(sel["loadbench.dev/role"], "coordinator");
    assert_eq!(spec.ports.unwrap()[0].port, 50051);
}

#[test]
fn invalid_worker_count_is_rejected() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({ "spec": { "workers": 0 } }));
    assert!(build_worker_job(&lt, &ctx, &OperatorPolicy::default()).is_err());
    let lt = make_lt(serde_json::json!({ "spec": { "workers": 1001 } }));
    assert!(build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).is_err());
}

/// Builder tests need a `Context` (and thus a `Client`) but no runtime activity.
fn tokio_ctx() -> (Arc<Context>, Handle) {
    tokio_ctx_with_config(config())
}

fn tokio_ctx_with_config(config: OperatorConfig) -> (Arc<Context>, Handle) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();
    make_ctx_with_policy_and_config(true, OperatorPolicy::default(), config)
}

#[tokio::test]
async fn reconcile_creates_children_and_finalizer() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({}));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();

    let reqs = rec.lock().unwrap().clone();
    let fin = reqs
        .iter()
        .find(|(m, p, _)| {
            m == "PATCH" && p == "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1"
        })
        .expect("finalizer patch");
    assert!(fin.2.contains(FINALIZER));
    assert!(has(&rec, "POST", "/api/v1/namespaces/ns/secrets"));
    assert!(has(&rec, "POST", "/api/v1/namespaces/ns/services"));
    let jobs: Vec<_> = reqs
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == "/apis/batch/v1/namespaces/ns/jobs")
        .collect();
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().any(|j| j.2.contains("lt-lt1-coordinator")));
    assert!(jobs.iter().any(|j| j.2.contains("lt-lt1-workers")));
    let secret = reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p.ends_with("/secrets"))
        .unwrap();
    assert!(secret.2.contains("uid-1"), "secret carries owner ref");
    assert!(!secret.2.contains("loadbench-cluster-ca-key"));
    let st_patch = reqs
        .iter()
        .find(|(m, p, _)| {
            m == "PATCH" && p == "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1/status"
        })
        .expect("status patch");
    let st_json: serde_json::Value = serde_json::from_str(&st_patch.2).unwrap();
    let status = &st_json["status"];
    assert_eq!(status["phase"], "Provisioning");
    assert!(status["startTime"].is_string());
    assert!(status.get("completionTime").is_none());
    let ready = status["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "Ready")
        .expect("Ready condition");
    assert_eq!(ready["status"], "False");
    assert_eq!(ready["reason"], "Provisioning");
    assert_eq!(ready["observedGeneration"], 2);
}

#[tokio::test]
async fn reconcile_rejects_unapproved_image_before_creating_children() {
    let approved = approved_digest('a');
    let (ctx, handle) = make_ctx_with_policy_and_config(
        true,
        OperatorPolicy::default(),
        config_with_allowed(&[approved]),
    );
    let lt = make_lt(serde_json::json!({
        "spec": { "image": "ghcr.io/example/loadbench:latest" }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();

    let reqs = rec.lock().unwrap().clone();
    assert!(
        !reqs.iter().any(|(m, _, _)| m == "POST"),
        "invalid image must not create Secrets, Services, Jobs, or ConfigMaps: {reqs:?}"
    );
    let st_patch = reqs
        .iter()
        .find(|(m, p, _)| {
            m == "PATCH" && p == "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1/status"
        })
        .expect("failed status patch");
    let st_json: serde_json::Value = serde_json::from_str(&st_patch.2).unwrap();
    let status = &st_json["status"];
    assert_eq!(status["phase"], "Failed");
    assert!(
        status["message"]
            .as_str()
            .unwrap()
            .contains("exact immutable digest"),
        "status message: {}",
        status["message"]
    );
    let ready = status["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "Ready")
        .expect("Ready condition");
    assert_eq!(ready["reason"], "InvalidSpec");
}

#[tokio::test]
async fn reconcile_with_cluster_ref_uses_pool_secret_and_service() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({
        "spec": { "clusterRef": "pool1" },
        "metadata": { "finalizers": [FINALIZER] }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    let reqs = rec.lock().unwrap().clone();
    // The pool is claimed (GET + status PATCH with the LoadTest name).
    assert!(has(
        &rec,
        "GET",
        "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/pool1"
    ));
    let claim = reqs
        .iter()
        .find(|(m, p, _)| m == "PATCH" && p.ends_with("/loadtestclusters/pool1/status"))
        .expect("claim patch");
    assert!(claim.2.contains("lt1"), "claim body: {}", claim.2);
    // No per-run CA / Secret: the pool's Secret is used.
    assert!(
        !reqs
            .iter()
            .any(|(m, p, _)| m == "POST" && p.ends_with("/secrets"))
    );
    // No worker Job; the pool's coordinator Job + Service are created, owned by the LoadTest.
    let jobs: Vec<_> = reqs
        .iter()
        .filter(|(m, p, _)| m == "POST" && p.ends_with("/jobs"))
        .collect();
    assert_eq!(jobs.len(), 1);
    let job: serde_json::Value = serde_json::from_str(&jobs[0].2).unwrap();
    assert_eq!(job["metadata"]["name"], "ltc-pool1-coordinator");
    assert_eq!(job["metadata"]["ownerReferences"][0]["kind"], "LoadTest");
    assert_eq!(job["metadata"]["ownerReferences"][0]["uid"], "uid-1");
    let pod = &job["spec"]["template"]["spec"];
    let tls = pod["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "tls-certs")
        .unwrap();
    assert_eq!(tls["secret"]["secretName"], "ltc-pool1-mtls");
    let env = &pod["containers"][0]["env"][0];
    assert_eq!(env["name"], "LOADBENCH_JOIN_TOKEN");
    assert_eq!(env["valueFrom"]["secretKeyRef"]["name"], "ltc-pool1-mtls");
    let svc = reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p.ends_with("/services"))
        .expect("service");
    let svc: serde_json::Value = serde_json::from_str(&svc.2).unwrap();
    assert_eq!(svc["metadata"]["name"], "ltc-pool1-coordinator");
    assert_eq!(svc["metadata"]["ownerReferences"][0]["uid"], "uid-1");
    assert_eq!(svc["spec"]["clusterIP"], "None");
}

#[tokio::test]
async fn reconcile_delete_with_cluster_ref_keeps_pool_secret() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({
        "spec": { "clusterRef": "pool1" },
        "metadata": {
            "deletionTimestamp": "2026-01-01T00:00:00Z",
            "finalizers": [FINALIZER]
        }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    assert!(has(
        &rec,
        "DELETE",
        "/apis/batch/v1/namespaces/ns/jobs/ltc-pool1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/services/ltc-pool1-coordinator"
    ));
    let reqs = rec.lock().unwrap().clone();
    assert!(
        !reqs
            .iter()
            .any(|(m, p, _)| m == "DELETE" && p.contains("/secrets/"))
    );
}

#[tokio::test]
async fn reconcile_delete_cleans_children_and_drops_finalizer() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({
        "metadata": {
            "deletionTimestamp": "2026-01-01T00:00:00Z",
            "finalizers": [FINALIZER]
        }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    assert!(has(
        &rec,
        "DELETE",
        "/apis/batch/v1/namespaces/ns/jobs/lt-lt1-workers"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/apis/batch/v1/namespaces/ns/jobs/lt-lt1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/services/lt-lt1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/secrets/lt-lt1-mtls"
    ));
    let reqs = rec.lock().unwrap().clone();
    let patch = reqs.iter().find(|(m, _, _)| m == "PATCH").unwrap();
    assert!(patch.2.contains(r#""finalizers":[]"#), "body: {}", patch.2);
    assert!(!reqs.iter().any(|(m, _, _)| m == "POST"));
}

#[tokio::test]
async fn reconcile_does_nothing_when_not_leader() {
    let (ctx, handle) = make_ctx(false);
    let lt = make_lt(serde_json::json!({}));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    assert!(rec.lock().unwrap().is_empty());
}

#[tokio::test]
async fn policy_config_map_ref_narrows_policy_for_coordinator_and_workers() {
    let (ctx, handle) = make_ctx_with_policy(
        true,
        OperatorPolicy {
            max_rps: Some(10_000),
            max_in_flight: Some(64),
            operator_managed: true,
            ..Default::default()
        },
    );
    let lt = make_lt(serde_json::json!({
        "spec": { "policyConfigMapRef": "narrow-policy" },
        "metadata": { "finalizers": [FINALIZER] }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    let reqs = rec.lock().unwrap().clone();
    assert!(has(
        &rec,
        "GET",
        "/api/v1/namespaces/ns/configmaps/narrow-policy"
    ));
    // The generated per-run policy ConfigMap carries the intersection (never widened).
    let cm = reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p.ends_with("/configmaps"))
        .expect("per-run policy ConfigMap");
    let cm: serde_json::Value = serde_json::from_str(&cm.2).unwrap();
    assert_eq!(cm["metadata"]["name"], "lt-lt1-policy");
    assert_eq!(cm["metadata"]["ownerReferences"][0]["uid"], "uid-1");
    let eff = OperatorPolicy::from_yaml_str(cm["data"]["policy.yaml"].as_str().unwrap()).unwrap();
    assert_eq!(eff.max_rps, Some(100));
    assert_eq!(eff.max_in_flight, Some(64));

    let jobs: Vec<serde_json::Value> = reqs
        .iter()
        .filter(|(m, p, _)| m == "POST" && p.ends_with("/jobs"))
        .map(|(_, _, b)| serde_json::from_str(b).unwrap())
        .collect();
    assert_eq!(jobs.len(), 2);
    for job in &jobs {
        let pod = &job["spec"]["template"]["spec"];
        let pol = pod["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "policy")
            .unwrap();
        assert_eq!(
            pol["configMap"]["name"], "lt-lt1-policy",
            "{}",
            job["metadata"]["name"]
        );
    }
    let worker = jobs
        .iter()
        .find(|j| j["metadata"]["name"] == "lt-lt1-workers")
        .unwrap();
    let args: Vec<&str> = worker["spec"]["template"]["spec"]["containers"][0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    let pos = args.iter().position(|a| *a == "--max-rps").unwrap();
    assert_eq!(args[pos + 1], "100");
}

#[tokio::test]
async fn missing_policy_config_map_ref_fails_the_load_test() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({
        "spec": { "policyConfigMapRef": "does-not-exist" },
        "metadata": { "finalizers": [FINALIZER] }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();
    let reqs = rec.lock().unwrap().clone();
    assert!(
        !reqs
            .iter()
            .any(|(m, p, _)| m == "POST" && p.ends_with("/jobs"))
    );
    let st = reqs
        .iter()
        .find(|(m, p, _)| m == "PATCH" && p.ends_with("/loadtests/lt1/status"))
        .expect("status patch");
    let st_json: serde_json::Value = serde_json::from_str(&st.2).unwrap();
    let status = &st_json["status"];
    assert_eq!(status["phase"], "Failed");
    assert!(status.get("startTime").is_none());
    assert!(status["completionTime"].is_string());
    let conds = status["conditions"].as_array().unwrap();
    let ready = conds.iter().find(|c| c["type"] == "Ready").unwrap();
    assert_eq!(ready["status"], "False");
    let failed = conds.iter().find(|c| c["type"] == "Failed").unwrap();
    assert_eq!(failed["status"], "True");
    assert_eq!(failed["reason"], "PolicyConfigMapError");
}

#[test]
fn pooled_coordinator_pods_match_network_policy_coordinator_selector() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({ "spec": { "clusterRef": "pool1" } }));
    let job = build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).unwrap();
    let labels = job.spec.unwrap().template.metadata.unwrap().labels.unwrap();
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/k8s/networkpolicy.yaml"
    ))
    .unwrap();
    // `loadbench-coordinator-ingress` selects name=loadbench, component=coordinator.
    assert!(text.contains("app.kubernetes.io/component: coordinator"));
    assert_eq!(labels["app.kubernetes.io/name"], "loadbench");
    assert_eq!(labels["app.kubernetes.io/component"], "coordinator");
}

#[tokio::test]
async fn reconcile_clears_status_tasks_when_not_leader() {
    struct DropNotify(Arc<Notify>);
    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let (ctx, handle) = make_ctx(false);
    let lt = make_lt(serde_json::json!({}));
    let rec = spawn_fake_api(handle, &lt);

    let dropped = Arc::new(Notify::new());
    let guard = DropNotify(Arc::clone(&dropped));
    let task = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    ctx.status_tasks
        .lock()
        .await
        .insert("ns/lt1".to_string(), task);

    reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();

    tokio::time::timeout(Duration::from_secs(1), dropped.notified())
        .await
        .expect("standby reconcile must abort status sync tasks");
    assert!(ctx.status_tasks.lock().await.is_empty());
    assert!(rec.lock().unwrap().is_empty());
}

struct StatefulPoolServer {
    cluster: serde_json::Value,
    rv: u64,
    jobs: HashMap<String, serde_json::Value>,
    services: HashMap<String, serde_json::Value>,
    secrets: HashMap<String, serde_json::Value>,
    loadtests: HashMap<String, serde_json::Value>,
    log: Vec<(String, String)>,
    status_patches: Vec<(String, serde_json::Value)>,
}

fn json_resp(code: u16, body: &serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn status_err(code: u16, reason: &str) -> Response<Body> {
    json_resp(
        code,
        &serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": reason,
            "code": code,
            "message": reason,
        }),
    )
}

fn spawn_stateful_pool_api(mut handle: Handle) -> Arc<Mutex<StatefulPoolServer>> {
    let state = Arc::new(Mutex::new(StatefulPoolServer {
        cluster: serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTestCluster",
            "metadata": {
                "name": "pool1",
                "namespace": "ns",
                "uid": "uid-pool",
                "resourceVersion": "1"
            },
            "spec": { "poolSize": 3 },
            "status": { "phase": "Ready", "runsCompleted": 0 }
        }),
        rv: 1,
        jobs: HashMap::new(),
        services: HashMap::new(),
        secrets: HashMap::new(),
        loadtests: HashMap::new(),
        log: Vec::new(),
        status_patches: Vec::new(),
    }));
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await.unwrap().to_vec();
            let mut s = st.lock().unwrap();
            s.log.push((method.clone(), path.clone()));

            let resp = match (method.as_str(), path.as_str()) {
                ("GET", "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/pool1") => {
                    json_resp(200, &s.cluster)
                }
                (
                    "PATCH",
                    "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/pool1/status",
                ) => {
                    let patch: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let cur_rv = s.cluster["metadata"]["resourceVersion"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    if let Some(req_rv) = patch["metadata"]["resourceVersion"].as_str()
                        && req_rv != cur_rv
                    {
                        send.send_response(status_err(409, "Conflict"));
                        continue;
                    }
                    s.rv += 1;
                    s.cluster["metadata"]["resourceVersion"] = serde_json::json!(s.rv.to_string());
                    if let Some(patch_st) = patch["status"].as_object() {
                        let dst = s.cluster["status"].as_object_mut().unwrap();
                        for (k, v) in patch_st {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                    json_resp(200, &s.cluster)
                }
                ("GET", p) if p.starts_with("/apis/batch/v1/namespaces/ns/jobs/") => {
                    let name = p.rsplit('/').next().unwrap();
                    match s.jobs.get(name) {
                        Some(job) => json_resp(200, job),
                        None => status_err(404, "NotFound"),
                    }
                }
                ("POST", "/apis/batch/v1/namespaces/ns/jobs") => {
                    let obj: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let name = obj["metadata"]["name"].as_str().unwrap().to_string();
                    if let std::collections::hash_map::Entry::Vacant(e) = s.jobs.entry(name) {
                        e.insert(obj.clone());
                        json_resp(201, &obj)
                    } else {
                        status_err(409, "AlreadyExists")
                    }
                }
                ("DELETE", p) if p.starts_with("/apis/batch/v1/namespaces/ns/jobs/") => {
                    let name = p.rsplit('/').next().unwrap();
                    if s.jobs.remove(name).is_some() {
                        json_resp(
                            200,
                            &serde_json::json!({
                                "kind": "Status", "apiVersion": "v1", "status": "Success", "code": 200
                            }),
                        )
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("GET", p) if p.starts_with("/api/v1/namespaces/ns/secrets/") => {
                    let name = p.rsplit('/').next().unwrap();
                    match s.secrets.get(name) {
                        Some(sec) => json_resp(200, sec),
                        None => status_err(404, "NotFound"),
                    }
                }
                ("POST", "/api/v1/namespaces/ns/secrets") => {
                    let obj: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let name = obj["metadata"]["name"].as_str().unwrap().to_string();
                    if let std::collections::hash_map::Entry::Vacant(e) = s.secrets.entry(name) {
                        e.insert(obj.clone());
                        json_resp(201, &obj)
                    } else {
                        status_err(409, "AlreadyExists")
                    }
                }
                ("GET", p) if p.starts_with("/api/v1/namespaces/ns/services/") => {
                    let name = p.rsplit('/').next().unwrap();
                    match s.services.get(name) {
                        Some(svc) => json_resp(200, svc),
                        None => status_err(404, "NotFound"),
                    }
                }
                ("POST", "/api/v1/namespaces/ns/services") => {
                    let obj: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let name = obj["metadata"]["name"].as_str().unwrap().to_string();
                    if let std::collections::hash_map::Entry::Vacant(e) = s.services.entry(name) {
                        e.insert(obj.clone());
                        json_resp(201, &obj)
                    } else {
                        status_err(409, "AlreadyExists")
                    }
                }
                ("DELETE", p) if p.starts_with("/api/v1/namespaces/ns/services/") => {
                    let name = p.rsplit('/').next().unwrap();
                    if s.services.remove(name).is_some() {
                        json_resp(
                            200,
                            &serde_json::json!({
                                "kind": "Status", "apiVersion": "v1", "status": "Success", "code": 200
                            }),
                        )
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("GET", p)
                    if p.starts_with("/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/") =>
                {
                    let name = p.rsplit('/').next().unwrap();
                    match s.loadtests.get(name) {
                        Some(lt) => json_resp(200, lt),
                        None => status_err(404, "NotFound"),
                    }
                }
                ("PATCH", p)
                    if p.starts_with("/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/")
                        && p.ends_with("/status") =>
                {
                    let name = p
                        .strip_prefix("/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/")
                        .unwrap()
                        .strip_suffix("/status")
                        .unwrap();
                    let patch: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    s.status_patches.push((name.to_string(), patch.clone()));
                    let next_rv = {
                        s.rv += 1;
                        s.rv.to_string()
                    };
                    if let Some(lt) = s.loadtests.get_mut(name) {
                        if let Some(req_rv) = patch["metadata"]["resourceVersion"].as_str()
                            && let Some(cur_rv) = lt["metadata"]["resourceVersion"].as_str()
                            && req_rv != cur_rv
                        {
                            send.send_response(status_err(409, "Conflict"));
                            continue;
                        }
                        lt["metadata"]["resourceVersion"] = serde_json::json!(next_rv);
                        if let Some(patch_st) = patch["status"].as_object() {
                            if !lt["status"].is_object() {
                                lt["status"] = serde_json::json!({});
                            }
                            let dst = lt["status"].as_object_mut().unwrap();
                            for (k, v) in patch_st {
                                if v.is_null() {
                                    dst.remove(k);
                                } else {
                                    dst.insert(k.clone(), v.clone());
                                }
                            }
                        } else {
                            lt["status"] = patch["status"].clone();
                        }
                        json_resp(200, lt)
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("PATCH", p)
                    if p.starts_with("/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/") =>
                {
                    let name = p.rsplit('/').next().unwrap();
                    let patch: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    if let Some(lt) = s.loadtests.get_mut(name) {
                        if let Some(fins) = patch["metadata"]["finalizers"].as_array() {
                            lt["metadata"]["finalizers"] = serde_json::Value::Array(fins.clone());
                        }
                        json_resp(200, lt)
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                _ => status_err(404, "NotFound"),
            };
            send.send_response(resp);
        }
    });
    state
}

#[tokio::test]
async fn pooled_sequential_loadtests_release_and_reuse_cluster() {
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);

    let lt1_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 3,
            "clusterRef": "pool1"
        }
    });
    let lt2_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt2", "namespace": "ns", "uid": "uid-2", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 3,
            "clusterRef": "pool1"
        }
    });
    {
        let mut s = state.lock().unwrap();
        s.loadtests.insert("lt1".to_string(), lt1_val.clone());
        s.loadtests.insert("lt2".to_string(), lt2_val.clone());
    }

    // 1. lt1 claims pool1 and creates pool1-coordinator Job & Service.
    let lt1: LoadTest = serde_json::from_value(lt1_val).unwrap();
    reconcile(Arc::new(lt1), Arc::clone(&ctx)).await.unwrap();
    {
        let s = state.lock().unwrap();
        assert_eq!(s.cluster["status"]["activeLoadTest"], "lt1");
        assert_eq!(s.cluster["status"]["phase"], "Busy");
        assert_eq!(
            s.jobs["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-1"
        );
        assert_eq!(
            s.services["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-1"
        );
    }
    assert!(ctx.status_tasks.lock().await.contains_key("ns/lt1"));

    // 2. lt2 reconciles while lt1 holds pool1 -> stays Pending without touching pool1-coordinator.
    let lt2: LoadTest = serde_json::from_value(lt2_val).unwrap();
    reconcile(Arc::new(lt2.clone()), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = state.lock().unwrap();
        assert_eq!(s.cluster["status"]["activeLoadTest"], "lt1");
        assert_eq!(s.loadtests["lt2"]["status"]["phase"], "Pending");
        assert_eq!(
            s.jobs["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-1"
        );
    }

    // 3. lt1 finishes (Succeeded, NO deletionTimestamp) -> stops status sync, deletes
    //    pool1-coordinator Job & Service BEFORE releasing pool1, keeps lt1 intact.
    let lt1_done: LoadTest = {
        let mut s = state.lock().unwrap();
        s.log.clear();
        let entry = s.loadtests.get_mut("lt1").unwrap();
        entry["status"] = serde_json::json!({ "phase": "Succeeded", "runId": "uid-1" });
        serde_json::from_value(entry.clone()).unwrap()
    };
    reconcile(Arc::new(lt1_done.clone()), Arc::clone(&ctx))
        .await
        .unwrap();
    assert!(!ctx.status_tasks.lock().await.contains_key("ns/lt1"));
    {
        let s = state.lock().unwrap();
        assert!(s.jobs.is_empty());
        assert!(s.services.is_empty());
        assert!(s.cluster["status"]["activeLoadTest"].is_null());
        assert_eq!(s.cluster["status"]["phase"], "Ready");
        assert_eq!(s.cluster["status"]["runsCompleted"], 1);
        assert!(s.loadtests.contains_key("lt1"));
        assert_eq!(s.loadtests["lt1"]["metadata"]["finalizers"][0], FINALIZER);
        assert!(
            !s.log
                .iter()
                .any(|(m, p)| m == "DELETE" && p.ends_with("/loadtests/lt1"))
        );
        let del_job_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "DELETE" && p.ends_with("/jobs/ltc-pool1-coordinator"))
            .expect("delete job");
        let del_svc_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "DELETE" && p.ends_with("/services/ltc-pool1-coordinator"))
            .expect("delete svc");
        let release_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "PATCH" && p.ends_with("/loadtestclusters/pool1/status"))
            .expect("release patch");
        assert!(del_job_idx < release_idx && del_svc_idx < release_idx);
    }

    // 4. Reconciling terminal lt1 again is idempotent (runsCompleted stays 1, nothing created).
    reconcile(Arc::new(lt1_done.clone()), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = state.lock().unwrap();
        assert_eq!(s.cluster["status"]["runsCompleted"], 1);
        assert!(s.jobs.is_empty());
        assert!(s.services.is_empty());
    }

    // 5. Now lt2 claims pool1 and creates fresh pool1-coordinator Job & Service with 201 (no 409).
    let lt2_pending: LoadTest = {
        let s = state.lock().unwrap();
        serde_json::from_value(s.loadtests["lt2"].clone()).unwrap()
    };
    reconcile(Arc::new(lt2_pending), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = state.lock().unwrap();
        assert_eq!(s.cluster["status"]["activeLoadTest"], "lt2");
        assert_eq!(s.cluster["status"]["phase"], "Busy");
        assert_eq!(
            s.jobs["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
        assert_eq!(
            s.services["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
        assert_eq!(s.loadtests["lt2"]["status"]["phase"], "Provisioning");
    }

    // 6. Reconciling terminal lt1 (and even deleting lt1!) while lt2 holds pool1 never clobbers
    //    lt2's coordinator Job/Service or pool claim.
    reconcile(Arc::new(lt1_done), Arc::clone(&ctx))
        .await
        .unwrap();
    let mut lt1_deleting: LoadTest = {
        let s = state.lock().unwrap();
        serde_json::from_value(s.loadtests["lt1"].clone()).unwrap()
    };
    lt1_deleting.metadata.deletion_timestamp =
        Some(serde_json::from_str("\"2026-01-01T00:00:00Z\"").unwrap());
    reconcile(Arc::new(lt1_deleting), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = state.lock().unwrap();
        assert_eq!(s.cluster["status"]["activeLoadTest"], "lt2");
        assert_eq!(s.cluster["status"]["runsCompleted"], 1);
        assert_eq!(
            s.jobs["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
        assert_eq!(
            s.services["ltc-pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
    }
}

#[tokio::test]
async fn pooled_terminal_phases_failed_and_stopped_release_cluster() {
    for phase in ["Failed", "Stopped"] {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);
        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 3,
                "clusterRef": "pool1"
            }
        });
        state
            .lock()
            .unwrap()
            .loadtests
            .insert("lt1".to_string(), lt_val.clone());

        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
        assert_eq!(
            state.lock().unwrap().cluster["status"]["activeLoadTest"],
            "lt1"
        );

        let lt_term: LoadTest = {
            let mut s = state.lock().unwrap();
            let entry = s.loadtests.get_mut("lt1").unwrap();
            entry["status"] = serde_json::json!({ "phase": phase, "runId": "uid-1" });
            serde_json::from_value(entry.clone()).unwrap()
        };
        reconcile(Arc::new(lt_term), Arc::clone(&ctx))
            .await
            .unwrap();

        let s = state.lock().unwrap();
        assert!(s.jobs.is_empty(), "phase={phase}");
        assert!(s.services.is_empty(), "phase={phase}");
        assert!(
            s.cluster["status"]["activeLoadTest"].is_null(),
            "phase={phase}"
        );
        assert_eq!(s.cluster["status"]["phase"], "Ready", "phase={phase}");
        assert_eq!(s.cluster["status"]["runsCompleted"], 1, "phase={phase}");
    }
}

#[tokio::test]
async fn build_policy_configmap_preserves_none_vs_empty_allow_hosts_roundtrip() {
    use loadbench_core::config::SafetyConfig;
    use loadbench_operator::policy::effective_policy_for;

    let lt = make_lt(serde_json::json!({}));
    let (ctx, _handle) = make_ctx(true);

    // 1. allow_hosts: None stays None (unrestricted) across ConfigMap serialization and reload.
    let unrestricted = OperatorPolicy {
        allow_hosts: None,
        operator_managed: true,
        ..Default::default()
    };
    let cm_none = build_policy_configmap(&lt, &ctx, &unrestricted).unwrap();
    let yaml_none = cm_none.data.unwrap().remove(POLICY_CONFIGMAP_KEY).unwrap();
    let parsed_none = OperatorPolicy::from_yaml_str(&yaml_none).unwrap();
    assert_eq!(parsed_none.allow_hosts, None);
    assert!(
        !parsed_none
            .intersect(&SafetyConfig::default())
            .deny_all_hosts
    );

    // 2. Disjoint narrowing produces Some(vec![]) and stays Some(vec![]) (deny-all) after round-trip.
    let base = OperatorPolicy {
        allow_hosts: Some(vec!["a.example".to_string()]),
        operator_managed: true,
        ..Default::default()
    };
    let narrow = OperatorPolicy {
        allow_hosts: Some(vec!["b.example".to_string()]),
        ..Default::default()
    };
    let disjoint = effective_policy_for(&base, Some(&narrow));
    assert_eq!(disjoint.allow_hosts, Some(Vec::new()));

    let cm_empty = build_policy_configmap(&lt, &ctx, &disjoint).unwrap();
    let yaml_empty = cm_empty.data.unwrap().remove(POLICY_CONFIGMAP_KEY).unwrap();
    let parsed_empty = OperatorPolicy::from_yaml_str(&yaml_empty).unwrap();
    assert_eq!(parsed_empty.allow_hosts, Some(Vec::new()));
    let effective = parsed_empty.intersect(&SafetyConfig::default());
    assert!(effective.deny_all_hosts);
    assert!(!effective.is_host_allowed("a.example"));
}

#[test]
fn loadtest_run_id_prefers_uid_and_falls_back_to_name() {
    let with_uid = make_lt(serde_json::json!({}));
    assert_eq!(loadtest_run_id(&with_uid), "uid-1");

    let padded_uid = make_lt(serde_json::json!({ "metadata": { "uid": "  uid-trimmed  " } }));
    assert_eq!(loadtest_run_id(&padded_uid), "uid-trimmed");

    let empty_uid = make_lt(serde_json::json!({ "metadata": { "uid": "   " } }));
    assert_eq!(loadtest_run_id(&empty_uid), "lt1");

    let mut none_uid = make_lt(serde_json::json!({}));
    none_uid.metadata.uid = None;
    assert_eq!(loadtest_run_id(&none_uid), "lt1");
}

#[test]
fn coordinator_job_run_id_parses_both_flag_forms() {
    use k8s_openapi::api::batch::v1::{Job, JobSpec};
    use k8s_openapi::api::core::v1::{Container, PodSpec, PodTemplateSpec};

    let make_job = |containers: Vec<Container>| Job {
        spec: Some(JobSpec {
            template: PodTemplateSpec {
                spec: Some(PodSpec {
                    containers,
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };

    let split_form = make_job(vec![Container {
        name: "coordinator".to_string(),
        args: Some(vec![
            "coordinator".to_string(),
            "--run-id".to_string(),
            "  legacy-split  ".to_string(),
        ]),
        ..Default::default()
    }]);
    assert_eq!(
        coordinator_job_run_id(&split_form).as_deref(),
        Some("legacy-split")
    );

    let eq_form = make_job(vec![Container {
        name: "other".to_string(),
        args: Some(vec!["--run-id=legacy-eq".to_string()]),
        ..Default::default()
    }]);
    assert_eq!(
        coordinator_job_run_id(&eq_form).as_deref(),
        Some("legacy-eq")
    );

    let prefers_coordinator = make_job(vec![
        Container {
            name: "sidecar".to_string(),
            args: Some(vec!["--run-id=wrong".to_string()]),
            ..Default::default()
        },
        Container {
            name: "coordinator".to_string(),
            args: Some(vec!["--run-id".to_string(), "right".to_string()]),
            ..Default::default()
        },
    ]);
    assert_eq!(
        coordinator_job_run_id(&prefers_coordinator).as_deref(),
        Some("right")
    );

    let empty_vals = make_job(vec![Container {
        name: "coordinator".to_string(),
        args: Some(vec![
            "--run-id".to_string(),
            "   ".to_string(),
            "--run-id=".to_string(),
        ]),
        ..Default::default()
    }]);
    assert_eq!(coordinator_job_run_id(&empty_vals), None);
}

#[tokio::test]
async fn reconcile_unifies_coordinator_job_run_id_and_status_run_id() {
    let (ctx, handle) = make_ctx(true);
    let lt = make_lt(serde_json::json!({
        "metadata": { "name": "lt1", "uid": "uid-1", "finalizers": [FINALIZER] }
    }));
    let rec = spawn_fake_api(handle, &lt);
    reconcile(Arc::new(lt), ctx).await.unwrap();

    let reqs = rec.lock().unwrap().clone();
    let coord_post = reqs
        .iter()
        .find(|(m, p, b)| m == "POST" && p.ends_with("/jobs") && b.contains("lt-lt1-coordinator"))
        .expect("coordinator Job POST");
    let job: k8s_openapi::api::batch::v1::Job = serde_json::from_str(&coord_post.2).unwrap();
    let job_run_id = coordinator_job_run_id(&job).expect("coordinator Job --run-id");
    assert_eq!(job_run_id, "uid-1");

    let st_patch = reqs
        .iter()
        .find(|(m, p, _)| m == "PATCH" && p.ends_with("/loadtests/lt1/status"))
        .expect("status PATCH");
    let st_json: serde_json::Value = serde_json::from_str(&st_patch.2).unwrap();
    assert_eq!(st_json["status"]["runId"], "uid-1");
    assert_eq!(
        st_json["status"]["runId"].as_str(),
        Some(job_run_id.as_str())
    );
}

#[tokio::test]
async fn reconcile_recovers_run_id_from_existing_immutable_coordinator_job() {
    struct DropNotify(Arc<Notify>);
    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let make_existing_job = || {
        serde_json::json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": { "name": "ltc-pool1-coordinator", "namespace": "ns" },
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{
                            "name": "coordinator",
                            "args": ["coordinator", "--run-id", "legacy-run-id"]
                        }]
                    }
                }
            }
        })
    };

    // Case 1: Pending LoadTest hits 409 on existing immutable Job -> transitions to Provisioning
    // with status.runId == "legacy-run-id" BEFORE status_tasks is spawned.
    {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);
        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 3,
                "clusterRef": "pool1"
            }
        });
        {
            let mut s = state.lock().unwrap();
            s.jobs
                .insert("ltc-pool1-coordinator".to_string(), make_existing_job());
            s.loadtests.insert("lt1".to_string(), lt_val.clone());
        }

        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();

        tokio::task::yield_now().await;
        assert!(ctx.status_tasks.lock().await.contains_key("ns/lt1"));
        let s = state.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Provisioning");
        assert_eq!(s.loadtests["lt1"]["status"]["runId"], "legacy-run-id");
        let patch_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "PATCH" && p.ends_with("/loadtests/lt1/status"))
            .expect("status PATCH");
        if let Some(get_lt_idx) = s
            .log
            .iter()
            .position(|(m, p)| m == "GET" && p.ends_with("/loadtests/lt1"))
        {
            assert!(
                patch_idx < get_lt_idx,
                "status PATCH must happen before status sync reads LoadTest"
            );
        }
    }

    // Case 2: Already-Provisioning LoadTest with missing or mismatched status.runId recovers
    // to "legacy-run-id", keeps phase Provisioning, and restarts status sync.
    for initial_status in [
        serde_json::json!({ "phase": "Provisioning" }),
        serde_json::json!({ "phase": "Provisioning", "runId": "uid-1" }),
    ] {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);
        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 3,
                "clusterRef": "pool1"
            },
            "status": initial_status
        });
        {
            let mut s = state.lock().unwrap();
            s.jobs
                .insert("ltc-pool1-coordinator".to_string(), make_existing_job());
            s.loadtests.insert("lt1".to_string(), lt_val.clone());
        }

        let dropped = Arc::new(Notify::new());
        let guard = DropNotify(Arc::clone(&dropped));
        let stale_task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        ctx.status_tasks
            .lock()
            .await
            .insert("ns/lt1".to_string(), stale_task);

        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("stale status sync task must be aborted on runId recovery");
        assert!(ctx.status_tasks.lock().await.contains_key("ns/lt1"));

        let s = state.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Provisioning");
        assert_eq!(s.loadtests["lt1"]["status"]["runId"], "legacy-run-id");
    }

    // Case 3: Running LoadTest with existing metrics (`rps: 42.5`) and mismatched `runId`
    // aborts stale status sync BEFORE sending a narrow merge patch updating ONLY `runId` and
    // `observedGeneration`, preserving `phase == "Running"` and `rps == 42.5`, then restarts sync.
    {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);
        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 2,
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 3,
                "clusterRef": "pool1"
            },
            "status": {
                "phase": "Running",
                "rps": 42.5,
                "runId": "wrong",
                "observedGeneration": 1
            }
        });
        {
            let mut s = state.lock().unwrap();
            s.jobs
                .insert("ltc-pool1-coordinator".to_string(), make_existing_job());
            s.loadtests.insert("lt1".to_string(), lt_val.clone());
        }

        let dropped = Arc::new(Notify::new());
        let guard = DropNotify(Arc::clone(&dropped));
        let stale_task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        ctx.status_tasks
            .lock()
            .await
            .insert("ns/lt1".to_string(), stale_task);

        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("stale status sync task must be aborted before narrow patch");
        tokio::task::yield_now().await;
        assert!(ctx.status_tasks.lock().await.contains_key("ns/lt1"));

        let s = state.lock().unwrap();
        assert_eq!(s.status_patches.len(), 1);
        let (patched_name, patch_body) = &s.status_patches[0];
        assert_eq!(patched_name, "lt1");
        let patch_fields = patch_body["status"].as_object().unwrap();
        assert_eq!(
            patch_fields.len(),
            2,
            "unexpected fields in narrow patch: {patch_body}"
        );
        assert_eq!(patch_fields["runId"], "legacy-run-id");
        assert_eq!(patch_fields["observedGeneration"], 2);
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Running");
        assert_eq!(s.loadtests["lt1"]["status"]["rps"], 42.5);
        assert_eq!(s.loadtests["lt1"]["status"]["runId"], "legacy-run-id");
        assert_eq!(s.loadtests["lt1"]["status"]["observedGeneration"], 2);
        let patch_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "PATCH" && p.ends_with("/loadtests/lt1/status"))
            .expect("status PATCH");
        if let Some(get_lt_idx) = s
            .log
            .iter()
            .position(|(m, p)| m == "GET" && p.ends_with("/loadtests/lt1"))
        {
            assert!(
                patch_idx < get_lt_idx,
                "narrow status PATCH must happen before restarted status sync reads LoadTest"
            );
        }
    }
}

#[tokio::test]
async fn reconcile_409_terminating_coordinator_job_requeues_without_adopting_run_id() {
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);
    let lt2_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt2", "namespace": "ns", "uid": "uid-2", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 3,
            "clusterRef": "pool1"
        }
    });
    let terminating_job = serde_json::json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": "ltc-pool1-coordinator",
            "namespace": "ns",
            "deletionTimestamp": "2026-01-01T00:00:00Z",
            "ownerReferences": [{
                "apiVersion": "loadbench.dev/v1alpha1",
                "kind": "LoadTest",
                "name": "lt1",
                "uid": "uid-1",
                "controller": true
            }],
            "labels": {
                "loadbench.dev/loadtest": "lt1"
            }
        },
        "spec": {
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{
                        "name": "coordinator",
                        "args": ["coordinator", "--run-id", "lt1-old"]
                    }]
                }
            }
        }
    });
    {
        let mut s = state.lock().unwrap();
        s.jobs
            .insert("ltc-pool1-coordinator".to_string(), terminating_job);
        s.loadtests.insert("lt2".to_string(), lt2_val.clone());
    }

    let lt2: LoadTest = serde_json::from_value(lt2_val).unwrap();
    let action = reconcile(Arc::new(lt2), Arc::clone(&ctx)).await.unwrap();
    assert_eq!(
        action,
        kube::runtime::controller::Action::requeue(ctx.config.requeue_interval)
    );
    assert!(!ctx.status_tasks.lock().await.contains_key("ns/lt2"));
    let s = state.lock().unwrap();
    assert!(
        s.status_patches.is_empty(),
        "must not transition lt2 status"
    );
    assert!(s.loadtests["lt2"].get("status").is_none());
}

#[tokio::test]
async fn reconcile_409_foreign_owned_coordinator_job_requeues_without_adopting_run_id() {
    let cases = [
        (
            "foreign ownerReference",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": "ltc-pool1-coordinator",
                    "namespace": "ns",
                    "ownerReferences": [{
                        "apiVersion": "loadbench.dev/v1alpha1",
                        "kind": "LoadTest",
                        "name": "lt-other",
                        "uid": "uid-other",
                        "controller": true
                    }]
                },
                "spec": {
                    "template": {
                        "spec": {
                            "restartPolicy": "Never",
                            "containers": [{
                                "name": "coordinator",
                                "args": ["coordinator", "--run-id", "foreign-run-id"]
                            }]
                        }
                    }
                }
            }),
        ),
        (
            "foreign loadbench.dev/loadtest label",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": "ltc-pool1-coordinator",
                    "namespace": "ns",
                    "labels": {
                        "loadbench.dev/loadtest": "lt-other"
                    }
                },
                "spec": {
                    "template": {
                        "spec": {
                            "restartPolicy": "Never",
                            "containers": [{
                                "name": "coordinator",
                                "args": ["coordinator", "--run-id", "foreign-run-id"]
                            }]
                        }
                    }
                }
            }),
        ),
    ];

    for (label, foreign_job) in cases {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);
        let lt2_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt2", "namespace": "ns", "uid": "uid-2", "generation": 1,
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 3,
                "clusterRef": "pool1"
            }
        });
        {
            let mut s = state.lock().unwrap();
            s.jobs
                .insert("ltc-pool1-coordinator".to_string(), foreign_job);
            s.loadtests.insert("lt2".to_string(), lt2_val.clone());
        }

        let lt2: LoadTest = serde_json::from_value(lt2_val).unwrap();
        let action = reconcile(Arc::new(lt2), Arc::clone(&ctx)).await.unwrap();
        assert_eq!(
            action,
            kube::runtime::controller::Action::requeue(ctx.config.requeue_interval),
            "{label}"
        );
        assert!(
            !ctx.status_tasks.lock().await.contains_key("ns/lt2"),
            "{label}: must not start status_tasks"
        );
        let s = state.lock().unwrap();
        assert!(
            s.status_patches.is_empty(),
            "{label}: must not patch lt2 status"
        );
        assert!(s.loadtests["lt2"].get("status").is_none(), "{label}");
    }
}

#[tokio::test]
async fn e2e_unified_run_id_observe_once_and_warm_pool_release() {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
    use kube::Api;
    use loadbench_cluster::EndpointSecurityConfig;
    use loadbench_cluster::authz::SESSION_TOKEN_METADATA;
    use loadbench_cluster::grpc::{
        CoordinatorState, CoordinatorTlsConfig, connect_coordinator_client,
        spawn_coordinator_server,
    };
    use loadbench_cluster::pb::{
        CompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg, RegisterWorkerRequest,
        StartRunCommand,
    };
    use loadbench_operator::secrets::build_mtls_secret;
    use loadbench_operator::status::{observe_once_with_endpoint, stop_all_status_sync};

    loadbench_core::transport::install_rustls_ring_provider();

    // 1. Build synthetic pool mTLS Secret covering 127.0.0.1 for the in-process gRPC server.
    let pool_owner = OwnerReference {
        api_version: "loadbench.dev/v1alpha1".to_string(),
        kind: "LoadTestCluster".to_string(),
        name: "pool1".to_string(),
        uid: "uid-pool".to_string(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    };
    let secret = build_mtls_secret(
        "ltc-pool1-mtls",
        "ns",
        pool_owner,
        &[
            "127.0.0.1".to_string(),
            "ltc-pool1-coordinator.ns.svc".to_string(),
        ],
    )
    .unwrap();
    let secret_data = secret.data.as_ref().unwrap();
    let ca_crt = secret_data["ca.crt"].0.clone();
    let coord_crt = secret_data["coordinator.crt"].0.clone();
    let coord_key = secret_data["coordinator.key"].0.clone();
    let worker_crt = secret_data["worker.crt"].0.clone();
    let worker_key = secret_data["worker.key"].0.clone();
    let ca_pin = String::from_utf8(secret_data["ca.pin"].0.clone()).unwrap();
    let join_token = String::from_utf8(secret_data["join-token"].0.clone()).unwrap();

    // 2. Reconcile LoadTest (name="lt1", uid="uid-1", clusterRef="pool1").
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);
    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 1,
            "clusterRef": "pool1"
        }
    });
    {
        let mut s = state.lock().unwrap();
        s.secrets.insert(
            "ltc-pool1-mtls".to_string(),
            serde_json::to_value(&secret).unwrap(),
        );
        s.loadtests.insert("lt1".to_string(), lt_val.clone());
    }

    let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
    reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    // Stop background sync_loop (which targets pool1-coordinator.ns.svc) so we drive observe_once
    // deterministically against the loopback listener below.
    stop_all_status_sync(&ctx).await;

    let resolved_run_id = {
        let s = state.lock().unwrap();
        let job: k8s_openapi::api::batch::v1::Job =
            serde_json::from_value(s.jobs["ltc-pool1-coordinator"].clone()).unwrap();
        let job_run_id = coordinator_job_run_id(&job).expect("coordinator Job --run-id");
        assert_eq!(job_run_id, "uid-1");
        assert_eq!(s.loadtests["lt1"]["status"]["runId"], "uid-1");
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Provisioning");
        assert_eq!(s.cluster["status"]["activeLoadTest"], "lt1");
        job_run_id
    };

    // 3. Start real in-process mTLS CoordinatorState using the unified run_id from the Job.
    let coord_state = Arc::new(CoordinatorState::new(
        &resolved_run_id,
        Duration::from_millis(100),
        Some(join_token.clone()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca_crt.clone(),
            server_cert_pem: coord_crt,
            server_key_pem: coord_key,
        }),
        shutdown_rx,
    )
    .await
    .unwrap();
    let endpoint = format!("https://{addr}");

    // 4. Drive a worker registration, run dispatch, and final metrics delta so coordinator
    //    transitions to status == "finished".
    let worker_sec = EndpointSecurityConfig {
        endpoint: endpoint.clone(),
        token: Some(join_token.clone()),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_crt),
        client_cert_pem: Some(worker_crt),
        client_key_pem: Some(worker_key),
        ca_pin_sha256: Some(ca_pin),
    };
    let (mut worker_client, _) = connect_coordinator_client(&worker_sec).await.unwrap();
    let reg = worker_client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-1".to_string(),
            join_token: join_token.clone(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(CompiledFeatures {
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);
    let session_header: tonic::metadata::MetadataValue<_> =
        reg.worker_session_token.parse().unwrap();

    let mut sub_req = tonic::Request::new(ControlSubscribeRequest {
        worker_id: "w-1".to_string(),
        join_token: join_token.clone(),
    });
    sub_req
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, session_header.clone());
    let _control_stream = worker_client.control_stream(sub_req).await.unwrap();

    let delivered = coord_state
        .try_broadcast_start_run(StartRunCommand {
            run_id: resolved_run_id.clone(),
            target_url: "http://127.0.0.1:1".to_string(),
            rate_per_sec: 10,
            vus: 1,
            max_in_flight: 1,
            duration_ms: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 1);

    let mut metrics_req = tonic::Request::new(futures_util::stream::iter(vec![MetricsDeltaMsg {
        worker_id: "w-1".to_string(),
        bucket_seq: 1,
        http_reqs: 10,
        http_req_failed: 0,
        is_final: true,
        ..Default::default()
    }]));
    metrics_req
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, session_header);
    let ack = worker_client
        .stream_metrics(metrics_req)
        .await
        .unwrap()
        .into_inner();
    assert!(ack.accepted);
    assert_eq!(coord_state.live_event().await.status, "finished");

    // 5. Run observe_once against the real mTLS server: ObserveCluster succeeds (not NotFound),
    //    streams the finished event, and patches LoadTest.status.phase == "Succeeded".
    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), "ns");
    let terminal = tokio::time::timeout(
        Duration::from_secs(5),
        observe_once_with_endpoint(&ctx, &api, "ns", "lt1", Some(&endpoint)),
    )
    .await
    .expect("observe_once timed out")
    .expect("observe_once must match unified run_id and succeed");
    assert!(terminal);

    let lt_done: LoadTest = {
        let s = state.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Succeeded");
        assert_eq!(s.loadtests["lt1"]["status"]["runId"], "uid-1");
        serde_json::from_value(s.loadtests["lt1"].clone()).unwrap()
    };

    // 6. Subsequent reconcile releases the warm pool via release_cluster_if_held.
    reconcile(Arc::new(lt_done), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = state.lock().unwrap();
        assert!(s.jobs.is_empty());
        assert!(s.services.is_empty());
        assert!(s.cluster["status"]["activeLoadTest"].is_null());
        assert_eq!(s.cluster["status"]["phase"], "Ready");
        assert_eq!(s.cluster["status"]["runsCompleted"], 1);
    }

    drop(_control_stream);
    drop(worker_client);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("coordinator server shutdown timed out");
}

#[tokio::test]
async fn reconcile_coordinator_job_failed_transitions_loadtest_and_releases_pool() {
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);

    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "resourceVersion": "10",
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 1,
            "clusterRef": "pool1"
        },
        "status": {
            "phase": "Running",
            "runId": "uid-1"
        }
    });
    let mut coord_job = serde_json::to_value(
        build_coordinator_job(
            &serde_json::from_value::<LoadTest>(lt_val.clone()).unwrap(),
            &ctx,
            &OperatorPolicy::default(),
        )
        .unwrap(),
    )
    .unwrap();
    coord_job["status"] = serde_json::json!({
        "conditions": [{
            "type": "Failed",
            "status": "True",
            "reason": "BackoffLimitExceeded",
            "message": "dial https://coord.ns.svc?token=synthetic-job-secret-9999999999999999 failed"
        }]
    });
    {
        let mut s = state.lock().unwrap();
        s.cluster["status"]["activeLoadTest"] = serde_json::json!("lt1");
        s.cluster["status"]["phase"] = serde_json::json!("Busy");
        s.jobs
            .insert("ltc-pool1-coordinator".to_string(), coord_job);
        s.services.insert(
            "ltc-pool1-coordinator".to_string(),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "ltc-pool1-coordinator",
                    "uid": "svc-uid-1",
                    "ownerReferences": [{
                        "apiVersion": "loadbench.dev/v1alpha1",
                        "kind": "LoadTest",
                        "name": "lt1",
                        "uid": "uid-1",
                        "controller": true
                    }]
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    },
                    "ports": [{
                        "name": "grpc",
                        "protocol": "TCP",
                        "port": 50051,
                        "targetPort": 50051
                    }]
                }
            }),
        );
        s.loadtests.insert("lt1".to_string(), lt_val.clone());
    }

    let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
    reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    stop_all_status_sync(&ctx).await;

    let s = state.lock().unwrap();
    assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed");
    let msg = s.loadtests["lt1"]["status"]["message"].as_str().unwrap();
    assert!(msg.contains("coordinator job failed (BackoffLimitExceeded)"));
    assert!(msg.contains("[REDACTED]"));
    assert!(!msg.contains("synthetic-job-secret-9999999999999999"));
    assert!(s.loadtests["lt1"]["status"]["completionTime"].is_string());
    assert!(s.jobs.is_empty());
    assert!(s.services.is_empty());
    assert!(s.cluster["status"]["activeLoadTest"].is_null());
    assert_eq!(s.cluster["status"]["phase"], "Ready");
    assert_eq!(s.cluster["status"]["runsCompleted"], 1);
}

#[tokio::test]
async fn reconcile_worker_job_failed_transitions_non_pooled_loadtest_to_failed() {
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);

    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "resourceVersion": "10",
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 2
        },
        "status": {
            "phase": "Running",
            "runId": "uid-1"
        }
    });
    let lt: LoadTest = serde_json::from_value(lt_val.clone()).unwrap();
    let coord_job =
        serde_json::to_value(build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).unwrap())
            .unwrap();
    let mut worker_job =
        serde_json::to_value(build_worker_job(&lt, &ctx, &OperatorPolicy::default()).unwrap())
            .unwrap();
    worker_job["status"] = serde_json::json!({
        "conditions": [{
            "type": "Failed",
            "status": "True",
            "reason": "BackoffLimitExceeded",
            "message": "worker pod OOMKilled"
        }]
    });
    {
        let mut s = state.lock().unwrap();
        s.jobs.insert("lt-lt1-coordinator".to_string(), coord_job);
        s.jobs.insert("lt-lt1-workers".to_string(), worker_job);
        s.loadtests.insert("lt1".to_string(), lt_val);
    }

    reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    stop_all_status_sync(&ctx).await;

    let s = state.lock().unwrap();
    assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed");
    let msg = s.loadtests["lt1"]["status"]["message"].as_str().unwrap();
    assert!(msg.contains("worker job failed (BackoffLimitExceeded): worker pod OOMKilled"));
}

#[tokio::test]
async fn reconcile_coordinator_job_complete_recovers_succeeded_only_when_non_terminal() {
    for (initial_phase, want_phase) in [
        ("Running", "Succeeded"),
        ("Failed", "Failed"),
        ("Stopped", "Stopped"),
    ] {
        let (ctx, handle) = make_ctx(true);
        let state = spawn_stateful_pool_api(handle);

        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
                "resourceVersion": "10",
                "finalizers": [FINALIZER]
            },
            "spec": {
                "specConfigMapRef": { "name": "my-spec" },
                "workers": 1,
                "clusterRef": "pool1"
            },
            "status": {
                "phase": initial_phase,
                "runId": "uid-1"
            }
        });
        let lt: LoadTest = serde_json::from_value(lt_val.clone()).unwrap();
        let mut coord_job = serde_json::to_value(
            build_coordinator_job(&lt, &ctx, &OperatorPolicy::default()).unwrap(),
        )
        .unwrap();
        coord_job["status"] = serde_json::json!({
            "conditions": [{
                "type": "Complete",
                "status": "True",
                "message": "coordinator finished"
            }]
        });
        {
            let mut s = state.lock().unwrap();
            s.cluster["status"]["activeLoadTest"] = serde_json::json!("lt1");
            s.cluster["status"]["phase"] = serde_json::json!("Busy");
            s.jobs
                .insert("ltc-pool1-coordinator".to_string(), coord_job);
            s.services.insert(
                "ltc-pool1-coordinator".to_string(),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "ltc-pool1-coordinator",
                        "uid": "svc-uid-1",
                        "ownerReferences": [{
                            "apiVersion": "loadbench.dev/v1alpha1",
                            "kind": "LoadTest",
                            "name": "lt1",
                            "uid": "uid-1",
                            "controller": true
                        }]
                    },
                    "spec": {
                        "clusterIP": "None",
                        "selector": {
                            "loadbench.dev/loadtest": "lt1",
                            "loadbench.dev/role": "coordinator"
                        },
                        "ports": [{
                            "name": "grpc",
                            "protocol": "TCP",
                            "port": 50051,
                            "targetPort": 50051
                        }]
                    }
                }),
            );
            s.loadtests.insert("lt1".to_string(), lt_val);
        }

        reconcile(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
        stop_all_status_sync(&ctx).await;

        let s = state.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], want_phase);
        if initial_phase != "Running" {
            assert!(
                s.status_patches.is_empty(),
                "terminal phase {initial_phase} must not be patched"
            );
        }
        assert!(s.cluster["status"]["activeLoadTest"].is_null());
        assert_eq!(s.cluster["status"]["phase"], "Ready");
    }
}

#[tokio::test]
async fn patch_loadtest_status_rejects_stale_rv_and_noops_on_terminal() {
    let (ctx, handle) = make_ctx(true);
    let state = spawn_stateful_pool_api(handle);
    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), "ns");

    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "resourceVersion": "20",
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 1
        },
        "status": {
            "phase": "Failed",
            "runId": "uid-1",
            "message": "original failure"
        }
    });
    state
        .lock()
        .unwrap()
        .loadtests
        .insert("lt1".to_string(), lt_val);

    let non_terminal = LoadTestStatus {
        phase: LoadTestPhase::Running,
        run_id: Some("uid-1".to_string()),
        message: Some("late event".to_string()),
        ..Default::default()
    };

    // 1. patch_loadtest_status fetches current LoadTest, sees terminal Failed, and no-ops.
    patch_loadtest_status(&api, "lt1", &non_terminal)
        .await
        .expect("terminal LoadTest patch must no-op cleanly");
    {
        let s = state.lock().unwrap();
        assert!(s.status_patches.is_empty());
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed");
        assert_eq!(s.loadtests["lt1"]["status"]["message"], "original failure");
    }

    // 2. patch_loadtest_status_with_rv with stale RV ("10" vs server "20") is rejected with 409
    //    and does not clobber terminal state.
    let err = patch_loadtest_status_with_rv(
        &api,
        "lt1",
        &non_terminal,
        Some("10"),
        Some(LoadTestPhase::Running),
    )
    .await
    .expect_err("stale resourceVersion must be rejected with 409");
    assert!(err.to_string().contains("Conflict") || err.to_string().contains("409"));
    {
        let s = state.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed");
        assert_eq!(s.loadtests["lt1"]["status"]["message"], "original failure");
    }
}
