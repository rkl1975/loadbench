//! Security regression tests for SEC-001, SEC-002, SEC-003, and SEC-012.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::client::Body;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::context::{Context, OperatorConfig};
use loadbench_operator::crd::{LoadTest, LoadTestCluster};
use loadbench_operator::naming::{
    cluster_coordinator_service, cluster_mtls_secret, loadtest_coordinator_service,
    loadtest_mtls_secret, loadtest_policy_configmap,
};
use loadbench_operator::policy::POLICY_CONFIGMAP_KEY;
use loadbench_operator::reconcile_loadtest::{
    FINALIZER, build_policy_configmap, reconcile as reconcile_lt,
};
use loadbench_operator::secrets::ensure_mtls_secret;
use loadbench_operator::warm_pool::reconcile as reconcile_ltc;
use tokio::sync::watch;

type Handle = tower_test::mock::Handle<Request<Body>, Response<Body>>;

struct MockStore {
    jobs: HashMap<String, serde_json::Value>,
    services: HashMap<String, serde_json::Value>,
    secrets: HashMap<String, serde_json::Value>,
    configmaps: HashMap<String, serde_json::Value>,
    deployments: HashMap<String, serde_json::Value>,
    loadtests: HashMap<String, serde_json::Value>,
    clusters: HashMap<String, serde_json::Value>,
    log: Vec<(String, String)>,
}

impl MockStore {
    fn new() -> Self {
        Self {
            jobs: HashMap::new(),
            services: HashMap::new(),
            secrets: HashMap::new(),
            configmaps: HashMap::new(),
            deployments: HashMap::new(),
            loadtests: HashMap::new(),
            clusters: HashMap::new(),
            log: Vec::new(),
        }
    }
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

fn status_ok() -> Response<Body> {
    json_resp(
        200,
        &serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Success",
            "code": 200
        }),
    )
}

fn make_ctx(policy: OperatorPolicy) -> (Arc<Context>, Handle) {
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let ctx = Context {
        client,
        namespace: "ns".to_string(),
        operator_policy: Arc::new(policy),
        config: OperatorConfig {
            default_image: "ghcr.io/example/loadbench:test".to_string(),
            allowed_image_digests: Default::default(),
            policy_configmap: "loadbench-operator-policy".to_string(),
            lease_name: "loadbench-operator".to_string(),
            identity: "test".to_string(),
            requeue_interval: Duration::from_secs(30),
            job_ttl_seconds: 3600,
            observe_interval: Duration::from_millis(500),
            max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
        },
        is_leader: rx,
        status_tasks: tokio::sync::Mutex::new(HashMap::new()),
    };
    (Arc::new(ctx), handle)
}

fn spawn_store(mut handle: Handle, store: Arc<Mutex<MockStore>>) {
    tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = req.into_body().collect_bytes().await.unwrap().to_vec();
            let mut s = store.lock().unwrap();
            s.log.push((method.clone(), path.clone()));

            let resp = match (method.as_str(), path.as_str()) {
                ("GET", p) if p.starts_with("/api/v1/namespaces/ns/configmaps/") => {
                    let name = p.rsplit('/').next().unwrap();
                    s.configmaps
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
                }
                ("POST", "/api/v1/namespaces/ns/configmaps") => {
                    let obj: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let name = obj["metadata"]["name"].as_str().unwrap().to_string();
                    if let std::collections::hash_map::Entry::Vacant(e) = s.configmaps.entry(name) {
                        e.insert(obj.clone());
                        json_resp(201, &obj)
                    } else {
                        status_err(409, "AlreadyExists")
                    }
                }
                ("GET", p) if p.starts_with("/api/v1/namespaces/ns/secrets/") => {
                    let name = p.rsplit('/').next().unwrap();
                    s.secrets
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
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
                ("DELETE", p) if p.starts_with("/api/v1/namespaces/ns/secrets/") => {
                    let name = p.rsplit('/').next().unwrap();
                    if s.secrets.remove(name).is_some() {
                        status_ok()
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("GET", p) if p.starts_with("/api/v1/namespaces/ns/services/") => {
                    let name = p.rsplit('/').next().unwrap();
                    s.services
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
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
                        status_ok()
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("GET", p) if p.starts_with("/apis/batch/v1/namespaces/ns/jobs/") => {
                    let name = p.rsplit('/').next().unwrap();
                    s.jobs
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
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
                        status_ok()
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("PATCH", p) if p.starts_with("/apis/apps/v1/namespaces/ns/deployments/") => {
                    let name = p.rsplit('/').next().unwrap().to_string();
                    let mut obj: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    obj["status"] = serde_json::json!({ "readyReplicas": 1 });
                    s.deployments.insert(name, obj.clone());
                    json_resp(200, &obj)
                }
                ("GET", p)
                    if p.starts_with("/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/") =>
                {
                    let name = p.rsplit('/').next().unwrap();
                    s.loadtests
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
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
                    if let Some(lt) = s.loadtests.get_mut(name) {
                        lt["status"] = patch["status"].clone();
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
                        lt["metadata"]["finalizers"] = patch["metadata"]["finalizers"].clone();
                        json_resp(200, lt)
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                ("GET", p)
                    if p.starts_with(
                        "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/",
                    ) =>
                {
                    let name = p.rsplit('/').next().unwrap();
                    s.clusters
                        .get(name)
                        .map_or_else(|| status_err(404, "NotFound"), |v| json_resp(200, v))
                }
                ("PATCH", p)
                    if p.starts_with(
                        "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/",
                    ) && p.ends_with("/status") =>
                {
                    let name = p
                        .strip_prefix(
                            "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtestclusters/",
                        )
                        .unwrap()
                        .strip_suffix("/status")
                        .unwrap();
                    let patch: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    if let Some(c) = s.clusters.get_mut(name) {
                        if !c["status"].is_object() {
                            c["status"] = serde_json::json!({});
                        }
                        for (k, v) in patch["status"].as_object().unwrap() {
                            c["status"][k] = v.clone();
                        }
                        json_resp(200, c)
                    } else {
                        status_err(404, "NotFound")
                    }
                }
                _ => status_err(404, "NotFound"),
            };
            send.send_response(resp);
        }
    });
}

fn lt_with_policy_ref(name: &str, uid: &str) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": name,
            "namespace": "ns",
            "uid": uid,
            "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "policyConfigMapRef": "narrow-cm",
            "workers": 1
        }
    })
}

fn policy_owner_ref(name: &str, uid: &str) -> serde_json::Value {
    serde_json::json!([{
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "name": name,
        "uid": uid,
        "controller": true,
        "blockOwnerDeletion": true
    }])
}

#[tokio::test]
async fn sec001_rejects_squatted_policy_configmap_and_allows_matching_owned_cm() {
    let operator_policy = OperatorPolicy {
        max_rps: Some(100),
        max_in_flight: Some(10),
        ..OperatorPolicy::default()
    };
    let cm_name = loadtest_policy_configmap("lt1");

    // 1. Pre-existing unowned widened policy ConfigMap fails closed without creating Jobs/Services.
    for (label, cm_override) in [
        (
            "unowned widened",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": cm_name, "namespace": "ns" },
                "data": { POLICY_CONFIGMAP_KEY: "max_rps: 999999\n" }
            }),
        ),
        (
            "owned mutable",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": cm_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "immutable": false,
                "data": { POLICY_CONFIGMAP_KEY: serde_json::to_string_pretty(&operator_policy).unwrap() }
            }),
        ),
        (
            "owned mismatched yaml",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": cm_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "immutable": true,
                "data": { POLICY_CONFIGMAP_KEY: "max_rps: 999999\n" }
            }),
        ),
    ] {
        let (ctx, handle) = make_ctx(operator_policy.clone());
        let store = Arc::new(Mutex::new(MockStore::new()));
        let lt_val = lt_with_policy_ref("lt1", "uid-1");
        {
            let mut s = store.lock().unwrap();
            s.loadtests.insert("lt1".to_string(), lt_val.clone());
            s.configmaps.insert(
                "narrow-cm".to_string(),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": { "name": "narrow-cm", "namespace": "ns" },
                    "data": { POLICY_CONFIGMAP_KEY: "max_rps: 50\n" }
                }),
            );
            s.configmaps.insert(cm_name.clone(), cm_override);
        }
        spawn_store(handle, Arc::clone(&store));
        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile_lt(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();

        let s = store.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed", "{label}");
        assert_eq!(
            s.loadtests["lt1"]["status"]["conditions"][0]["reason"], "PolicyConfigMapConflict",
            "{label}"
        );
        assert!(s.jobs.is_empty(), "{label}: no jobs created");
        assert!(s.services.is_empty(), "{label}: no services created");
        assert!(
            !s.log.iter().any(|(m, _)| m == "DELETE"),
            "{label}: must never delete configmaps"
        );
    }

    // 2. Owned, immutable, exact matching policy ConfigMap succeeds idempotently.
    let (ctx, handle) = make_ctx(operator_policy.clone());
    let store = Arc::new(Mutex::new(MockStore::new()));
    let lt_val = lt_with_policy_ref("lt1", "uid-1");
    let lt: LoadTest = serde_json::from_value(lt_val.clone()).unwrap();
    let expected_policy = OperatorPolicy {
        max_rps: Some(50),
        max_in_flight: Some(10),
        ..OperatorPolicy::default()
    };
    let expected_cm = build_policy_configmap(&lt, &ctx, &expected_policy).unwrap();
    assert_eq!(
        expected_cm.metadata.labels.as_ref().unwrap()["app.kubernetes.io/managed-by"],
        "loadbench-operator"
    );
    {
        let mut s = store.lock().unwrap();
        s.loadtests.insert("lt1".to_string(), lt_val);
        s.configmaps.insert(
            "narrow-cm".to_string(),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "narrow-cm", "namespace": "ns" },
                "data": { POLICY_CONFIGMAP_KEY: "max_rps: 50\n" }
            }),
        );
        s.configmaps
            .insert(cm_name, serde_json::to_value(&expected_cm).unwrap());
    }
    spawn_store(handle, Arc::clone(&store));
    reconcile_lt(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    let s = store.lock().unwrap();
    assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Provisioning");
    assert_eq!(s.jobs.len(), 2);
}

#[tokio::test]
async fn sec001_rejects_unowned_or_mismatched_coordinator_service() {
    let svc_name = loadtest_coordinator_service("lt1");
    for (label, bad_svc) in [
        (
            "unowned",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": svc_name, "namespace": "ns" },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    }
                }
            }),
        ),
        (
            "wrong selector",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": svc_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": { "app": "attacker" },
                    "ports": [{
                        "name": "grpc",
                        "protocol": "TCP",
                        "port": 50051,
                        "targetPort": 50051
                    }]
                }
            }),
        ),
        (
            "missing ports",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": svc_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    }
                }
            }),
        ),
        (
            "wrong targetPort int",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": svc_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    },
                    "ports": [{
                        "protocol": "TCP",
                        "port": 50051,
                        "targetPort": 8080
                    }]
                }
            }),
        ),
        (
            "named targetPort",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": svc_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    },
                    "ports": [{
                        "protocol": "TCP",
                        "port": 50051,
                        "targetPort": "evil"
                    }]
                }
            }),
        ),
        (
            "wrong protocol",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": svc_name,
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
                },
                "spec": {
                    "clusterIP": "None",
                    "selector": {
                        "loadbench.dev/loadtest": "lt1",
                        "loadbench.dev/role": "coordinator"
                    },
                    "ports": [{
                        "protocol": "UDP",
                        "port": 50051,
                        "targetPort": 50051
                    }]
                }
            }),
        ),
    ] {
        let (ctx, handle) = make_ctx(OperatorPolicy::default());
        let store = Arc::new(Mutex::new(MockStore::new()));
        let lt_val = serde_json::json!({
            "apiVersion": "loadbench.dev/v1alpha1",
            "kind": "LoadTest",
            "metadata": {
                "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
                "finalizers": [FINALIZER]
            },
            "spec": { "specConfigMapRef": { "name": "my-spec" }, "workers": 1 }
        });
        {
            let mut s = store.lock().unwrap();
            s.loadtests.insert("lt1".to_string(), lt_val.clone());
            s.services.insert(svc_name.clone(), bad_svc);
        }
        spawn_store(handle, Arc::clone(&store));
        let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
        reconcile_lt(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
        let s = store.lock().unwrap();
        assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed", "{label}");
        assert_eq!(
            s.loadtests["lt1"]["status"]["conditions"][0]["reason"], "CoordinatorServiceConflict",
            "{label}"
        );
        assert!(s.jobs.is_empty(), "{label}: no jobs created");
    }

    // Allowed: owned headless Service with matching selector and single TCP 50051 port proceeds.
    let (ctx, handle) = make_ctx(OperatorPolicy::default());
    let store = Arc::new(Mutex::new(MockStore::new()));
    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt1", "namespace": "ns", "uid": "uid-1", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": { "specConfigMapRef": { "name": "my-spec" }, "workers": 1 }
    });
    {
        let mut s = store.lock().unwrap();
        s.loadtests.insert("lt1".to_string(), lt_val.clone());
        s.services.insert(
            svc_name,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": loadtest_coordinator_service("lt1"),
                    "namespace": "ns",
                    "ownerReferences": policy_owner_ref("lt1", "uid-1")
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
    }
    spawn_store(handle, Arc::clone(&store));
    let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
    reconcile_lt(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    let s = store.lock().unwrap();
    assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Provisioning");
    assert_eq!(s.jobs.len(), 2);
}

#[tokio::test]
async fn sec002_same_name_loadtest_and_cluster_are_isolated_and_foreign_secret_rejected() {
    let (ctx, handle) = make_ctx(OperatorPolicy::default());
    let store = Arc::new(Mutex::new(MockStore::new()));
    let ltc_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTestCluster",
        "metadata": { "name": "alpha", "namespace": "ns", "uid": "uid-cluster", "generation": 1 },
        "spec": { "poolSize": 1 }
    });
    let lt_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "alpha", "namespace": "ns", "uid": "uid-lt", "generation": 1,
            "finalizers": [FINALIZER]
        },
        "spec": { "specConfigMapRef": { "name": "my-spec" }, "workers": 1 }
    });
    {
        let mut s = store.lock().unwrap();
        s.clusters.insert("alpha".to_string(), ltc_val.clone());
        s.loadtests.insert("alpha".to_string(), lt_val.clone());
    }
    spawn_store(handle, Arc::clone(&store));

    let ltc: LoadTestCluster = serde_json::from_value(ltc_val).unwrap();
    let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
    reconcile_ltc(Arc::new(ltc), Arc::clone(&ctx))
        .await
        .unwrap();
    reconcile_lt(Arc::new(lt.clone()), Arc::clone(&ctx))
        .await
        .unwrap();

    let cluster_secret = cluster_mtls_secret("alpha");
    let lt_secret = loadtest_mtls_secret("alpha");
    assert_ne!(cluster_secret, lt_secret);
    {
        let s = store.lock().unwrap();
        assert!(s.secrets.contains_key(&cluster_secret));
        assert!(s.secrets.contains_key(&lt_secret));
    }

    // Deleting standalone LoadTest/alpha leaves LoadTestCluster/alpha's Secret intact.
    let mut lt_del = lt;
    lt_del.metadata.deletion_timestamp =
        Some(serde_json::from_str("\"2026-01-01T00:00:00Z\"").unwrap());
    reconcile_lt(Arc::new(lt_del), Arc::clone(&ctx))
        .await
        .unwrap();
    {
        let s = store.lock().unwrap();
        assert!(s.secrets.contains_key(&cluster_secret));
        assert!(!s.secrets.contains_key(&lt_secret));
    }

    // Direct ensure_mtls_secret call rejects foreign-owned Secret.
    let wrong_owner = OwnerReference {
        api_version: "loadbench.dev/v1alpha1".to_string(),
        kind: "LoadTest".to_string(),
        name: "other".to_string(),
        uid: "uid-other".to_string(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    };
    let err = ensure_mtls_secret(&ctx.client, "ns", &cluster_secret, wrong_owner, &[])
        .await
        .unwrap_err();
    assert!(
        matches!(err, loadbench_operator::OperatorError::InvalidSpec(_)),
        "{err:?}"
    );
}

#[tokio::test]
async fn sec003_reconcile_rejects_operator_policy_cm_and_managed_secret_in_asset_refs() {
    let (ctx, handle) = make_ctx(OperatorPolicy::default());
    let store = Arc::new(Mutex::new(MockStore::new()));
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
            "assetRefs": [{
                "name": "stolen",
                "configMap": {
                    "name": "loadbench-operator-policy",
                    "items": [{ "key": "policy.yaml", "path": "policy.yaml" }]
                }
            }]
        }
    });
    {
        let mut s = store.lock().unwrap();
        s.loadtests.insert("lt1".to_string(), lt_val.clone());
        s.configmaps.insert(
            "loadbench-operator-policy".to_string(),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "loadbench-operator-policy", "namespace": "ns" },
                "data": { "policy.yaml": "{}" }
            }),
        );
    }
    spawn_store(handle, Arc::clone(&store));
    let lt: LoadTest = serde_json::from_value(lt_val).unwrap();
    reconcile_lt(Arc::new(lt), Arc::clone(&ctx)).await.unwrap();
    let s = store.lock().unwrap();
    assert_eq!(s.loadtests["lt1"]["status"]["phase"], "Failed");
    assert_eq!(
        s.loadtests["lt1"]["status"]["conditions"][0]["reason"],
        "MissingAssetRef"
    );
    assert!(s.jobs.is_empty());
}

#[tokio::test]
async fn sec012_deleting_pending_loadtest_with_stale_pool_does_not_delete_new_owners_coordinator() {
    let (ctx, handle) = make_ctx(OperatorPolicy::default());
    let store = Arc::new(Mutex::new(MockStore::new()));
    let pool_job_name = cluster_coordinator_service("pool1");
    let lt_a_val = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": {
            "name": "lt-a", "namespace": "ns", "uid": "uid-a", "generation": 1,
            "deletionTimestamp": "2026-01-01T00:00:00Z",
            "finalizers": [FINALIZER]
        },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 1,
            "clusterRef": "pool1"
        },
        "status": { "phase": "Pending" }
    });
    {
        let mut s = store.lock().unwrap();
        s.loadtests.insert("lt-a".to_string(), lt_a_val.clone());
        s.clusters.insert(
            "pool1".to_string(),
            serde_json::json!({
                "apiVersion": "loadbench.dev/v1alpha1",
                "kind": "LoadTestCluster",
                "metadata": { "name": "pool1", "namespace": "ns", "uid": "uid-pool" },
                "spec": { "poolSize": 1 },
                "status": { "phase": "Ready" }
            }),
        );
        // Simulate LoadTest/B having already claimed and created the coordinator Job/Service.
        s.jobs.insert(
            pool_job_name.clone(),
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": pool_job_name,
                    "namespace": "ns",
                    "uid": "job-b",
                    "ownerReferences": policy_owner_ref("lt-b", "uid-b")
                }
            }),
        );
        s.services.insert(
            pool_job_name.clone(),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": pool_job_name,
                    "namespace": "ns",
                    "uid": "svc-b",
                    "ownerReferences": policy_owner_ref("lt-b", "uid-b")
                }
            }),
        );
    }
    spawn_store(handle, Arc::clone(&store));
    let lt_a: LoadTest = serde_json::from_value(lt_a_val).unwrap();
    reconcile_lt(Arc::new(lt_a), Arc::clone(&ctx))
        .await
        .unwrap();

    let s = store.lock().unwrap();
    assert!(s.jobs.contains_key(&pool_job_name));
    assert!(s.services.contains_key(&pool_job_name));
    assert!(
        !s.log.iter().any(|(m, _)| m == "DELETE"),
        "must not delete resources owned by lt-b: {:?}",
        s.log
    );
}
