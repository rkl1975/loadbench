//! Builder and reconcile tests for the `LoadTest` controller (mock API server, no cluster).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response};
use kube::client::Body;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::context::{Context, OperatorConfig};
use loadbench_operator::crd::LoadTest;
use loadbench_operator::reconcile_loadtest::{
    FINALIZER, build_coordinator_job, build_coordinator_service, build_worker_job, reconcile,
};
use tokio::sync::{Notify, watch};

type Handle = tower_test::mock::Handle<Request<Body>, Response<Body>>;
type Recorded = Arc<Mutex<Vec<(String, String, String)>>>;

fn config() -> OperatorConfig {
    OperatorConfig {
        default_image: "ghcr.io/example/loadbench:test".to_string(),
        policy_configmap: "loadbench-operator-policy".to_string(),
        lease_name: "loadbench-operator".to_string(),
        identity: "test".to_string(),
        requeue_interval: Duration::from_secs(30),
        job_ttl_seconds: 3600,
        observe_interval: Duration::from_millis(500),
    }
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
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    let (tx, rx) = watch::channel(leader);
    // Keep the sender alive for the whole test so `is_leader` stays readable.
    std::mem::forget(tx);
    let ctx = Context {
        client,
        namespace: "ns".to_string(),
        operator_policy: Arc::new(policy),
        config: config(),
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
    assert_eq!(job.metadata.name.as_deref(), Some("lt1-coordinator"));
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
    assert_eq!(sel.name, "lt1-mtls");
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
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({ "spec": { "image": "example.invalid/lb:1" } }));
    let policy = OperatorPolicy {
        max_rps: Some(500),
        ..Default::default()
    };
    let job = build_worker_job(&lt, &ctx, &policy).unwrap();
    assert_eq!(job.metadata.name.as_deref(), Some("lt1-workers"));
    let spec = job.spec.as_ref().unwrap();
    assert_eq!(spec.parallelism, Some(3));
    assert_eq!(spec.completions, Some(3));
    let pod = spec.template.spec.as_ref().unwrap();
    assert_eq!(pod.automount_service_account_token, Some(false));
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some("example.invalid/lb:1"));
    let args = c.args.as_ref().unwrap();
    assert!(
        args.iter()
            .any(|a| a == "https://lt1-coordinator.ns.svc:50051")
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
fn service_selects_coordinator_pods() {
    let (ctx, _h) = tokio_ctx();
    let lt = make_lt(serde_json::json!({}));
    let svc = build_coordinator_service(&lt, &ctx, &OperatorPolicy::default()).unwrap();
    assert_eq!(svc.metadata.name.as_deref(), Some("lt1-coordinator"));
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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();
    make_ctx(true)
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
    assert!(jobs.iter().any(|j| j.2.contains("lt1-coordinator")));
    assert!(jobs.iter().any(|j| j.2.contains("lt1-workers")));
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
    assert_eq!(job["metadata"]["name"], "pool1-coordinator");
    assert_eq!(job["metadata"]["ownerReferences"][0]["kind"], "LoadTest");
    assert_eq!(job["metadata"]["ownerReferences"][0]["uid"], "uid-1");
    let pod = &job["spec"]["template"]["spec"];
    let tls = pod["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "tls-certs")
        .unwrap();
    assert_eq!(tls["secret"]["secretName"], "pool1-mtls");
    let env = &pod["containers"][0]["env"][0];
    assert_eq!(env["name"], "LOADBENCH_JOIN_TOKEN");
    assert_eq!(env["valueFrom"]["secretKeyRef"]["name"], "pool1-mtls");
    let svc = reqs
        .iter()
        .find(|(m, p, _)| m == "POST" && p.ends_with("/services"))
        .expect("service");
    let svc: serde_json::Value = serde_json::from_str(&svc.2).unwrap();
    assert_eq!(svc["metadata"]["name"], "pool1-coordinator");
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
        "/apis/batch/v1/namespaces/ns/jobs/pool1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/services/pool1-coordinator"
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
        "/apis/batch/v1/namespaces/ns/jobs/lt1-workers"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/apis/batch/v1/namespaces/ns/jobs/lt1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/services/lt1-coordinator"
    ));
    assert!(has(
        &rec,
        "DELETE",
        "/api/v1/namespaces/ns/secrets/lt1-mtls"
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
    assert_eq!(cm["metadata"]["name"], "lt1-policy");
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
            pol["configMap"]["name"], "lt1-policy",
            "{}",
            job["metadata"]["name"]
        );
    }
    let worker = jobs
        .iter()
        .find(|j| j["metadata"]["name"] == "lt1-workers")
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
    loadtests: HashMap<String, serde_json::Value>,
    log: Vec<(String, String)>,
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
        loadtests: HashMap::new(),
        log: Vec::new(),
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
            s.jobs["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-1"
        );
        assert_eq!(
            s.services["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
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
            s.jobs["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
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
            .position(|(m, p)| m == "DELETE" && p.ends_with("/jobs/pool1-coordinator"))
            .expect("delete job");
        let del_svc_idx = s
            .log
            .iter()
            .position(|(m, p)| m == "DELETE" && p.ends_with("/services/pool1-coordinator"))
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
            s.jobs["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
        assert_eq!(
            s.services["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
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
            s.jobs["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
            "uid-2"
        );
        assert_eq!(
            s.services["pool1-coordinator"]["metadata"]["ownerReferences"][0]["uid"],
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
