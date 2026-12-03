//! Warm-pool Deployment builder and pool claim / release against a `tower-test` mock API.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response};
use kube::client::Body;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::warm_pool::{build_worker_deployment, claim_pool, release_pool};
use loadbench_operator::{Context, LoadTestCluster, OperatorConfig};
use tokio::sync::watch;
use tower_test::mock::Handle;

type MockHandle = Handle<Request<Body>, Response<Body>>;

fn ctx() -> (Context, MockHandle, watch::Sender<bool>) {
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let (tx, rx) = watch::channel(true);
    let ctx = Context {
        client: kube::Client::new(svc, "ns1"),
        namespace: "ns1".to_string(),
        operator_policy: Arc::new(OperatorPolicy::default()),
        config: OperatorConfig {
            default_image: "ghcr.io/example/loadbench:test".to_string(),
            policy_configmap: "pol".to_string(),
            lease_name: "lease".to_string(),
            identity: "me".to_string(),
            requeue_interval: Duration::from_secs(30),
            job_ttl_seconds: 3600,
            observe_interval: Duration::from_millis(500),
        },
        is_leader: rx,
        status_tasks: tokio::sync::Mutex::new(HashMap::new()),
    };
    (ctx, handle, tx)
}

fn ltc_json(active: Option<&str>, rv: &str) -> serde_json::Value {
    let mut v = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTestCluster",
        "metadata": { "name": "c1", "namespace": "ns1", "uid": "uid-1", "resourceVersion": rv },
        "spec": { "poolSize": 3 },
    });
    if let Some(a) = active {
        v["status"] =
            serde_json::json!({ "phase": "Busy", "activeLoadTest": a, "runsCompleted": 4 });
    }
    v
}

fn json_response(code: u16, v: &serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(v).unwrap()))
        .unwrap()
}

async fn read_body(req: Request<Body>) -> serde_json::Value {
    let bytes = req.into_body().collect_bytes().await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn deployment_builder_is_hardened_and_sized() {
    let (ctx, _h, _tx) = ctx();
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    assert_eq!(dep.metadata.name.as_deref(), Some("c1-pool"));
    assert_eq!(dep.metadata.namespace.as_deref(), Some("ns1"));
    assert_eq!(
        dep.metadata.owner_references.as_ref().unwrap()[0].name,
        "c1"
    );
    let spec = dep.spec.unwrap();
    assert_eq!(spec.replicas, Some(3));
    let labels = spec.selector.match_labels.unwrap();
    assert_eq!(labels["loadbench.dev/cluster"], "c1");
    assert_eq!(labels["loadbench.dev/role"], "worker");
    let pod = spec.template.spec.unwrap();
    assert_eq!(pod.automount_service_account_token, Some(false));
    assert_eq!(pod.security_context.unwrap().run_as_non_root, Some(true));
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some("ghcr.io/example/loadbench:test"));
    let sc = c.security_context.as_ref().unwrap();
    assert_eq!(sc.allow_privilege_escalation, Some(false));
    let args = c.args.as_ref().unwrap();
    assert!(args.contains(&"https://c1-coordinator.ns1.svc:50051".to_string()));
    // The join token travels only via the env Secret reference, never argv.
    assert!(
        !args
            .iter()
            .any(|a| a == "--token" || a.contains("JOIN_TOKEN"))
    );
    let tok = c
        .env
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.name == "LOADBENCH_JOIN_TOKEN")
        .expect("token env");
    let sel = tok
        .value_from
        .as_ref()
        .unwrap()
        .secret_key_ref
        .as_ref()
        .unwrap();
    assert_eq!(sel.name, "c1-mtls");
    assert_eq!(sel.key, "join-token");
    assert_eq!(
        pod.volumes.unwrap()[0]
            .secret
            .as_ref()
            .unwrap()
            .secret_name
            .as_deref(),
        Some("c1-mtls")
    );
}

#[tokio::test]
async fn deployment_builder_honors_image_max_runs_and_rejects_bad_pool_size() {
    let (ctx, _h, _tx) = ctx();
    let mut v = ltc_json(None, "1");
    v["spec"]["image"] = "ghcr.io/example/other:1".into();
    v["spec"]["maxRunsPerWorker"] = 7.into();
    let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let pod = dep.spec.unwrap().template.spec.unwrap();
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some("ghcr.io/example/other:1"));
    assert!(
        c.env
            .as_ref()
            .unwrap()
            .iter()
            .any(|e| e.name == "LOADBENCH_MAX_RUNS" && e.value.as_deref() == Some("7"))
    );

    for bad in [0, 1001] {
        let mut v = ltc_json(None, "1");
        v["spec"]["poolSize"] = bad.into();
        let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
        assert!(build_worker_deployment(&ltc, &ctx).is_err());
    }
}

#[tokio::test]
async fn claim_idle_pool_patches_status_with_resource_version() {
    let (ctx, mut h, _tx) = ctx();
    let server = tokio::spawn(async move {
        let (req, send) = h.next_request().await.unwrap();
        assert_eq!(req.method(), "GET");
        assert!(req.uri().path().ends_with("/loadtestclusters/c1"));
        send.send_response(json_response(200, &ltc_json(None, "41")));
        let (req, send) = h.next_request().await.unwrap();
        assert_eq!(req.method(), "PATCH");
        assert!(req.uri().path().ends_with("/loadtestclusters/c1/status"));
        let body = read_body(req).await;
        assert_eq!(body["metadata"]["resourceVersion"], "41");
        assert_eq!(body["status"]["activeLoadTest"], "lt-a");
        assert_eq!(body["status"]["phase"], "Busy");
        send.send_response(json_response(200, &ltc_json(Some("lt-a"), "42")));
    });
    assert!(claim_pool(&ctx, "ns1", "c1", "lt-a").await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn claim_busy_pool_is_refused_without_patch_and_owner_is_idempotent() {
    let (ctx, mut h, _tx) = ctx();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (req, send) = h.next_request().await.unwrap();
            assert_eq!(req.method(), "GET");
            send.send_response(json_response(200, &ltc_json(Some("lt-a"), "50")));
        }
    });
    assert!(!claim_pool(&ctx, "ns1", "c1", "lt-b").await.unwrap());
    assert!(claim_pool(&ctx, "ns1", "c1", "lt-a").await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn claim_retries_on_conflict_then_loses_to_winner() {
    let (ctx, mut h, _tx) = ctx();
    let server = tokio::spawn(async move {
        let (_req, send) = h.next_request().await.unwrap();
        send.send_response(json_response(200, &ltc_json(None, "1")));
        let (req, send) = h.next_request().await.unwrap();
        assert_eq!(req.method(), "PATCH");
        send.send_response(json_response(
            409,
            &serde_json::json!({
                "apiVersion": "v1", "kind": "Status", "status": "Failure",
                "reason": "Conflict", "code": 409, "message": "conflict"
            }),
        ));
        // Re-read sees another LoadTest won the race.
        let (req, send) = h.next_request().await.unwrap();
        assert_eq!(req.method(), "GET");
        send.send_response(json_response(200, &ltc_json(Some("lt-winner"), "2")));
    });
    assert!(!claim_pool(&ctx, "ns1", "c1", "lt-loser").await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn release_clears_active_load_test_and_counts_run() {
    let (ctx, mut h, _tx) = ctx();
    let server = tokio::spawn(async move {
        let (_req, send) = h.next_request().await.unwrap();
        send.send_response(json_response(200, &ltc_json(Some("lt-a"), "60")));
        let (req, send) = h.next_request().await.unwrap();
        assert_eq!(req.method(), "PATCH");
        let body = read_body(req).await;
        assert_eq!(body["metadata"]["resourceVersion"], "60");
        assert!(body["status"]["activeLoadTest"].is_null());
        assert_eq!(body["status"]["phase"], "Ready");
        assert_eq!(body["status"]["runsCompleted"], 5);
        send.send_response(json_response(200, &ltc_json(None, "61")));
    });
    release_pool(&ctx, "ns1", "c1", "lt-a").await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn release_by_non_owner_is_a_noop() {
    let (ctx, mut h, _tx) = ctx();
    let server = tokio::spawn(async move {
        let (_req, send) = h.next_request().await.unwrap();
        send.send_response(json_response(200, &ltc_json(Some("lt-a"), "60")));
    });
    release_pool(&ctx, "ns1", "c1", "lt-other").await.unwrap();
    server.await.unwrap();
}
