//! Warm-pool Deployment builder and pool claim / release against a `tower-test` mock API.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response};
use kube::client::Body;
use kube::runtime::controller::Action;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::error::OperatorError;
use loadbench_operator::warm_pool::{
    build_worker_deployment, claim_pool, error_policy, reconcile, release_pool,
};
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
            allowed_image_digests: Default::default(),
            policy_configmap: "pol".to_string(),
            lease_name: "lease".to_string(),
            identity: "me".to_string(),
            requeue_interval: Duration::from_secs(30),
            job_ttl_seconds: 3600,
            observe_interval: Duration::from_millis(500),
            max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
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

fn approved_digest(ch: char) -> String {
    format!(
        "ghcr.io/example/loadbench@sha256:{}",
        ch.to_string().repeat(64)
    )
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
async fn invalid_spec_error_policy_waits_for_spec_change_without_timed_requeue() {
    let (ctx, _h, _tx) = ctx();
    let ctx = Arc::new(ctx);
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let invalid = OperatorError::InvalidSpec("static invalid input".to_string());
    assert_eq!(
        error_policy(Arc::new(ltc.clone()), &invalid, Arc::clone(&ctx)),
        Action::await_change()
    );
    let transient = OperatorError::Policy("temporary policy read failure".to_string());
    assert_eq!(
        error_policy(Arc::new(ltc), &transient, ctx),
        Action::requeue(Duration::from_secs(30))
    );
}

#[tokio::test]
async fn deployment_builder_is_hardened_and_sized() {
    let (ctx, _h, _tx) = ctx();
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    assert_eq!(dep.metadata.name.as_deref(), Some("ltc-c1-pool"));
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
    assert!(args.contains(&"https://ltc-c1-coordinator.ns1.svc:50051".to_string()));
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
    assert_eq!(sel.name, "ltc-c1-mtls");
    assert_eq!(sel.key, "join-token");
    assert_eq!(
        pod.volumes.unwrap()[0]
            .secret
            .as_ref()
            .unwrap()
            .secret_name
            .as_deref(),
        Some("ltc-c1-mtls")
    );
}

#[tokio::test]
async fn deployment_builder_honors_image_max_runs_and_rejects_bad_pool_size() {
    let (mut ctx, _h, _tx) = ctx();
    let digest = approved_digest('a');
    ctx.config.allowed_image_digests.insert(digest.clone());
    let mut v = ltc_json(None, "1");
    v["spec"]["image"] = digest.clone().into();
    v["spec"]["maxRunsPerWorker"] = 7.into();
    let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let pod = dep.spec.unwrap().template.spec.unwrap();
    let c = &pod.containers[0];
    assert_eq!(c.image.as_deref(), Some(digest.as_str()));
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
async fn warm_pool_image_override_requires_exact_operator_allowlist_entry() {
    let (mut ctx, _h, _tx) = ctx();
    ctx.config
        .allowed_image_digests
        .insert(approved_digest('a'));
    let hex_a = "a".repeat(64);
    for image in [
        "ghcr.io/example/loadbench:latest".to_string(),
        "ghcr.io/example/loadbench".to_string(),
        format!("ghcr.io/example/loadbench:v1@sha256:{hex_a}"),
        format!("ghcr.io/example/loadbench@sha256:{}", "a".repeat(63)),
        approved_digest('b'),
    ] {
        let mut v = ltc_json(None, "1");
        v["spec"]["image"] = image.clone().into();
        let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
        assert!(
            build_worker_deployment(&ltc, &ctx).is_err(),
            "accepted warm-pool image {image}"
        );
    }
}

#[tokio::test]
async fn invalid_warm_pool_image_patches_error_status_before_any_deployment() {
    let (mut ctx, mut h, _tx) = ctx();
    ctx.config
        .allowed_image_digests
        .insert(approved_digest('a'));
    let mut v = ltc_json(None, "7");
    v["metadata"]["generation"] = 3.into();
    v["spec"]["image"] = approved_digest('b').into();
    let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
    let response_json = serde_json::to_value(&ltc).unwrap();
    let recorded: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);
    let server = tokio::spawn(async move {
        while let Some((req, send)) = h.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let body = read_body(req).await;
            rec.lock().unwrap().push((method, path, body.to_string()));
            send.send_response(json_response(200, &response_json));
        }
    });
    let err = reconcile(Arc::new(ltc), Arc::new(ctx))
        .await
        .expect_err("unapproved image must fail reconciliation");
    let requests = recorded.lock().unwrap().clone();
    server.abort();
    assert_eq!(
        requests.len(),
        1,
        "invalid image must not write Secrets or Deployments: {requests:?}"
    );
    assert_eq!(requests[0].0, "PATCH");
    assert!(requests[0].1.ends_with("/loadtestclusters/c1/status"));
    let body: serde_json::Value = serde_json::from_str(&requests[0].2).unwrap();
    assert_eq!(body["status"]["phase"], "Degraded");
    assert_eq!(body["status"]["observedGeneration"], 3);
    assert!(
        body["status"]["message"]
            .as_str()
            .unwrap()
            .contains("not approved"),
        "status body: {body}"
    );
    assert!(err.to_string().contains("not approved"), "{err}");
}

#[tokio::test]
async fn already_reported_invalid_warm_pool_image_does_not_patch_status_again() {
    let (mut ctx, h, _tx) = ctx();
    drop(h);
    ctx.config
        .allowed_image_digests
        .insert(approved_digest('a'));
    let mut v = ltc_json(None, "7");
    v["metadata"]["generation"] = 3.into();
    v["spec"]["image"] = approved_digest('b').into();
    v["status"] = serde_json::json!({
        "phase": "Degraded",
        "observedGeneration": 3,
        "readyReplicas": 0,
        "message": "invalid spec: spec.image digest is not approved by the operator image allowlist"
    });
    let ltc: LoadTestCluster = serde_json::from_value(v).unwrap();
    let err = reconcile(Arc::new(ltc), Arc::new(ctx))
        .await
        .expect_err("unapproved image must still fail reconciliation");
    assert!(err.to_string().contains("not approved"), "{err}");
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

type Labels = std::collections::BTreeMap<String, String>;

/// Every `matchLabels:` block in `deploy/k8s/networkpolicy.yaml`, in file order.
fn network_policy_selectors() -> Vec<Labels> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/k8s/networkpolicy.yaml"
    ))
    .unwrap();
    let mut out = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() != "matchLabels:" {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let mut block = Labels::new();
        while let Some(next) = lines.peek() {
            let ni = next.len() - next.trim_start().len();
            if next.trim().is_empty() || ni <= indent || next.trim_start().starts_with('-') {
                break;
            }
            let (k, v) = next.trim().split_once(':').unwrap();
            block.insert(k.trim().to_string(), v.trim().to_string());
            lines.next();
        }
        out.push(block);
    }
    out
}

fn selects(selector: &Labels, labels: &Labels) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

#[tokio::test]
async fn pool_pods_are_selected_by_network_policy() {
    let (ctx, _h, _tx) = ctx();
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let spec = dep.spec.unwrap();
    let pod_labels = spec.template.metadata.unwrap().labels.unwrap();
    // The selector is immutable: it keeps its original two labels, a subset of the template's.
    let sel = spec.selector.match_labels.unwrap();
    assert_eq!(sel.len(), 2, "selector must not change: {sel:?}");
    assert!(selects(&sel, &pod_labels));

    let selectors = network_policy_selectors();
    // Default-deny (first policy) selects pool pods.
    assert_eq!(selectors[0].len(), 1, "{:?}", selectors[0]);
    assert!(selects(&selectors[0], &pod_labels), "{pod_labels:?}");
    // The coordinator ingress rule's worker peer selects pool pods.
    let worker_peer = selectors
        .iter()
        .find(|s| s.get("app.kubernetes.io/component").map(String::as_str) == Some("worker"))
        .expect("worker peer selector in networkpolicy.yaml");
    assert!(selects(worker_peer, &pod_labels), "{pod_labels:?}");
    // Never mistaken for a coordinator or operator pod.
    for s in &selectors {
        if let Some(c) = s.get("app.kubernetes.io/component") {
            assert_eq!(selects(s, &pod_labels), c == "worker", "{s:?}");
        }
    }
}

#[tokio::test]
async fn pool_pods_mount_only_worker_tls_material() {
    let (ctx, _h, _tx) = ctx();
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let pod = dep.spec.unwrap().template.spec.unwrap();
    let vols = pod.volumes.unwrap();
    let secret_vols: Vec<_> = vols.iter().filter_map(|v| v.secret.as_ref()).collect();
    assert_eq!(secret_vols.len(), 1);
    let items = secret_vols[0]
        .items
        .as_ref()
        .expect("pool Secret volume must project explicit items");
    let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(keys, ["ca.crt", "worker.crt", "worker.key"]);
    assert!(
        keys.iter()
            .all(|k| !k.starts_with("operator.") && !k.starts_with("coordinator."))
    );
}

#[tokio::test]
async fn deployment_builder_sets_ca_pin_and_policy_parity() {
    let (ctx, _h, _tx) = ctx();
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let pod = dep.spec.unwrap().template.spec.unwrap();
    let c = &pod.containers[0];

    let ca_pin = c
        .env
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.name == "CA_PIN_SHA256")
        .expect("CA_PIN_SHA256 env");
    let sel = ca_pin
        .value_from
        .as_ref()
        .unwrap()
        .secret_key_ref
        .as_ref()
        .unwrap();
    assert_eq!(sel.name, "ltc-c1-mtls");
    assert_eq!(sel.key, "ca.pin");
    assert_eq!(sel.optional, Some(false));

    let args = c.args.as_ref().unwrap();
    assert!(
        args.windows(2)
            .any(|w| w == ["--ca-pin", "$(CA_PIN_SHA256)"]),
        "missing --ca-pin $(CA_PIN_SHA256): {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--policy", "/etc/loadbench/policy/policy.yaml"]),
        "missing --policy /etc/loadbench/policy/policy.yaml: {args:?}"
    );

    let policy_mount = c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .find(|m| m.name == "policy")
        .expect("policy volumeMount");
    assert_eq!(policy_mount.mount_path, "/etc/loadbench/policy");
    assert_eq!(policy_mount.read_only, Some(true));

    let vols = pod.volumes.unwrap();
    assert_eq!(vols[0].name, "mtls");
    let policy_vol = vols
        .iter()
        .find(|v| v.name == "policy")
        .expect("policy volume");
    let cm = policy_vol.config_map.as_ref().expect("configMap volume");
    assert_eq!(cm.name, "pol");
    assert_eq!(cm.optional, Some(false));
}

#[tokio::test]
async fn deployment_builder_enforces_strict_assets_without_asset_volumes() {
    let (mut ctx, _h, _tx) = ctx();
    ctx.config.max_bundle_bytes = 524_288;
    let ltc: LoadTestCluster = serde_json::from_value(ltc_json(None, "1")).unwrap();
    let dep = build_worker_deployment(&ltc, &ctx).unwrap();
    let pod = dep.spec.unwrap().template.spec.unwrap();
    let c = &pod.containers[0];
    let args = c.args.as_ref().unwrap();
    assert!(args.iter().any(|a| a == "--operator-strict-assets"));
    assert!(
        args.windows(2)
            .any(|w| w == ["--max-bundle-bytes", "524288"])
    );
    assert!(!args.iter().any(|a| a == "--operator-asset-ref"));
    assert!(!args.iter().any(|a| a == "--operator-asset-root"));
    let vol_names: Vec<&str> = pod
        .volumes
        .as_ref()
        .unwrap()
        .iter()
        .map(|v| v.name.as_str())
        .collect();
    assert_eq!(vol_names, vec!["mtls", "policy"]);
    let mount_names: Vec<&str> = c
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(mount_names, vec!["mtls", "policy"]);
}
