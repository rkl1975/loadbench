use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{Request, Response};
use k8s_openapi::ByteString;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::Api;
use kube::client::Body;
use loadbench_cluster::{pb, validate_endpoint_security};
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::context::{Context, OperatorConfig};
use loadbench_operator::crd::{LoadTest, LoadTestPhase, LoadTestStatus};
use loadbench_operator::error::OperatorError;
use loadbench_operator::secrets::build_mtls_secret;
use loadbench_operator::status::{
    build_observe_security, ensure_status_sync, format_bounded_observe_error, observe_once,
    observe_target, spawn_leader_demotion_cleanup, status_from_event, stop_status_sync,
};
use tokio::sync::{Notify, watch};
use tower_test::mock::Handle;

type MockHandle = Handle<Request<Body>, Response<Body>>;

fn ev(status: &str, paused: bool) -> pb::ClusterLiveEvent {
    pb::ClusterLiveEvent {
        run_id: "run-1".to_string(),
        timestamp_unix_ms: 1_700_000_000_000,
        status: status.to_string(),
        http_reqs_total: 1000,
        http_req_failed: 10,
        error_rate: 0.01,
        rps: 250.5,
        p95_ms: 12.5,
        p99_ms: 30.0,
        paused,
        workers: vec![pb::WorkerLiveStatus::default(); 3],
        ..Default::default()
    }
}

#[test]
fn phase_mapping_table() {
    let cases = [
        ("pending", false, LoadTestPhase::Provisioning),
        ("running", false, LoadTestPhase::Running),
        ("running", true, LoadTestPhase::Paused),
        ("paused", true, LoadTestPhase::Paused),
        ("stopping", false, LoadTestPhase::Running),
        ("finished", false, LoadTestPhase::Succeeded),
        ("aborted", false, LoadTestPhase::Failed),
    ];
    for (status, paused, want) in cases {
        let got = status_from_event(&ev(status, paused), &LoadTestStatus::default());
        assert_eq!(got.phase, want, "status={status} paused={paused}");
    }
}

#[test]
fn unknown_status_keeps_previous_phase() {
    let prev = LoadTestStatus {
        phase: LoadTestPhase::Running,
        ..Default::default()
    };
    assert_eq!(
        status_from_event(&ev("weird", false), &prev).phase,
        LoadTestPhase::Running
    );
}

#[test]
fn totals_quantiles_and_observed_time_are_copied() {
    let prev = LoadTestStatus {
        observed_generation: Some(4),
        ..Default::default()
    };
    let s = status_from_event(&ev("running", false), &prev);
    assert_eq!(s.run_id.as_deref(), Some("run-1"));
    assert_eq!(s.observed_generation, Some(4));
    assert_eq!(s.ready_workers, 3);
    assert_eq!(s.http_reqs_total, 1000);
    assert_eq!(s.http_req_failed, 10);
    assert!((s.error_rate - 0.01).abs() < f64::EPSILON);
    assert!((s.rps - 250.5).abs() < f64::EPSILON);
    assert!((s.p95_ms - 12.5).abs() < f64::EPSILON);
    assert!((s.p99_ms - 30.0).abs() < f64::EPSILON);
    assert_eq!(s.last_observed_unix_ms, 1_700_000_000_000);
    assert!(!s.paused);
}

#[test]
fn paused_flag_and_abort_reason() {
    let mut e = ev("aborted", false);
    e.abort_reason = "breaker tripped".to_string();
    let s = status_from_event(&e, &LoadTestStatus::default());
    assert_eq!(s.message.as_deref(), Some("breaker tripped"));
    assert!(status_from_event(&ev("paused", true), &LoadTestStatus::default()).paused);
}

fn make_ctx(leader: bool) -> (Arc<Context>, MockHandle, watch::Sender<bool>) {
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let (tx, rx) = watch::channel(leader);
    let ctx = Arc::new(Context {
        client: kube::Client::new(svc, "ns"),
        namespace: "ns".to_string(),
        operator_policy: Arc::new(OperatorPolicy::default()),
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
    });
    (ctx, handle, tx)
}

fn make_lt(name: &str, cluster_ref: Option<&str>, status: serde_json::Value) -> LoadTest {
    let mut spec = serde_json::json!({
        "specConfigMapRef": { "name": "my-spec" },
        "workers": 3,
    });
    if let Some(cluster) = cluster_ref {
        spec["clusterRef"] = serde_json::json!(cluster);
    }
    let mut v = serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": { "name": name, "namespace": "ns", "uid": "uid-1", "generation": 2 },
        "spec": spec,
    });
    if !status.is_null() {
        v["status"] = status;
    }
    serde_json::from_value(v).unwrap()
}

fn pool_owner() -> OwnerReference {
    OwnerReference {
        api_version: "loadbench.dev/v1alpha1".to_string(),
        kind: "LoadTestCluster".to_string(),
        name: "pool1".to_string(),
        uid: "uid-pool".to_string(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}

fn json_response(code: u16, body: Vec<u8>) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn not_found_response() -> Response<Body> {
    json_response(
        404,
        br#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"nf"}"#.to_vec(),
    )
}

#[test]
fn observe_target_resolves_pooled_and_per_run_targets() {
    let per_run = make_lt("lt1", None, serde_json::Value::Null);
    assert_eq!(
        observe_target(&per_run, "ns"),
        (
            "lt-lt1-mtls".to_string(),
            "lt-lt1-coordinator.ns.svc".to_string(),
        )
    );

    let pooled = make_lt("lt1", Some("pool1"), serde_json::Value::Null);
    assert_eq!(
        observe_target(&pooled, "ns"),
        (
            "ltc-pool1-mtls".to_string(),
            "ltc-pool1-coordinator.ns.svc".to_string()
        )
    );
}

#[tokio::test]
async fn build_observe_security_with_cluster_ref_loads_pool_secret() {
    let (ctx, mut handle, _tx) = make_ctx(true);
    let lt = make_lt("lt1", Some("pool1"), serde_json::Value::Null);
    let secret = build_mtls_secret(
        "ltc-pool1-mtls",
        "ns",
        pool_owner(),
        &["ltc-pool1-coordinator.ns.svc".to_string()],
    )
    .unwrap();
    let secret_bytes = serde_json::to_vec(&secret).unwrap();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let paths_clone = Arc::clone(&paths);

    let server = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let path = req.uri().path().to_string();
            paths_clone.lock().unwrap().push(path.clone());
            if path == "/api/v1/namespaces/ns/secrets/ltc-pool1-mtls" {
                send.send_response(json_response(200, secret_bytes.clone()));
            } else {
                send.send_response(not_found_response());
            }
        }
    });

    let security = build_observe_security(&ctx, &lt, "ns").await.unwrap();
    drop(ctx);
    let _ = server.await;

    let recorded = paths.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec!["/api/v1/namespaces/ns/secrets/ltc-pool1-mtls"]
    );
    assert!(!recorded.iter().any(|p| p.contains("lt-lt1-mtls")));
    assert_eq!(
        security.endpoint,
        "https://ltc-pool1-coordinator.ns.svc:50051"
    );
    assert!(validate_endpoint_security(&security).is_ok());
}

#[tokio::test]
async fn observe_once_with_cluster_ref_queries_pool_secret_before_connect() {
    let (ctx, mut handle, _tx) = make_ctx(true);
    let lt = make_lt(
        "lt1",
        Some("pool1"),
        serde_json::json!({ "phase": "Running", "runId": "run-1" }),
    );
    let lt_bytes = serde_json::to_vec(&lt).unwrap();
    let mut secret = build_mtls_secret(
        "ltc-pool1-mtls",
        "ns",
        pool_owner(),
        &["ltc-pool1-coordinator.ns.svc".to_string()],
    )
    .unwrap();
    // Force an immediate pre-retry CaPinMismatch in validate_endpoint_security without sleeping.
    secret.data.as_mut().unwrap().insert(
        "ca.pin".to_string(),
        ByteString("0".repeat(64).into_bytes()),
    );
    let secret_bytes = serde_json::to_vec(&secret).unwrap();

    let paths = Arc::new(Mutex::new(Vec::new()));
    let paths_clone = Arc::clone(&paths);
    let server = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let path = req.uri().path().to_string();
            paths_clone.lock().unwrap().push(path.clone());
            if path == "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1" {
                send.send_response(json_response(200, lt_bytes.clone()));
            } else if path == "/api/v1/namespaces/ns/secrets/ltc-pool1-mtls" {
                send.send_response(json_response(200, secret_bytes.clone()));
            } else {
                send.send_response(not_found_response());
            }
        }
    });

    let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), "ns");
    let started = Instant::now();
    let err = observe_once(&ctx, &api, "ns", "lt1")
        .await
        .expect_err("mismatched CA pin must fail fast");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "observe_once took too long: {:?}",
        started.elapsed()
    );
    match err {
        OperatorError::Rpc(msg) => {
            assert!(msg.contains("CA pin mismatch"), "unexpected error: {msg}");
        }
        other => panic!("expected OperatorError::Rpc, got {other:?}"),
    }
    drop(api);
    drop(ctx);
    let _ = server.await;

    let recorded = paths.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1",
            "/api/v1/namespaces/ns/secrets/ltc-pool1-mtls",
        ]
    );
    assert!(!recorded.iter().any(|p| p.contains("lt-lt1-mtls")));
}

#[tokio::test]
async fn sync_loop_exits_immediately_on_leader_demotion() {
    let (ctx, mut handle, tx) = make_ctx(true);
    let lt = make_lt("lt1", None, serde_json::Value::Null);
    ensure_status_sync(&ctx, &lt).await.unwrap();

    // Hold the first request open without responding so observe_once suspends mid-call.
    let (_req, _send) = tokio::time::timeout(Duration::from_secs(1), handle.next_request())
        .await
        .expect("observe_once did not issue API GET")
        .expect("mock request");

    tx.send_replace(false);
    let task = ctx
        .status_tasks
        .lock()
        .await
        .remove("ns/lt1")
        .expect("status task should be registered");
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("sync_loop must exit immediately on demotion")
        .expect("sync_loop task panicked");
}

#[tokio::test]
async fn demotion_cleanup_aborts_and_clears_status_tasks() {
    struct DropNotify(Arc<Notify>);
    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let (ctx, _handle, tx) = make_ctx(true);
    let cleanup = spawn_leader_demotion_cleanup(Arc::clone(&ctx));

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

    tx.send_replace(false);
    tokio::time::timeout(Duration::from_secs(1), dropped.notified())
        .await
        .expect("demotion cleanup must abort pending status task");
    assert!(ctx.status_tasks.lock().await.is_empty());
    cleanup.abort();
}

#[test]
fn phase_transitions_populate_timestamps_and_conditions() {
    let prev = LoadTestStatus {
        observed_generation: Some(3),
        ..Default::default()
    };

    let mut e_pending = ev("pending", false);
    e_pending.timestamp_unix_ms = 1_700_000_000_000;
    let s1 = status_from_event(&e_pending, &prev);
    assert_eq!(s1.phase, LoadTestPhase::Provisioning);
    assert_eq!(s1.start_time.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(s1.completion_time, None);
    let ready1 = s1.conditions.iter().find(|c| c.type_ == "Ready").unwrap();
    assert_eq!(ready1.status, "False");
    assert_eq!(ready1.reason, "Provisioning");
    assert_eq!(ready1.observed_generation, Some(3));

    let mut e_running1 = ev("running", false);
    e_running1.timestamp_unix_ms = 1_700_000_010_000;
    let s2 = status_from_event(&e_running1, &s1);
    assert_eq!(s2.phase, LoadTestPhase::Running);
    assert_eq!(s2.start_time.as_deref(), Some("2023-11-14T22:13:20Z"));
    let ready2 = s2.conditions.iter().find(|c| c.type_ == "Ready").unwrap();
    assert_eq!(ready2.status, "True");
    assert_eq!(ready2.last_transition_time.0.as_second(), 1_700_000_010);

    let mut e_running2 = ev("running", false);
    e_running2.timestamp_unix_ms = 1_700_000_020_000;
    let s3 = status_from_event(&e_running2, &s2);
    let ready3 = s3.conditions.iter().find(|c| c.type_ == "Ready").unwrap();
    assert_eq!(ready3.status, "True");
    assert_eq!(
        ready3.last_transition_time, ready2.last_transition_time,
        "unchanged condition status must preserve lastTransitionTime"
    );

    let mut e_finished = ev("finished", false);
    e_finished.timestamp_unix_ms = 1_700_000_030_000;
    let s4 = status_from_event(&e_finished, &s3);
    assert_eq!(s4.phase, LoadTestPhase::Succeeded);
    assert_eq!(s4.start_time.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(s4.completion_time.as_deref(), Some("2023-11-14T22:13:50Z"));
    let ready4 = s4.conditions.iter().find(|c| c.type_ == "Ready").unwrap();
    assert_eq!(ready4.status, "False");
    let complete = s4
        .conditions
        .iter()
        .find(|c| c.type_ == "Complete")
        .unwrap();
    assert_eq!(complete.status, "True");

    let mut e_aborted = ev("aborted", false);
    e_aborted.timestamp_unix_ms = 1_700_000_040_000;
    e_aborted.abort_reason = "breaker".to_string();
    let s5 = status_from_event(&e_aborted, &s3);
    assert_eq!(s5.phase, LoadTestPhase::Failed);
    assert_eq!(s5.completion_time.as_deref(), Some("2023-11-14T22:14:00Z"));
    assert_eq!(s5.message.as_deref(), Some("breaker"));
    assert_eq!(
        s5.conditions
            .iter()
            .find(|c| c.type_ == "Ready")
            .unwrap()
            .status,
        "False"
    );
    assert_eq!(
        s5.conditions
            .iter()
            .find(|c| c.type_ == "Failed")
            .unwrap()
            .status,
        "True"
    );
}

#[tokio::test]
async fn observe_once_rejects_empty_or_whitespace_run_id() {
    for raw in ["", "   ", "\t\n"] {
        let (ctx, mut handle, _tx) = make_ctx(true);
        let lt = make_lt(
            "lt1",
            None,
            serde_json::json!({ "phase": "Provisioning", "runId": raw }),
        );
        let lt_bytes = serde_json::to_vec(&lt).unwrap();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let paths_clone = Arc::clone(&paths);
        let server = tokio::spawn(async move {
            while let Some((req, send)) = handle.next_request().await {
                let path = req.uri().path().to_string();
                paths_clone.lock().unwrap().push(path.clone());
                if path == "/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1" {
                    send.send_response(json_response(200, lt_bytes.clone()));
                } else {
                    send.send_response(not_found_response());
                }
            }
        });

        let api: Api<LoadTest> = Api::namespaced(ctx.client.clone(), "ns");
        let err = observe_once(&ctx, &api, "ns", "lt1")
            .await
            .expect_err("empty or whitespace runId must be rejected");
        assert!(
            matches!(err, OperatorError::MissingField("status.runId")),
            "expected MissingField(status.runId) for {raw:?}, got {err:?}"
        );
        drop(api);
        drop(ctx);
        let _ = server.await;
        assert_eq!(
            paths.lock().unwrap().as_slice(),
            ["/apis/loadbench.dev/v1alpha1/namespaces/ns/loadtests/lt1"]
        );
    }
}

#[test]
fn status_from_event_trims_run_id_and_preserves_prev_on_whitespace() {
    let prev = LoadTestStatus {
        run_id: Some("prev-run-id".to_string()),
        ..Default::default()
    };
    for blank in ["", "   ", "\t\n"] {
        let mut e = ev("running", false);
        e.run_id = blank.to_string();
        let next = status_from_event(&e, &prev);
        assert_eq!(
            next.run_id.as_deref(),
            Some("prev-run-id"),
            "blank run_id {blank:?} must preserve prev.run_id"
        );
    }
    let mut padded = ev("running", false);
    padded.run_id = "  trimmed-run-id  ".to_string();
    let next = status_from_event(&padded, &prev);
    assert_eq!(next.run_id.as_deref(), Some("trimmed-run-id"));
}

#[tokio::test]
async fn ensure_and_stop_status_sync_use_ctx_namespace_fallback() {
    let (ctx, mut handle, _tx) = make_ctx(true);
    let mut lt = make_lt("lt1", None, serde_json::Value::Null);
    lt.metadata.namespace = None;

    ensure_status_sync(&ctx, &lt).await.unwrap();
    // Hold the first request open so sync_loop stays active in status_tasks.
    let (_req, _send) = tokio::time::timeout(Duration::from_secs(1), handle.next_request())
        .await
        .expect("observe_once did not issue API GET")
        .expect("mock request");

    assert!(
        ctx.status_tasks.lock().await.contains_key("ns/lt1"),
        "task key must fall back to ctx.namespace"
    );
    stop_status_sync(&ctx, "ns/lt1").await;
    assert!(!ctx.status_tasks.lock().await.contains_key("ns/lt1"));
}

#[test]
fn format_bounded_observe_error_scrubs_secrets_and_bounds_length() {
    let raw = format!(
        "rpc failed:\nAuthorization: Bearer synthetic-tok-9999999999999999\nhttps://coord.ns.svc?token=synthetic-q-12345 {}",
        "é".repeat(300)
    );
    let err = OperatorError::Rpc(raw);
    let formatted = format_bounded_observe_error("ns", "lt1", &err);
    assert!(formatted.starts_with("loadtest ns/lt1 observe error: "));
    assert!(!formatted.contains("synthetic-tok-9999999999999999"));
    assert!(!formatted.contains("synthetic-q-12345"));
    assert!(formatted.contains("[REDACTED]"));
    assert!(formatted.ends_with("..."));
    // Prefix ("loadtest ns/lt1 observe error: ") + 256 bytes + "..."
    assert!(formatted.len() <= "loadtest ns/lt1 observe error: ".len() + 256 + 3);
}
