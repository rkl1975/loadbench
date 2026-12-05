use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Request, Response};
use k8s_openapi::jiff::Timestamp;
use kube::client::Body;
use loadbench_operator::leader::{LeaderConfig, spawn_leader_election};
use serde_json::{Value, json};
use tokio::sync::watch;

type Handle = tower_test::mock::Handle<Request<Body>, Response<Body>>;
type Log = Arc<Mutex<Vec<(String, Value)>>>;

const ME: &str = "operator-a";

fn cfg() -> LeaderConfig {
    LeaderConfig {
        lease_duration: Duration::from_millis(600),
        renew_interval: Duration::from_millis(40),
        retry_interval: Duration::from_millis(40),
    }
}

fn lease_json(holder: &str, age_secs: i64, rv: &str) -> Value {
    let age = Duration::from_secs(u64::try_from(age_secs.max(0)).unwrap_or(0));
    let t = Timestamp::now().checked_sub(age).unwrap_or(Timestamp::MIN);
    let ts = t.to_string();
    json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "lb", "namespace": "ns", "resourceVersion": rv},
        "spec": {
            "holderIdentity": holder,
            "leaseDurationSeconds": 15,
            "acquireTime": ts,
            "renewTime": ts,
            "leaseTransitions": 1
        }
    })
}

fn status_404() -> (u16, Value) {
    (
        404,
        json!({"apiVersion":"v1","kind":"Status","status":"Failure","message":"not found",
               "reason":"NotFound","code":404}),
    )
}

fn status_409() -> (u16, Value) {
    (
        409,
        json!({"apiVersion":"v1","kind":"Status","status":"Failure","message":"conflict",
               "reason":"Conflict","code":409}),
    )
}

/// Serve requests with `f(method, nth_put_or_post, body) -> (status, json)`; log (method, body).
fn serve<F>(mut handle: Handle, log: Log, mut f: F)
where
    F: FnMut(&str, usize, &Value) -> (u16, Value) + Send + 'static,
{
    tokio::spawn(async move {
        let mut writes = 0usize;
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let bytes = req.into_body().collect_bytes().await.unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            log.lock().unwrap().push((method.clone(), body.clone()));
            let (code, resp) = f(&method, writes, &body);
            if method != "GET" {
                writes += 1;
            }
            let r = Response::builder()
                .status(code)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&resp).unwrap()))
                .unwrap();
            send.send_response(r);
        }
    });
}

fn start<F>(f: F) -> (watch::Receiver<bool>, Log)
where
    F: FnMut(&str, usize, &Value) -> (u16, Value) + Send + 'static,
{
    let (svc, handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    let log: Log = Arc::default();
    serve(handle, Arc::clone(&log), f);
    let (rx, _h) = spawn_leader_election(client, "ns".into(), "lb".into(), ME.into(), cfg());
    (rx, log)
}

async fn wait_for(rx: &mut watch::Receiver<bool>, want: bool) -> bool {
    tokio::time::timeout(Duration::from_secs(3), rx.wait_for(|v| *v == want))
        .await
        .is_ok()
}

#[tokio::test]
async fn acquires_when_lease_absent() {
    let (mut rx, log) = start(|m, _, body| match m {
        "GET" => status_404(),
        "POST" => (201, body.clone()),
        _ => status_404(),
    });
    assert!(wait_for(&mut rx, true).await);
    let l = log.lock().unwrap();
    let post = l.iter().find(|(m, _)| m == "POST").unwrap();
    assert_eq!(post.1["spec"]["holderIdentity"], ME);
    assert_eq!(post.1["spec"]["leaseDurationSeconds"], 1);
}

#[tokio::test]
async fn does_not_acquire_when_held_and_fresh() {
    let (mut rx, log) = start(|_, _, _| (200, lease_json("other", 1, "5")));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!*rx.borrow_and_update());
    assert!(log.lock().unwrap().iter().all(|(m, _)| m == "GET"));
}

#[tokio::test]
async fn takes_over_expired_lease() {
    let (mut rx, log) = start(|m, _, body| match m {
        "GET" => (200, lease_json("other", 3600, "7")),
        _ => (200, body.clone()),
    });
    assert!(wait_for(&mut rx, true).await);
    let l = log.lock().unwrap();
    let put = l.iter().find(|(m, _)| m == "PUT").unwrap();
    assert_eq!(put.1["spec"]["holderIdentity"], ME);
    assert_eq!(put.1["spec"]["leaseTransitions"], 2);
    assert_eq!(put.1["metadata"]["resourceVersion"], "7");
}

#[tokio::test]
async fn loses_leadership_on_conflict() {
    let (mut rx, _log) = start(|m, writes, body| match m {
        "GET" => (200, lease_json(ME, 0, "9")),
        _ if writes == 0 => (200, body.clone()),
        _ => status_409(),
    });
    assert!(wait_for(&mut rx, true).await);
    assert!(wait_for(&mut rx, false).await);
}
