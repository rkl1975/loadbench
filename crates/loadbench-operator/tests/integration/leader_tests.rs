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

#[tokio::test(start_paused = true)]
async fn demotes_before_lease_expiry_when_renewal_stalls() {
    let (svc, mut handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    let cfg = LeaderConfig {
        lease_duration: Duration::from_secs(15),
        renew_interval: Duration::from_secs(5),
        retry_interval: Duration::from_secs(2),
    };
    let (mut rx, _h) = spawn_leader_election(client, "ns".into(), "lb".into(), ME.into(), cfg);

    let (req1, send1) = handle.next_request().await.unwrap();
    assert_eq!(req1.method(), "GET");
    let (code, resp) = status_404();
    send1.send_response(
        Response::builder()
            .status(code)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&resp).unwrap()))
            .unwrap(),
    );

    let (req2, send2) = handle.next_request().await.unwrap();
    assert_eq!(req2.method(), "POST");
    let body = req2.into_body().collect_bytes().await.unwrap();
    send2.send_response(
        Response::builder()
            .status(201)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
    );

    rx.wait_for(|v| *v).await.unwrap();
    assert!(*rx.borrow());

    // Advance past renew_interval so the next renewal GET is issued, then hold it open forever.
    tokio::time::advance(Duration::from_secs(5)).await;
    let (_stalled_req, stalled_send) = handle.next_request().await.unwrap();

    // Advance the remaining 10s to reach lease_duration (15s total since last_renew).
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(
        !*rx.borrow_and_update(),
        "must demote at monotonic lease_duration deadline even when renewal HTTP call stalls"
    );
    drop(stalled_send);
}

#[tokio::test(start_paused = true)]
async fn demotes_at_expiry_when_transient_errors_occur_near_deadline() {
    let (svc, mut handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let client = kube::Client::new(svc, "ns");
    // 10s lease, 4s renew:
    // t=0: acquire -> last_renew = 0, sleep 4s
    // t=4: 500 -> fresh (6s left), sleep min(4s, 6s) = 4s
    // t=8: 500 -> fresh (2s left), sleep min(4s, 2s) = 2s (clamped!)
    // t=10: demotes immediately at expiry (NOT t=12!)
    let cfg = LeaderConfig {
        lease_duration: Duration::from_secs(10),
        renew_interval: Duration::from_secs(4),
        retry_interval: Duration::from_secs(2),
    };
    let (mut rx, _h) = spawn_leader_election(client, "ns".into(), "lb".into(), ME.into(), cfg);

    let err_500 = || {
        Response::builder()
            .status(500)
            .header("content-type", "application/json")
            .body(Body::from(
                br#"{"kind":"Status","apiVersion":"v1","status":"Failure","code":500,"message":"err"}"#
                    .to_vec(),
            ))
            .unwrap()
    };

    tokio::spawn(async move {
        let mut req_idx = 0usize;
        while let Some((req, send)) = handle.next_request().await {
            req_idx += 1;
            if req_idx == 1 {
                send.send_response(
                    Response::builder()
                        .status(404)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&status_404().1).unwrap()))
                        .unwrap(),
                );
            } else if req_idx == 2 {
                let body = req.into_body().collect_bytes().await.unwrap();
                send.send_response(
                    Response::builder()
                        .status(201)
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                );
            } else {
                send.send_response(err_500());
            }
        }
    });

    rx.wait_for(|v| *v).await.unwrap();
    assert!(*rx.borrow());

    // t=4s: first transient error, still leading.
    tokio::time::advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert!(*rx.borrow_and_update());

    // t=8s: second transient error (2s remaining < 4s renew_interval), still leading.
    tokio::time::advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert!(*rx.borrow_and_update());

    // t=9.5s: still just before 10s expiry.
    tokio::time::advance(Duration::from_millis(1500)).await;
    tokio::task::yield_now().await;
    assert!(*rx.borrow_and_update());

    // t=10.0s: clamped sleep wakes at expiry and demotes immediately.
    tokio::time::advance(Duration::from_millis(500)).await;
    tokio::task::yield_now().await;
    assert!(
        !*rx.borrow_and_update(),
        "must demote at lease_duration expiry instead of sleeping full renew_interval past expiry"
    );
}
