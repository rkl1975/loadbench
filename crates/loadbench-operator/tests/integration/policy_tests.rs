//! `load_operator_policy` against a mocked Kubernetes API (`tower-test`).

use http::{Request, Response};
use kube::Client;
use kube::client::Body;
use loadbench_operator::OperatorError;
use loadbench_operator::policy::load_operator_policy;
use tower_test::mock;

fn configmap_json(data: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "pol", "namespace": "ns1"},
        "data": data,
    })
}

async fn run(
    reply: serde_json::Value,
    status: u16,
) -> (
    Result<loadbench_core::safety::OperatorPolicy, OperatorError>,
    String,
) {
    let (svc, mut handle) = mock::pair::<Request<Body>, Response<Body>>();
    let client = Client::new(svc, "default");
    let server = tokio::spawn(async move {
        let (req, send) = handle.next_request().await.expect("request");
        let uri = req.uri().to_string();
        send.send_response(
            Response::builder()
                .status(status)
                .body(Body::from(serde_json::to_vec(&reply).unwrap()))
                .unwrap(),
        );
        uri
    });
    let out = load_operator_policy(&client, "ns1", "pol").await;
    (out, server.await.unwrap())
}

#[tokio::test]
async fn loads_policy_and_forces_operator_managed() {
    let cm = configmap_json(&serde_json::json!({
        "policy.yaml": "max_rps: 100\nmax_in_flight: 20\nallow_hosts:\n  - target.example\n"
    }));
    let (out, uri) = run(cm, 200).await;
    assert_eq!(uri, "/api/v1/namespaces/ns1/configmaps/pol");
    let p = out.unwrap();
    assert_eq!(p.max_rps, Some(100));
    assert_eq!(p.max_in_flight, Some(20));
    assert!(p.operator_managed);
}

#[tokio::test]
async fn missing_key_is_policy_error() {
    let cm = configmap_json(&serde_json::json!({"other": "x"}));
    let (out, _) = run(cm, 200).await;
    assert!(matches!(out, Err(OperatorError::Policy(_))));
}

#[tokio::test]
async fn invalid_yaml_is_policy_error() {
    let cm = configmap_json(&serde_json::json!({"policy.yaml": "max_rps: [not, a, number]"}));
    let (out, _) = run(cm, 200).await;
    assert!(matches!(out, Err(OperatorError::Policy(_))));
}

#[tokio::test]
async fn unknown_policy_field_is_rejected() {
    let cm = configmap_json(&serde_json::json!({"policy.yaml": "bogus_field: true\n"}));
    let (out, _) = run(cm, 200).await;
    assert!(matches!(out, Err(OperatorError::Policy(_))));
}

#[tokio::test]
async fn not_found_is_kube_error() {
    let status = serde_json::json!({
        "apiVersion": "v1", "kind": "Status", "status": "Failure",
        "reason": "NotFound", "code": 404, "message": "configmaps \"pol\" not found"
    });
    let (out, _) = run(status, 404).await;
    assert!(matches!(out, Err(OperatorError::Kube(_))));
}
