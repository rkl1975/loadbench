use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use loadbench_core::safety::OperatorPolicy;

use super::*;
use crate::context::OperatorConfig;

#[tokio::test]
async fn sync_loop_exits_immediately_when_not_leader() {
    let (svc, mut handle) = tower_test::mock::pair::<
        http::Request<kube::client::Body>,
        http::Response<kube::client::Body>,
    >();
    let requests = Arc::new(Mutex::new(0usize));
    let reqs_clone = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Some((_req, _send)) = handle.next_request().await {
            *reqs_clone.lock().unwrap() += 1;
        }
    });
    let (_tx, rx) = watch::channel(false);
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
    tokio::time::timeout(
        Duration::from_millis(200),
        sync_loop(ctx, "ns".to_string(), "lt1".to_string()),
    )
    .await
    .expect("sync_loop must exit immediately when not leader");
    assert_eq!(*requests.lock().unwrap(), 0);
}
