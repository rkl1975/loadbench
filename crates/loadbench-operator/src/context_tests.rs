use super::*;

/// A `kube::Client` over a `tower-test` mock service, for unit tests without a cluster.
fn mock_client() -> (
    kube::Client,
    tower_test::mock::Handle<http::Request<kube::client::Body>, http::Response<kube::client::Body>>,
) {
    let (svc, handle) = tower_test::mock::pair::<
        http::Request<kube::client::Body>,
        http::Response<kube::client::Body>,
    >();
    (kube::Client::new(svc, "default"), handle)
}

#[tokio::test]
async fn context_builds_with_mock_client() {
    let (client, _handle) = mock_client();
    let (_tx, rx) = watch::channel(false);
    let ctx = Context {
        client,
        namespace: "default".to_string(),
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
    };
    assert!(!*ctx.is_leader.borrow());
    assert!(ctx.status_tasks.lock().await.is_empty());
}
