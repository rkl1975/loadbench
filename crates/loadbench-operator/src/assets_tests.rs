use std::sync::{Arc, Mutex};

use http::{Request, Response};
use kube::client::Body;
use tower_test::mock::Handle;

use super::*;
use crate::crd::AssetKeyPath;
use crate::crd::AssetObjectRef;

type MockHandle = Handle<Request<Body>, Response<Body>>;
type RecordedRequests = Arc<Mutex<Vec<(String, String)>>>;

fn cm_ref(name: &str, obj_name: &str, items: &[(&str, &str)]) -> AssetRef {
    AssetRef {
        name: name.to_string(),
        config_map: Some(AssetObjectRef {
            name: obj_name.to_string(),
            items: items
                .iter()
                .map(|(k, p)| AssetKeyPath {
                    key: (*k).to_string(),
                    path: (*p).to_string(),
                })
                .collect(),
        }),
        secret: None,
    }
}

fn secret_ref(name: &str, obj_name: &str, items: &[(&str, &str)]) -> AssetRef {
    AssetRef {
        name: name.to_string(),
        config_map: None,
        secret: Some(AssetObjectRef {
            name: obj_name.to_string(),
            items: items
                .iter()
                .map(|(k, p)| AssetKeyPath {
                    key: (*k).to_string(),
                    path: (*p).to_string(),
                })
                .collect(),
        }),
    }
}

fn mock_kube(
    handler: impl Fn(String, String) -> (u16, serde_json::Value) + Send + 'static,
) -> (kube::Client, RecordedRequests) {
    let (svc, mut handle): (_, MockHandle) =
        tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            seen_bg.lock().unwrap().push((method.clone(), path.clone()));
            let (code, body) = handler(method, path);
            send.send_response(
                Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            );
        }
    });
    (kube::Client::new(svc, "ns1"), seen)
}

fn not_found_status() -> serde_json::Value {
    serde_json::json!({
        "kind": "Status",
        "apiVersion": "v1",
        "status": "Failure",
        "reason": "NotFound",
        "code": 404,
        "message": "not found"
    })
}

#[test]
fn validates_sorted_configmap_and_secret_refs_and_siblings() {
    let refs = vec![
        secret_ref(
            "creds",
            "app.creds-1",
            &[("service-key.pem", "keys/service-key.pem")],
        ),
        cm_ref(
            "data",
            "checkout-assets",
            &[
                ("foo", "foo"),
                ("foo-bar", "foo-bar"),
                ("echo.proto", "protos/echo.proto"),
            ],
        ),
    ];
    let validated = validate_asset_refs(&refs).expect("valid assetRefs");
    assert_eq!(
        validated
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        vec!["creds", "data"]
    );
    assert_eq!(validated[0].kind, AssetRefKind::Secret);
    assert_eq!(validated[1].kind, AssetRefKind::ConfigMap);
    assert_eq!(
        coordinator_asset_cli_args(&validated, 1024),
        vec![
            "--operator-strict-assets",
            "--operator-asset-root",
            ASSETS_MOUNT,
            "--max-bundle-bytes",
            "1024",
            "--operator-asset-ref",
            "creds=secret",
            "--operator-asset-ref",
            "data=configmap",
        ]
    );
}

#[test]
fn rejects_cardinality_limits() {
    let too_many_refs: Vec<AssetRef> = (0..=MAX_ASSET_REFS)
        .map(|i| cm_ref(&format!("ref-{i}"), "cm1", &[("a", "a")]))
        .collect();
    assert!(validate_asset_refs(&too_many_refs).is_err());

    let many_items: Vec<(String, String)> = (0..=MAX_ASSET_ITEMS_PER_REF)
        .map(|i| (format!("k{i}"), format!("p{i}")))
        .collect();
    let borrowed: Vec<(&str, &str)> = many_items
        .iter()
        .map(|(k, p)| (k.as_str(), p.as_str()))
        .collect();
    assert!(validate_asset_refs(&[cm_ref("data", "cm1", &borrowed)]).is_err());

    let items_64: Vec<(String, String)> = (0..64)
        .map(|i| (format!("k{i}"), format!("p{i}")))
        .collect();
    let b64: Vec<(&str, &str)> = items_64
        .iter()
        .map(|(k, p)| (k.as_str(), p.as_str()))
        .collect();
    let over_total = vec![
        cm_ref("r1", "cm1", &b64),
        cm_ref("r2", "cm2", &b64),
        cm_ref("r3", "cm3", &[("k0", "p0")]),
    ];
    assert!(validate_asset_refs(&over_total).is_err());
}

#[test]
fn rejects_invalid_ref_shapes_names_and_keys() {
    let long_name = "a".repeat(64);
    for bad_name in [
        "",
        "Upper",
        "-lead",
        "trail-",
        "a.b",
        "a/b",
        long_name.as_str(),
    ] {
        assert!(
            validate_asset_refs(&[cm_ref(bad_name, "cm1", &[("a", "a")])]).is_err(),
            "accepted bad ref name {bad_name:?}"
        );
    }

    assert!(
        validate_asset_refs(&[
            cm_ref("dup", "cm1", &[("a", "a")]),
            cm_ref("dup", "cm2", &[("b", "b")]),
        ])
        .is_err()
    );

    let neither = AssetRef {
        name: "data".to_string(),
        config_map: None,
        secret: None,
    };
    let both = AssetRef {
        name: "data".to_string(),
        config_map: cm_ref("data", "cm1", &[("a", "a")]).config_map,
        secret: secret_ref("data", "sec1", &[("b", "b")]).secret,
    };
    assert!(validate_asset_refs(&[neither]).is_err());
    assert!(validate_asset_refs(&[both]).is_err());

    let long_obj = "a".repeat(254);
    for bad_obj in [
        "",
        "Upper",
        "-bad",
        "bad.",
        "a..b",
        "a/b",
        long_obj.as_str(),
    ] {
        assert!(
            validate_asset_refs(&[cm_ref("data", bad_obj, &[("a", "a")])]).is_err(),
            "accepted bad object name {bad_obj:?}"
        );
    }

    assert!(validate_asset_refs(&[cm_ref("data", "cm1", &[])]).is_err());

    let long_key = "k".repeat(254);
    for bad_key in ["", ".", "..", "a/b", "a b", "a:b", long_key.as_str()] {
        assert!(
            validate_asset_refs(&[cm_ref("data", "cm1", &[(bad_key, "file.txt")])]).is_err(),
            "accepted bad key {bad_key:?}"
        );
    }
}

#[test]
fn rejects_invalid_paths_duplicates_and_prefix_collisions() {
    let long_path = "p".repeat(257);
    let long_segment = "s".repeat(256);
    for bad_path in [
        "",
        " lead",
        "trail ",
        "bad\0name",
        "bad\nname",
        "bad\x7fname",
        "/abs",
        "trailing/",
        "a//b",
        "a\\b",
        ".",
        "..",
        "a/./b",
        "a/../b",
        "..data/secret",
        "..2026_12_26/file",
        "file:///etc/passwd",
        "FILE:/etc/passwd",
        "http://example.com/a",
        "data:text/plain,abc",
        "urn:example:item",
        long_segment.as_str(),
        long_path.as_str(),
    ] {
        assert!(
            validate_asset_refs(&[cm_ref("data", "cm1", &[("k1", bad_path)])]).is_err(),
            "accepted bad path {bad_path:?}"
        );
    }

    assert!(
        validate_asset_refs(&[cm_ref(
            "data",
            "cm1",
            &[("k1", "dup.csv"), ("k2", "dup.csv")]
        )])
        .is_err()
    );
    assert!(
        validate_asset_refs(&[cm_ref("data", "cm1", &[("k1", "foo"), ("k2", "foo/bar")])]).is_err()
    );
    assert!(
        validate_asset_refs(&[cm_ref("data", "cm1", &[("k1", "a/b"), ("k2", "a/b/c")])]).is_err()
    );
}

#[test]
fn projected_volume_uses_0440_and_prefixes_ref_name() {
    assert!(build_assets_volume(&[]).is_none());
    let refs = validate_asset_refs(&[
        cm_ref("data", "cm-assets", &[("users.csv", "users.csv")]),
        secret_ref("creds", "sec-assets", &[("tok", "aws/token")]),
    ])
    .unwrap();
    let vol = build_assets_volume(&refs).expect("assets volume");
    assert_eq!(vol.name, "assets");
    let proj = vol.projected.expect("projected source");
    assert_eq!(proj.default_mode, Some(0o440));
    let sources = proj.sources.expect("sources");
    assert_eq!(sources.len(), 2);

    let sec = sources[0]
        .secret
        .as_ref()
        .expect("creds secret first (sorted)");
    assert_eq!(sec.name, "sec-assets");
    assert_eq!(sec.optional, Some(false));
    let sec_items = sec.items.as_ref().unwrap();
    assert_eq!(sec_items[0].key, "tok");
    assert_eq!(sec_items[0].path, "creds/aws/token");
    assert_eq!(sec_items[0].mode, Some(0o440));

    let cm = sources[1]
        .config_map
        .as_ref()
        .expect("data configMap second");
    assert_eq!(cm.name, "cm-assets");
    assert_eq!(cm.optional, Some(false));
    let cm_items = cm.items.as_ref().unwrap();
    assert_eq!(cm_items[0].key, "users.csv");
    assert_eq!(cm_items[0].path, "data/users.csv");
    assert_eq!(cm_items[0].mode, Some(0o440));
}

#[tokio::test]
async fn verify_asset_refs_exist_checks_data_and_binary_or_string_data() {
    let sentinel = ["synthetic", "secret", "value", "999"].join("-");
    let sentinel_for_srv = sentinel.clone();
    let (client, seen) = mock_kube(move |_method, path| {
        if path == "/api/v1/namespaces/ns1/configmaps/cm1" {
            (
                200,
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": { "name": "cm1", "namespace": "ns1" },
                    "data": { "users.csv": "id\n1\n" },
                    "binaryData": { "hook.wasm": "AA==" }
                }),
            )
        } else if path == "/api/v1/namespaces/ns1/secrets/sec1" {
            (
                200,
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": { "name": "sec1", "namespace": "ns1" },
                    "data": { "key.pem": "c3ludGhldGlj" },
                    "stringData": { "token": sentinel_for_srv }
                }),
            )
        } else {
            (404, not_found_status())
        }
    });

    verify_asset_refs_exist(&client, "ns1", &[], "loadbench-operator-policy")
        .await
        .expect("empty refs ok");
    assert!(seen.lock().unwrap().is_empty());

    let ok_refs = validate_asset_refs(&[
        cm_ref(
            "data",
            "cm1",
            &[("users.csv", "users.csv"), ("hook.wasm", "hook.wasm")],
        ),
        secret_ref(
            "creds",
            "sec1",
            &[("key.pem", "key.pem"), ("token", "aws/token")],
        ),
    ])
    .unwrap();
    verify_asset_refs_exist(&client, "ns1", &ok_refs, "loadbench-operator-policy")
        .await
        .expect("existing keys pass");
    // Grouped by object: one GET for cm1, one GET for sec1.
    assert_eq!(seen.lock().unwrap().len(), 2);

    let missing_cm = validate_asset_refs(&[cm_ref("data", "missing-cm", &[("a", "a")])]).unwrap();
    let err = verify_asset_refs_exist(&client, "ns1", &missing_cm, "loadbench-operator-policy")
        .await
        .unwrap_err();
    assert!(matches!(err, OperatorError::InvalidSpec(_)), "{err:?}");
    assert!(err.to_string().contains("missing ConfigMap"));

    let missing_sec_key =
        validate_asset_refs(&[secret_ref("creds", "sec1", &[("absent", "absent")])]).unwrap();
    let err = verify_asset_refs_exist(
        &client,
        "ns1",
        &missing_sec_key,
        "loadbench-operator-policy",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OperatorError::InvalidSpec(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("missing key 'absent'"));
    assert!(!msg.contains(&sentinel), "secret value leaked: {msg}");
    assert!(!msg.contains("c3ludGhldGlj"), "secret value leaked: {msg}");
}

#[tokio::test]
async fn verify_asset_refs_exist_propagates_non_404_kube_errors() {
    let (client, _seen) = mock_kube(|_method, _path| {
        (
            500,
            serde_json::json!({
                "kind": "Status",
                "apiVersion": "v1",
                "status": "Failure",
                "reason": "InternalError",
                "code": 500,
                "message": "boom"
            }),
        )
    });
    let refs = validate_asset_refs(&[cm_ref("data", "cm1", &[("a", "a")])]).unwrap();
    let err = verify_asset_refs_exist(&client, "ns1", &refs, "loadbench-operator-policy")
        .await
        .unwrap_err();
    assert!(matches!(err, OperatorError::Kube(_)), "{err:?}");
}

#[tokio::test]
async fn verify_asset_refs_exist_rejects_operator_managed_objects_but_allows_user_mtls_name() {
    let (client, _seen) = mock_kube(|_method, path| match path.as_str() {
        "/api/v1/namespaces/ns1/secrets/managed-sec" => (
            200,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "managed-sec",
                    "namespace": "ns1",
                    "labels": { "app.kubernetes.io/managed-by": "loadbench-operator" }
                },
                "data": { "join-token": "c3ludGhldGlj" }
            }),
        ),
        "/api/v1/namespaces/ns1/secrets/owned-sec" => (
            200,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "owned-sec",
                    "namespace": "ns1",
                    "ownerReferences": [{
                        "apiVersion": "loadbench.dev/v1alpha1",
                        "kind": "LoadTestCluster",
                        "name": "pool1",
                        "uid": "uid-pool"
                    }]
                },
                "data": { "operator.key": "c3ludGhldGlj" }
            }),
        ),
        "/api/v1/namespaces/ns1/configmaps/loadbench-operator-policy" => (
            200,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "loadbench-operator-policy", "namespace": "ns1" },
                "data": { "policy.yaml": "{}" }
            }),
        ),
        "/api/v1/namespaces/ns1/configmaps/labeled-cm" => (
            200,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "labeled-cm",
                    "namespace": "ns1",
                    "labels": { "loadbench.dev/loadtest": "lt1" }
                },
                "data": { "policy.yaml": "{}" }
            }),
        ),
        "/api/v1/namespaces/ns1/secrets/payments-mtls" => (
            200,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "payments-mtls", "namespace": "ns1" },
                "data": { "client.crt": "c3ludGhldGlj" }
            }),
        ),
        _ => (404, not_found_status()),
    });

    for refs in [
        validate_asset_refs(&[secret_ref("s", "managed-sec", &[("join-token", "tok")])]).unwrap(),
        validate_asset_refs(&[secret_ref("s", "owned-sec", &[("operator.key", "k")])]).unwrap(),
        validate_asset_refs(&[cm_ref(
            "p",
            "loadbench-operator-policy",
            &[("policy.yaml", "p.yaml")],
        )])
        .unwrap(),
        validate_asset_refs(&[cm_ref("p", "labeled-cm", &[("policy.yaml", "p.yaml")])]).unwrap(),
    ] {
        let err = verify_asset_refs_exist(&client, "ns1", &refs, "loadbench-operator-policy")
            .await
            .unwrap_err();
        assert!(matches!(err, OperatorError::InvalidSpec(_)), "{err:?}");
    }

    let user_mtls = validate_asset_refs(&[secret_ref(
        "mtls",
        "payments-mtls",
        &[("client.crt", "c.crt")],
    )])
    .unwrap();
    verify_asset_refs_exist(&client, "ns1", &user_mtls, "loadbench-operator-policy")
        .await
        .expect("user secret named *-mtls must remain allowed");
}
