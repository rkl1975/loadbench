use std::collections::BTreeMap;
use std::path::PathBuf;

use loadbench_core::config::{
    EnvOptions, ProcessEnv, Spec, WORKER_PRELOADED_FEEDER_BYTES_PATH,
    WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH, WORKER_PRELOADED_MTLS_CERT_PATH,
    WORKER_PRELOADED_MTLS_KEY_PATH, WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH,
    validate_str_with_env,
};
use loadbench_core::safety::Redactor;

use super::*;
use crate::data_sync::{
    DEFAULT_MAX_BUNDLE_BYTES, DataSyncError, SECRET_KEY_AWS_WEB_IDENTITY_TOKEN,
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretEntry, SecretSet,
};
use crate::feeder_shard::feeder_credentials_file_key;
use crate::pb;

fn temp_root(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lb_op_assets_unit_{label}_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse_spec(yaml: &str) -> Spec {
    validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid yaml")
        .spec
        .expect("materialized spec")
}

#[test]
fn asset_ref_name_and_cli_parsing_rules() {
    assert!(is_valid_asset_ref_name("data"));
    assert!(is_valid_asset_ref_name("a"));
    assert!(is_valid_asset_ref_name("app-assets-01"));
    for bad in [
        "",
        "-bad",
        "bad-",
        "Bad",
        "a/b",
        "a.b",
        "..data",
        &"a".repeat(64),
    ] {
        assert!(
            !is_valid_asset_ref_name(bad),
            "unexpectedly accepted {bad:?}"
        );
    }
    assert_eq!(
        parse_operator_asset_ref("data=configmap").unwrap(),
        ("data".to_string(), AssetRefKind::ConfigMap)
    );
    assert_eq!(
        parse_operator_asset_ref("creds=secret").unwrap(),
        ("creds".to_string(), AssetRefKind::Secret)
    );
    assert!(parse_operator_asset_ref("data").is_err());
    assert!(parse_operator_asset_ref("data=volume").is_err());
    assert!(parse_operator_asset_ref("..data=configmap").is_err());
}

#[test]
fn absent_root_allowed_only_when_no_asset_refs_declared() {
    let missing = temp_root("missing");
    let _ = std::fs::remove_dir_all(&missing);
    let empty = OperatorAssetPolicy {
        asset_root: Some(missing.clone()),
        ..OperatorAssetPolicy::default()
    };
    let resolver = OperatorAssetResolver::open(empty).expect("empty refs tolerate absent root");
    assert!(
        resolver
            .resolve_asset_path(
                "data/users.csv",
                AssetRefKind::ConfigMap,
                "/feeders/u/path",
                false
            )
            .is_err()
    );

    let mut refs = BTreeMap::new();
    refs.insert("data".to_string(), AssetRefKind::ConfigMap);
    let with_ref = OperatorAssetPolicy {
        asset_root: Some(missing),
        asset_refs: refs,
        ..OperatorAssetPolicy::default()
    };
    assert!(OperatorAssetResolver::open(with_ref).is_err());

    let mut refs_no_root = BTreeMap::new();
    refs_no_root.insert("data".to_string(), AssetRefKind::ConfigMap);
    assert!(
        OperatorAssetResolver::open(OperatorAssetPolicy {
            asset_root: None,
            asset_refs: refs_no_root,
            ..OperatorAssetPolicy::default()
        })
        .is_err()
    );
}

#[test]
fn aggregate_feeder_rhai_and_worker_spec_budgets_fail_closed() {
    let root = temp_root("budgets");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("data/a.csv"), "id\n1\n2\n3\n").unwrap();
    std::fs::write(root.join("data/b.csv"), "id\n4\n5\n6\n").unwrap();
    let mut refs = BTreeMap::new();
    refs.insert("data".to_string(), AssetRefKind::ConfigMap);
    let resolver = OperatorAssetResolver::open(OperatorAssetPolicy {
        asset_root: Some(root.clone()),
        asset_refs: refs,
        max_bundle_bytes: 12,
        max_worker_spec_bytes: MAX_WORKER_SPEC_BYTES,
    })
    .unwrap();
    let spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
feeders:
  a:
    path: "data/a.csv"
  b:
    path: "data/b.csv"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let err = PreparedAssetSet::prepare(&spec, &resolver, &Redactor::new()).unwrap_err();
    assert!(
        matches!(err, DataSyncError::BundleTooLarge { .. }),
        "{err:?}"
    );

    // Worker spec budget enforcement.
    let small_spec_resolver = OperatorAssetResolver::open(OperatorAssetPolicy {
        asset_root: Some(root.clone()),
        asset_refs: {
            let mut m = BTreeMap::new();
            m.insert("data".to_string(), AssetRefKind::ConfigMap);
            m
        },
        max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        max_worker_spec_bytes: 32,
    })
    .unwrap();
    let err = PreparedAssetSet::prepare(&spec, &small_spec_resolver, &Redactor::new()).unwrap_err();
    assert!(
        err.to_string().contains("control-message budget"),
        "unexpected error: {err}"
    );

    // Aggregate external Rhai budget (> MAX_YAML_BYTES across two inlined hook sites).
    #[cfg(feature = "scripting")]
    {
        let half_plus = "x".repeat((loadbench_core::config::MAX_YAML_BYTES / 2) + 100);
        std::fs::write(root.join("data/h1.rhai"), &half_plus).unwrap();
        std::fs::write(root.join("data/h2.rhai"), &half_plus).unwrap();
        let rhai_resolver = OperatorAssetResolver::open(OperatorAssetPolicy {
            asset_root: Some(root.clone()),
            asset_refs: {
                let mut m = BTreeMap::new();
                m.insert("data".to_string(), AssetRefKind::ConfigMap);
                m
            },
            ..OperatorAssetPolicy::default()
        })
        .unwrap();
        let rhai_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://example.com"
hooks:
  before_request:
    path: "data/h1.rhai"
  after_response:
    path: "data/h2.rhai"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let err =
            PreparedAssetSet::prepare(&rhai_spec, &rhai_resolver, &Redactor::new()).unwrap_err();
        assert!(
            err.to_string().contains("aggregate inlined external rhai"),
            "unexpected error: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn validate_strict_worker_spec_rejects_forged_paths_and_unbacked_sentinels() {
    let base_start = pb::StartRunCommand::default();
    let empty_secrets = SecretSet::default();

    // Residual Rhai path & plain wasm_path (constructed directly so slim builds exercise it).
    let mut rhai_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    rhai_spec.hooks = Some(loadbench_core::config::HooksConfig {
        before_request: Some(loadbench_core::config::HookSource {
            path: Some("data/hook.rhai".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert!(
        validate_strict_worker_spec(
            &rhai_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    rhai_spec.hooks.as_mut().unwrap().before_request = Some(loadbench_core::config::HookSource {
        wasm_path: Some("data/hook.wasm".to_string()),
        ..Default::default()
    });
    assert!(
        validate_strict_worker_spec(
            &rhai_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );

    // Unbacked feeder sentinel and plain feeder path.
    let mut feeder_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
feeders:
  users:
    path: "data/users.csv"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    assert!(
        validate_strict_worker_spec(
            &feeder_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    feeder_spec.feeders.get_mut("users").unwrap().path =
        WORKER_PRELOADED_FEEDER_BYTES_PATH.to_string();
    assert!(
        validate_strict_worker_spec(
            &feeder_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    let mut good_feeder_start = base_start.clone();
    good_feeder_start.feeder_bundles.push(pb::FeederBundleMeta {
        feeder_name: "users".to_string(),
        format: "csv".to_string(),
        total_bytes: 5,
        bundle_sha256: "a".repeat(64),
        diagnostic_label: "data/users.csv".to_string(),
    });
    assert!(
        validate_strict_worker_spec(
            &feeder_spec,
            &good_feeder_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_ok()
    );

    // Remote object_store credentials_file forged key (even when feeder_secrets carries entry).
    let mut remote_spec = rhai_spec.clone();
    remote_spec.hooks = None;
    remote_spec.feeders.insert(
        "gsdata".to_string(),
        loadbench_core::config::FeederConfig {
            path: "gs://bucket/data.csv".to_string(),
            mode: loadbench_core::config::FeederMode::Shared,
            on_exhausted: loadbench_core::config::OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some(loadbench_core::config::FeederObjectStoreConfig {
                endpoint_url: None,
                region: None,
                path_style: None,
                credentials_file: Some("creds/sa.json".to_string()),
                credentials: None,
            }),
        },
    );
    let mut remote_start = base_start.clone();
    remote_start.feeder_secrets.push(pb::SecretEntry {
        name: "feeders/gsdata/object_store/credentials_file".to_string(),
        value: "{}".to_string(),
        is_secret: true,
    });
    assert!(
        validate_strict_worker_spec(
            &remote_spec,
            &remote_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    let mut remote_preloaded = remote_spec;
    let key = feeder_credentials_file_key("gsdata");
    remote_preloaded
        .feeders
        .get_mut("gsdata")
        .unwrap()
        .object_store
        .as_mut()
        .unwrap()
        .credentials_file = Some(key);
    assert!(
        validate_strict_worker_spec(
            &remote_preloaded,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    assert!(
        validate_strict_worker_spec(
            &remote_preloaded,
            &remote_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_ok()
    );

    // Residual setup/teardown/telemetry must be rejected on strict workers.
    let mut lifecycle_spec = feeder_spec.clone();
    lifecycle_spec.setup = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
setup:
  - get: "/login"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    )
    .setup;
    assert!(
        validate_strict_worker_spec(
            &lifecycle_spec,
            &good_feeder_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );

    // gRPC sentinel without proto_bundle and plain descriptor path.
    let mut grpc_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com:443"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    grpc_spec.kind = loadbench_core::config::SpecKind::Grpc;
    grpc_spec.grpc = Some(loadbench_core::config::GrpcSpecConfig {
        descriptor_set: Some("data/api.binpb".to_string()),
        ..Default::default()
    });
    assert!(
        validate_strict_worker_spec(
            &grpc_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    grpc_spec.grpc.as_mut().unwrap().descriptor_set =
        Some(WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH.to_string());
    assert!(
        validate_strict_worker_spec(
            &grpc_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );

    // mTLS & AWS web_identity sentinels require SecretSet entries.
    let mut auth_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
auth:
  mtls_client_rotation:
    client_cert: "creds/cert.pem"
    client_key: "creds/key.pem"
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/loadbench"
    web_identity_token_file: "creds/token"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    assert!(
        validate_strict_worker_spec(
            &auth_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    let auth = auth_spec.auth.as_mut().unwrap();
    auth.mtls_client_rotation.as_mut().unwrap().client_cert =
        WORKER_PRELOADED_MTLS_CERT_PATH.to_string();
    auth.mtls_client_rotation.as_mut().unwrap().client_key =
        WORKER_PRELOADED_MTLS_KEY_PATH.to_string();
    auth.aws_sigv4.as_mut().unwrap().web_identity_token_file =
        Some(WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH.to_string());
    assert!(
        validate_strict_worker_spec(
            &auth_spec,
            &base_start,
            &empty_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_err()
    );
    let full_secrets = SecretSet::new(
        1,
        vec![
            SecretEntry {
                name: SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                value: "cert".to_string(),
                is_secret: true,
            },
            SecretEntry {
                name: SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                value: "key".to_string(),
                is_secret: true,
            },
            SecretEntry {
                name: SECRET_KEY_AWS_WEB_IDENTITY_TOKEN.to_string(),
                value: "tok".to_string(),
                is_secret: true,
            },
        ],
    );
    assert!(
        validate_strict_worker_spec(
            &auth_spec,
            &base_start,
            &full_secrets,
            DEFAULT_MAX_BUNDLE_BYTES
        )
        .is_ok()
    );
}
