//! M9 (#178 / H6): feeder `object_store.credentials_file` paths are always jailed and pre-loaded
//! in MCP mode, while remote feeder URIs (`http://`, `https://`, `s3://`, `gs://`, `az://`) are
//! gated on `--allow-object-store` and enforced via SSRF policy.

use std::path::PathBuf;

use loadbench_core::config::Spec;
use loadbench_core::engine::RunnerOptions;
use loadbench_mcp::{McpSandbox, McpSandboxConfig, SandboxError};

fn temp_workspace(label: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "loadbench_m9_object_store_jail_{label}_{}",
        std::process::id()
    ));
    let workspace = base.join("workspace");
    let outside = base.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    (base, workspace)
}

fn spec_with_feeder(credentials_file: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nfeeders:\n  users:\n    path: \"gs://bucket/users.csv\"\n    object_store:\n      credentials_file: \"{credentials_file}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
    )
}

fn parse(yaml: &str) -> Spec {
    let doc = loadbench_core::config::validate_str(yaml).expect("schema-valid spec");
    serde_json::from_value(doc.value).expect("typed spec")
}

fn sandbox(workspace: &std::path::Path) -> McpSandbox {
    McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.to_path_buf(),
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn feeder_credentials_file_outside_the_workspace_is_rejected() {
    let (base, workspace) = temp_workspace("reject");
    std::fs::write(base.join("outside/sa.json"), b"{\"not\":\"real\"}").unwrap();
    let sandbox = sandbox(&workspace);
    for path in ["../outside/sa.json", "/etc/hosts"] {
        let spec = parse(&spec_with_feeder(path));
        let mut options = RunnerOptions::default();
        assert!(
            sandbox
                .attach_jailed_secret_files(&spec, &[], &mut options)
                .is_err(),
            "escaping credentials_file must be rejected: {path}"
        );
        assert!(!options.secret_files.forbids_filesystem());
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn feeder_credentials_file_is_preloaded_and_filesystem_reads_forbidden() {
    let (base, workspace) = temp_workspace("preload");
    std::fs::create_dir_all(workspace.join("creds")).unwrap();
    std::fs::write(workspace.join("creds/sa.json"), b"sa-json-not-real").unwrap();
    let sandbox = sandbox(&workspace);
    let spec = parse(&spec_with_feeder("creds/sa.json"));
    let mut options = RunnerOptions::default();
    sandbox
        .attach_jailed_secret_files(&spec, &[], &mut options)
        .expect("preload");
    assert!(options.secret_files.forbids_filesystem());
    assert_eq!(
        options
            .secret_files
            .read("creds/sa.json")
            .unwrap()
            .as_slice(),
        b"sa-json-not-real"
    );
    assert!(options.secret_files.read("/etc/hosts").is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn remote_feeder_rejected_when_allow_object_store_off_and_credentials_traversal_rejected_when_on()
 {
    let (base, workspace) = temp_workspace("h6_gate");
    std::fs::write(base.join("outside/sa.json"), b"{\"not\":\"real\"}").unwrap();

    let s3_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;

    // 1. With allow_object_store = false, both validate_spec_yaml and open_jailed_feeders fail
    //    with an error mentioning object_store.
    let sandbox_off = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        allow_object_store: false,
        ..Default::default()
    })
    .unwrap();
    let err = sandbox_off
        .validate_spec_yaml(s3_yaml, false)
        .expect_err("s3:// feeder must be rejected when allow_object_store=false");
    assert!(
        err.to_string().contains("object_store"),
        "expected object_store in error: {err}"
    );
    let parsed_spec = parse(s3_yaml);
    let err = sandbox_off
        .open_jailed_feeders(&parsed_spec)
        .await
        .err()
        .expect("open_jailed_feeders must reject s3:// when allow_object_store=false");
    assert!(
        err.to_string().contains("object_store"),
        "expected object_store in error: {err}"
    );

    // 2. Even with allow_object_store = true, credentials_file traversal is still rejected by
    //    both validate_spec_yaml and open_jailed_feeders, and non-object-store schemes like
    //    ftp:// are rejected.
    let sandbox_on = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap();
    let traversal_yaml = spec_with_feeder("../outside/sa.json");
    let err = sandbox_on
        .validate_spec_yaml(&traversal_yaml, false)
        .expect_err(
            "credentials_file traversal must be rejected even with allow_object_store=true",
        );
    assert!(
        !matches!(err, SandboxError::ObjectStoreDisabled(_)),
        "expected traversal or feature error, got {err:?}"
    );
    let traversal_spec = parse(&traversal_yaml);
    let err = sandbox_on
        .open_jailed_feeders(&traversal_spec)
        .await
        .err()
        .expect("open_jailed_feeders must reject escaping credentials_file");
    assert!(
        matches!(err, SandboxError::PathTraversal { .. }),
        "expected PathTraversal, got {err:?}"
    );

    let ftp_yaml = s3_yaml.replace("s3://my-bucket/users.csv", "ftp://example.com/users.csv");
    assert!(
        sandbox_on.validate_spec_yaml(&ftp_yaml, false).is_err(),
        "ftp:// must remain rejected even when allow_object_store=true"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(not(feature = "object-store"))]
#[tokio::test]
async fn slim_build_without_object_store_feature_rejects_remote_feeder_cleanly() {
    let (base, workspace) = temp_workspace("h6_slim");
    let sandbox_on = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace,
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap();
    let s3_yaml = r#"
version: "1"
kind: "http"
target: "https://staging.example.com"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let err = sandbox_on
        .validate_spec_yaml(s3_yaml, false)
        .expect_err("slim build must fail fast on remote feeder");
    assert!(
        err.to_string().contains("object_store") || err.to_string().contains("object-store"),
        "expected feature-disabled error: {err}"
    );
    let parsed_spec = parse(s3_yaml);
    let err = sandbox_on
        .open_jailed_feeders(&parsed_spec)
        .await
        .err()
        .expect("open_jailed_feeders must fail fast on slim build");
    assert!(
        err.to_string().contains("object_store") || err.to_string().contains("object-store"),
        "expected feature-disabled error: {err}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(feature = "object-store")]
#[tokio::test]
async fn allow_object_store_on_validates_and_opens_mock_remote_feeder_with_ssrf_and_filtered_env() {
    use std::collections::{BTreeMap, BTreeSet};

    use http::{Method, Request, Response, StatusCode, header};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use loadbench_core::feeders::FeederOutcome;
    use loadbench_core::safety::{CidrPermissions, OperatorPolicy};
    use loadbench_mcp::SandboxEnv;
    use tokio::net::TcpListener;

    const CSV_BODY: &[u8] = b"id,name\n1,alice\n2,bob\n";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path();
                    if path.ends_with(".idx") {
                        return Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(http_body_util::Full::new(bytes::Bytes::new()))
                                .unwrap(),
                        );
                    }
                    if req.method() == Method::HEAD {
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, CSV_BODY.len().to_string())
                            .body(http_body_util::Full::new(bytes::Bytes::new()))
                            .unwrap());
                    }
                    if let Some(range) = req
                        .headers()
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        && let Some(spec) = range.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                        && let (Ok(start), Ok(end_inc)) = (s.parse::<usize>(), e.parse::<usize>())
                    {
                        let end = (end_inc + 1).min(CSV_BODY.len());
                        let slice = if start < end {
                            &CSV_BODY[start..end]
                        } else {
                            &[]
                        };
                        return Ok(Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(
                                header::CONTENT_RANGE,
                                format!(
                                    "bytes {}-{}/{}",
                                    start,
                                    end.saturating_sub(1),
                                    CSV_BODY.len()
                                ),
                            )
                            .header(header::CONTENT_LENGTH, slice.len().to_string())
                            .body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(
                                slice,
                            )))
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, CSV_BODY.len().to_string())
                        .body(http_body_util::Full::new(bytes::Bytes::from_static(
                            CSV_BODY,
                        )))
                        .unwrap())
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(io, svc)
                .await;
            });
        }
    });

    let (base, workspace) = temp_workspace("h6_mock_ok");
    let mut vars = BTreeMap::new();
    vars.insert("S3_KEY".to_string(), "AKIDMOCKTEST00000001".to_string());
    vars.insert(
        "S3_SECRET".to_string(),
        "mock-secret-value-not-real-0001".to_string(),
    );
    let allow: BTreeSet<String> = vars.keys().cloned().collect();
    let policy = OperatorPolicy {
        allow_hosts: Some(vec!["127.0.0.1".to_string()]),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..Default::default()
        },
        ..Default::default()
    };
    let sandbox = McpSandbox::with_env(
        McpSandboxConfig {
            workspace_root: workspace.clone(),
            operator_policy: policy,
            env_allow: allow.clone(),
            allow_object_store: true,
            ..Default::default()
        },
        SandboxEnv::from_map(allow, vars),
    )
    .unwrap();

    // 1. s3:// with explicit loopback endpoint_url validates and opens via open_jailed_feeders.
    let s3_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{port}"
feeders:
  users:
    path: "s3://test-bucket/users.csv"
    mode: "random"
    object_store:
      endpoint_url: "http://127.0.0.1:{port}"
      region: "us-east-1"
      path_style: true
      credentials:
        source: "static"
        access_key_id: "${{S3_KEY}}"
        secret_access_key: "${{S3_SECRET}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        port = addr.port()
    );
    let validated = sandbox
        .validate_spec_yaml(&s3_yaml, false)
        .expect("s3:// feeder should validate when allow_object_store=true");
    let spec = validated.validated.spec.expect("typed spec");
    let feeders = sandbox
        .open_jailed_feeders(&spec)
        .await
        .expect("open_jailed_feeders should succeed for s3://");
    assert_eq!(feeders.len(), 1);
    match feeders[0].1.next_row(0).await.unwrap() {
        FeederOutcome::Row(row) => {
            assert!(row.get("id").is_some());
            assert!(row.get("name").is_some());
        }
        other => panic!("expected row, got {other:?}"),
    }

    // 2. Direct http:// feeder also validates and opens.
    let http_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{port}"
feeders:
  users:
    path: "http://127.0.0.1:{port}/users.csv"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        port = addr.port()
    );
    let validated = sandbox
        .validate_spec_yaml(&http_yaml, false)
        .expect("http:// feeder should validate when allow_object_store=true");
    let feeders = sandbox
        .open_jailed_feeders(&validated.validated.spec.unwrap())
        .await
        .expect("open_jailed_feeders should succeed for http://");
    assert!(matches!(
        feeders[0].1.next_row(0).await.unwrap(),
        FeederOutcome::Row(_)
    ));

    // 3. SSRF metadata endpoint is still blocked upfront by validate_spec_yaml.
    let ssrf_yaml = http_yaml.replace(
        &format!("http://127.0.0.1:{}/users.csv", addr.port()),
        "http://169.254.169.254/users.csv",
    );
    assert!(
        sandbox.validate_spec_yaml(&ssrf_yaml, false).is_err(),
        "metadata feeder URI must be rejected by SSRF preflight"
    );

    // 4. Malformed s3:// authority confusion and disallowed default s3:// bucket host fail upfront.
    let bad_s3_yaml = http_yaml.replace(
        &format!("http://127.0.0.1:{}/users.csv", addr.port()),
        "s3://attacker.example?x/users.csv",
    );
    assert!(
        sandbox.validate_spec_yaml(&bad_s3_yaml, false).is_err(),
        "authority-confused s3:// URI must be rejected"
    );
    let disallowed_s3_yaml = http_yaml.replace(
        &format!("http://127.0.0.1:{}/users.csv", addr.port()),
        "s3://my-bucket/users.csv",
    );
    assert!(
        sandbox
            .validate_spec_yaml(&disallowed_s3_yaml, false)
            .is_err(),
        "disallowed s3:// host must be rejected by allow_hosts preflight"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(feature = "object-store")]
#[test]
fn sec007_document_preflight_fails_closed_on_invalid_object_store_and_dot_segments() {
    use loadbench_core::safety::{CidrPermissions, OperatorPolicy};

    let (base, workspace) = temp_workspace("sec007_doc_preflight");
    let policy = OperatorPolicy {
        allow_hosts: Some(vec!["127.0.0.1".to_string()]),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![9000],
            ..Default::default()
        },
        ..Default::default()
    };
    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace,
        operator_policy: policy,
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap();

    // 1. Unknown object_store key fails closed even with allow_unresolved_env=true.
    let bad_os_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9000"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
    object_store:
      endpoint_url: "http://127.0.0.1:9000"
      unknown_key: "bad"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    assert!(
        sandbox.validate_spec_yaml(bad_os_yaml, true).is_err(),
        "invalid object_store must fail closed even with allow_unresolved_env=true"
    );

    // 2. Unresolved endpoint_url still rejects literal dot-segment traversal in path.
    let dot_seg_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9000"
feeders:
  users:
    path: "s3://my-bucket/a/../b"
    object_store:
      endpoint_url: "https://${UNSET_ENDPOINT}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let err = sandbox.validate_spec_yaml(dot_seg_yaml, true).expect_err(
        "literal dot-segment key must be rejected even when endpoint_url is unresolved",
    );
    assert!(
        err.to_string().contains("dot path segments"),
        "expected dot path segment rejection, got: {err}"
    );

    // 3. Unresolved path_style fails closed, and schema-valid document-mode endpoint_url with
    //    userinfo is rejected.
    let bad_path_style_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9000"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
    object_store:
      endpoint_url: "http://user:pass@127.0.0.1:9000"
      path_style: "${UNSET_PATH_STYLE}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    assert!(
        sandbox
            .validate_spec_yaml(bad_path_style_yaml, true)
            .is_err(),
        "unresolved path_style must fail closed"
    );
    let userinfo_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9000"
feeders:
  users:
    path: "s3://my-bucket/users.csv"
    object_store:
      endpoint_url: "http://user:pass@127.0.0.1:9000"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let err = sandbox
        .validate_spec_yaml(userinfo_yaml, true)
        .expect_err("endpoint_url with userinfo must fail preflight in document mode");
    assert!(
        err.to_string().contains("userinfo"),
        "expected userinfo rejection, got: {err}"
    );

    // 4. In document mode (rate placeholder forces validated.spec = None), literal path_style:
    //    false checks the derived virtual-hosted host (test-bucket.127.0.0.1) against allow_hosts.
    let vhost_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9000"
feeders:
  users:
    path: "s3://test-bucket/users.csv"
    object_store:
      endpoint_url: "http://127.0.0.1:9000"
      path_style: false
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let err = sandbox
        .validate_spec_yaml(vhost_yaml, true)
        .expect_err("derived virtual-hosted host must be checked against allow_hosts");
    let msg = err.to_string();
    assert!(
        msg.contains("test-bucket.127.0.0.1")
            || msg.contains("allow_hosts")
            || msg.contains("SSRF"),
        "unexpected error (expected virtual-hosted host rejection): {msg}"
    );

    let _ = std::fs::remove_dir_all(&base);
}
